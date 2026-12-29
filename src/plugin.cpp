#include "plugin.hpp"
#include "deps.hpp"
#include "process.hpp"
#include "sandbox.hpp"
#include "util.hpp"

constexpr const char* kGameInfoDirs[] = {"/system_data/priv/appmeta/", "/system_data/priv/appmeta/external/"};
constexpr long kPartCheckMs = 500;
constexpr long kPartWaitMs = 60000;

FileCheck check_plugin_file(const std::string& path, const std::string& title)
{
    FileCheck check;
    std::ifstream file(path, std::ios::binary);

    std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    bool is_ps5 = title.compare(0, 4, "PPSA") == 0;
    size_t elf = text.substr(0, 0x1000).find("\x7f"
                                             "ELF");
    if (text.empty())
        check.problem = "the file is empty";
    else if (elf == std::string::npos)
        check.problem = "this is not a plugin file";
    else if (is_ps5 && elf != 0)
        check.problem = "PS5 games only take the raw .prx, this one is signed";
    else if (!is_ps5 && elf == 0)
        check.problem = "the file is not signed";

    for (size_t at = text.find("/data/"); at != std::string::npos; at = text.find("/data/", at + 1))
    {
        size_t end = at;

        while (end < text.size() && end - at < 200 && isgraph((unsigned char)text[end]) &&
               text[end] != '%' && text[end] != '"' && text[end] != '*')
            end++;

        std::string found = text.substr(at, end - at);
        if (end < text.size() && text[end] == '%')
            found = found.substr(0, found.rfind('/') + 1);

        if (found.size() > strlen("/data/") && found.find("..") == std::string::npos &&
            std::find(check.data_paths.begin(), check.data_paths.end(), found) == check.data_paths.end() &&
            check.data_paths.size() < 64)
            check.data_paths.push_back(found);
    }
    return check;
}

std::string absent_folders(const std::vector<std::string>& data_paths)
{
    std::vector<std::string> absent;

    for (const std::string& path : data_paths)
    {
        size_t end = path.find('/', strlen("/data/"));
        std::string folder = path.substr(0, end);

        if (folder.find('.') == std::string::npos && !path_exists(folder) &&
            std::find(absent.begin(), absent.end(), folder) == absent.end())
            absent.push_back(folder);
    }
    return join_names(absent);
}

// Some menus are only a starter that loads the real one from /data.
std::vector<std::string> named_parts(const std::vector<std::string>& data_paths, const std::string& plugin)
{
    std::vector<std::string> parts;

    for (const std::string& path : data_paths)
    {
        if (is_plugin_file(file_name(path.c_str())) && path_exists(path) &&
            !iequals(file_name(path.c_str()), file_name(plugin.c_str())))
            parts.push_back(path);
    }
    return parts;
}

bool plugin_is_loaded(pid_t pid, const std::string& path)
{
    uint32_t handle = 0;
    return kernel_dynlib_handle(pid, file_name(path.c_str()), &handle) == 0 && handle != 0;
}

// The PS5 doesn't load files without the execute bits, and some FTP apps don't
// set them.
void make_loadable(const std::string& path)
{
    struct stat st;

    if (stat(path.c_str(), &st) != 0 || (st.st_mode & 0555) == 0555)
        return;

    SystemCreds creds(getpid());
    if (chmod(path.c_str(), (st.st_mode & 07777) | 0555) != 0)
        logf("%s has mode %04o and it cannot be changed: %s", path.c_str(),
             (unsigned)(st.st_mode & 07777), strerror(errno));
}

void follow_parts(const Target& target, const std::string& plugin, Progress& progress)
{
    if (progress.parts.empty() || now_ms() < progress.next_at_ms)
        return;
    progress.next_at_ms = now_ms() + kPartCheckMs;

    const char* part = file_name(progress.parts.front().c_str());
    long elapsed = now_ms() - progress.finished_ms;
    uint32_t handle = 0;

    if (find_module_handle(target.pid, part, handle) == 0)
    {
        logf("[%s] %s has loaded %s, seen after %ld ms at %#lx", target.title.c_str(), file_name(plugin.c_str()),
             part, elapsed, (unsigned long)kernel_dynlib_mapbase_addr(target.pid, handle));
        progress.part_missing.clear();
        progress.parts.erase(progress.parts.begin());
    }
    else if (elapsed >= kPartWaitMs)
    {
        logf("[%s] %s has not loaded %s in %ld s", target.title.c_str(), file_name(plugin.c_str()), part,
             kPartWaitMs / 1000);
        notify("[PLOADER] %s is in the game, but %s did not follow", file_name(plugin.c_str()), part);
        progress.part_missing = part;
        progress.parts.clear();
    }
}

const char* explain_load_error(uint32_t code)
{
    switch (code)
    {
        case 0x80020002:
            return "the game cannot see the file";
        case 0x80020008:
            return "not a plugin this game can use, wrong format or not signed";
        case 0x8002000C:
            return "the game is out of memory";
        case 0x8002000D:
            return "the console denied access to the file";
        case 0x80020016:
            return "the game is not ready";
        default:
            return "the console refused it";
    }
}

static std::string sfo_text(const std::string& sfo, const char* wanted)
{
    auto number = [&](size_t at, size_t size) {
        uint32_t value = 0;
        if (at + size <= sfo.size())
            memcpy(&value, sfo.data() + at, size);
        return (size_t)value;
    };

    if (sfo.compare(0, 4, std::string("\0PSF", 4)) != 0)
        return {};

    for (size_t i = 0; i < number(0x10, 4) && i < 256; i++)
    {
        size_t entry = 0x14 + i * 16;
        size_t key = number(0x08, 4) + number(entry, 2);
        size_t value = number(0x0c, 4) + number(entry + 12, 4);
        size_t length = number(entry + 4, 4);

        if (key < sfo.size() && strcmp(sfo.c_str() + key, wanted) == 0 && value <= sfo.size())
            return std::string(sfo.c_str() + value, strnlen(sfo.c_str() + value, std::min(length, sfo.size() - value)));
    }
    return {};
}

std::string game_version(const std::string& title)
{
    for (const char* dir : kGameInfoDirs)
    {
        std::ifstream file(dir + title + "/param.sfo", std::ios::binary);
        std::string sfo((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        std::string version = sfo_text(sfo, "APP_VER");

        if (!version.empty())
            return version[0] == '0' ? version.substr(1) : version;
    }
    return {};
}
