#include "menus.hpp"
#include "addresses.hpp"
#include "remote.hpp"
#include "sandbox.hpp"
#include "util.hpp"

constexpr uint32_t kNoFunction = 0xdeadbeef;
constexpr uint64_t kMarkStart = 0xcbf29ce484222325;
constexpr long kSettledMs = 250;
constexpr long kDownloadWaitMs = 300000;
constexpr long kHookCheckMs = 500;
constexpr long kHookWaitMs = 90000;

static uint64_t add_to_mark(uint64_t mark, const char* data, size_t size)
{
    for (size_t i = 0; i < size; i++)
        mark = (mark ^ (uint8_t)data[i]) * 0x100000001b3;
    return mark;
}

struct KnownMenu
{
    time_t mtime = 0;
    off_t size = -1;
    const KnownFile* file = nullptr;
    const KnownDownload* download = nullptr;
    const char* name = "";
};

// Cached, because the settings page asks every two seconds.
static const KnownMenu& known_menu(const std::string& path)
{
    static std::map<std::string, KnownMenu> all;
    KnownMenu& menu = all[path];
    struct stat st;
    std::string data;

    if (stat(path.c_str(), &st) != 0)
        return menu = KnownMenu();
    if (menu.size == st.st_size && menu.mtime == st.st_mtime)
        return menu;

    menu = KnownMenu();
    menu.size = st.st_size;
    menu.mtime = st.st_mtime;
    if (!read_whole_file(path, data))
        return menu;

    for (const KnownFile& known : kKnownFiles)
    {
        if (data.size() == known.size && add_to_mark(kMarkStart, data.data(), data.size()) == known.mark)
        {
            menu.file = &known;
            menu.name = known.name;
        }
    }
    for (const KnownDownload& known : kKnownDownloads)
    {
        if (data.find(known.path) != std::string::npos)
        {
            menu.download = &known;
            menu.name = known.name;
        }
    }
    return menu;
}

const char* known_menu_name(const std::string& path)
{
    return known_menu(path).name;
}

// The Synapse patch, the list is in addresses.hpp. Synapse expects GTA at 0x400000,
// but on 14.xx the game is somewhere else at every start and Synapse crashes. The
// XOR only changes the address, whatever the file has it mixed with.
static bool correct_addresses(std::string& data, const KnownFile& known, uint32_t moved)
{
    if (data.size() != known.size || known.swap_at + known.swap_size > data.size())
        return false;
    memcpy(&data[known.swap_at], known.swap, known.swap_size);

    for (size_t i = 0; i < known.count; i++)
    {
        bool subtracted = (known.places[i].at & kSubtracted) != 0;
        uint32_t at = known.places[i].at & ~kSubtracted;
        uint32_t value = known.places[i].value;
        uint32_t right = subtracted ? value - moved : value + moved;
        uint32_t stored = 0;

        // These instructions can't hold an address above 2 GB.
        if (at + sizeof(stored) > data.size() || (right >> 31) != (subtracted ? 1u : 0u))
            return false;
        memcpy(&stored, &data[at], sizeof(stored));
        stored ^= value ^ right;
        memcpy(&data[at], &stored, sizeof(stored));
    }
    return true;
}

// Some menus look for themselves by name, so the copy keeps it.
static std::string write_copy(const std::string& path, const std::string& data)
{
    SystemCreds creds(getpid());
    std::string folder = std::string(kPluginDir) + ".ploader";
    std::string copy = folder + "/" + file_name(path.c_str());

    mkdir(folder.c_str(), 0777);
    chmod(folder.c_str(), 0777);

    int fd = open(copy.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0)
        return {};
    bool written = write(fd, data.data(), data.size()) == (ssize_t)data.size() && fchmod(fd, 0777) == 0;
    return close(fd) == 0 && written ? copy : std::string();
}

bool choose_file(const Target& target, const ResolvedPlugin& plugin, Progress& progress, std::string& path)
{
    intptr_t base = kernel_dynlib_mapbase_addr(target.pid, 0);
    const KnownFile* known = plugin.fix_addresses ? known_menu(plugin.path).file : nullptr;
    std::string data;

    if (known && base > 0 && base != kPs4GameBase && progress.copy.empty())
    {
        uint32_t moved = (uint32_t)(base - kPs4GameBase);

        if (!read_whole_file(plugin.path, data) || !correct_addresses(data, *known, moved))
        {
            logf("[%s] the addresses in %s could not be corrected", target.title.c_str(), plugin.path.c_str());
            return false;
        }
        progress.copy = write_copy(plugin.path, data);
        if (progress.copy.empty())
        {
            logf("[%s] no copy of %s: %s", target.title.c_str(), plugin.path.c_str(), strerror(errno));
            return false;
        }
        logf("[%s] %s is %s, made for a game at 0x400000: loading a copy with %zu addresses moved by %#x",
             target.title.c_str(), file_name(plugin.path.c_str()), known->name, known->count, moved);
    }
    path = progress.copy.empty() ? plugin.path : progress.copy;
    return true;
}

static bool correct_download(std::string& data, const KnownDownload& known, uint32_t moved)
{
    std::vector<uint32_t> places(known.places, known.places + known.count);
    uint64_t mark = kMarkStart;

    for (size_t i = 0; i < known.table_count; i++)
        places.push_back(known.table + (uint32_t)i * 16);
    if (data.size() != known.size)
        return false;
    for (uint32_t at : places)
        mark = add_to_mark(mark, &data[at], sizeof(uint32_t));
    if (mark != known.mark)
        return false;

    for (uint32_t at : places)
    {
        uint32_t value = 0;

        memcpy(&value, &data[at], sizeof(value));
        if (value == kNoFunction)
            continue;
        value += moved;
        if (value >> 31)
            return false;
        memcpy(&data[at], &value, sizeof(value));
    }
    for (const AddressPlace& end : known.ends)
    {
        uint32_t value = end.value + moved;

        if (value >> 31)
            return false;
        memcpy(&data[end.at], &value, sizeof(value));
    }
    for (size_t i = 0; i < known.patch_count; i++)
        memcpy(&data[known.patches[i].at], known.patches[i].bytes, known.patches[i].size);
    return true;
}

// What's there before the plugin starts is left over from an earlier start.
void expect_download(const Target& target, const ResolvedPlugin& plugin, Progress& progress)
{
    const KnownDownload* known = plugin.fix_addresses ? known_menu(plugin.path).download : nullptr;
    intptr_t base = kernel_dynlib_mapbase_addr(target.pid, 0);
    struct stat st;

    progress.download = nullptr;
    if (!known || base <= 0 || base == kPs4GameBase)
        return;

    progress.download = known;
    if (stat(known->path, &st) == 0)
    {
        progress.download_mtime = st.st_mtime;
        progress.download_size = st.st_size;
    }
    if (std::find(progress.parts.begin(), progress.parts.end(), known->path) == progress.parts.end())
        progress.parts.push_back(known->path);
    logf("[%s] %s downloads %s, its addresses get corrected once it's there", target.title.c_str(),
         file_name(plugin.path.c_str()), known->path);
}

// Cyprus saves its download with write access for the game only, and on the PS5 not
// even root gets past that.
static int open_download(const Target& target, const std::string& path, const struct stat& st)
{
    int fd = open(path.c_str(), O_WRONLY);
    if (fd >= 0)
        return fd;

    logf("[%s] %s belongs to user %d with rights %o, opening it up", target.title.c_str(), path.c_str(),
         (int)st.st_uid, (unsigned)(st.st_mode & 07777));
    if (chmod(path.c_str(), 0777) == 0)
        fd = open(path.c_str(), O_WRONLY);
    if (fd < 0 && kernel_set_ucred_uid(getpid(), st.st_uid) == 0)
        fd = open(path.c_str(), O_WRONLY);
    return fd;
}

// Returns true while it has to be called often: the download gets loaded half a second
// after it was written.
bool follow_download(const Target& target, Progress& progress)
{
    const KnownDownload* known = progress.download;
    struct stat st;

    if (!known)
        return false;

    bool expected = now_ms() - progress.finished_ms < kDownloadWaitMs;
    std::string path = known->path;
    if (stat(path.c_str(), &st) != 0)
        return expected;
    if (st.st_mtime != progress.download_mtime || st.st_size != progress.download_size)
    {
        progress.download_mtime = st.st_mtime;
        progress.download_size = st.st_size;
        progress.download_changed_ms = now_ms();
    }
    if (progress.download_changed_ms == 0)
        return expected;

    long started = now_ms();
    uint32_t moved = (uint32_t)(kernel_dynlib_mapbase_addr(target.pid, 0) - kPs4GameBase);
    std::string data;

    if ((size_t)st.st_size == known->size && read_whole_file(path, data) && correct_download(data, *known, moved))
    {
        SystemCreds creds(getpid());
        int fd = open_download(target, path, st);
        bool written = fd >= 0 && pwrite(fd, data.data(), data.size(), 0) == (ssize_t)data.size();
        int error = errno;

        if (fd >= 0)
            close(fd);
        progress.download = nullptr;
        progress.download_corrected = written;
        if (written && known->hook)
        {
            progress.hooking = known;
            progress.hook_since_ms = now_ms();
        }
        if (written)
            logf("[%s] %s is there: moved %zu addresses in it by %#x in %ld ms", target.title.c_str(), known->path,
                 known->count + known->table_count, moved, now_ms() - started);
        else
        {
            progress.download_problem = format("ploader couldn't correct %s: %s", file_name(known->path), strerror(error));
            logf("[%s] cannot write %s: %s", target.title.c_str(), path.c_str(), strerror(error));
            notify("[PLOADER] %s", progress.download_problem.c_str());
        }
        return false;
    }

    if (now_ms() - progress.download_changed_ms >= kSettledMs)
    {
        progress.download_changed_ms = 0;
        logf("[%s] ploader doesn't know this version of %s (%ld bytes), its addresses stay as they are",
             target.title.c_str(), known->path, (long)st.st_size);
        progress.download_problem = format("ploader can't correct this version of %s yet", file_name(known->path));
        notify("[PLOADER] %s", progress.download_problem.c_str());
    }
    return true;
}

// "Loaded" doesn't mean that the menu runs: that only starts with its first hook, and
// when that one fails there's no message about it.
void follow_hook(const Target& target, Progress& progress)
{
    if (!progress.hooking || now_ms() < progress.hook_next_ms)
        return;
    progress.hook_next_ms = now_ms() + kHookCheckMs;

    const KnownDownload& known = *progress.hooking;
    intptr_t at = kernel_dynlib_mapbase_addr(target.pid, 0) - kPs4GameBase + known.hook;
    std::string code(8, '\0');

    if (remote_read_running(target.pid, at, &code[0], code.size()) != 0)
        return;
    if (progress.hook_code.empty())
        progress.hook_code = code;

    long elapsed = now_ms() - progress.hook_since_ms;
    if (code != progress.hook_code)
    {
        logf("[%s] %s has hooked into the game after %ld ms, open it with %s", target.title.c_str(), known.name,
             elapsed, known.keys);
        notify("[PLOADER] %s is ready. Open it with %s", known.name, known.keys);
        progress.hooking = nullptr;
    }
    else if (elapsed >= kHookWaitMs)
    {
        logf("[%s] %s is loaded, but it hasn't hooked into the game in %ld s", target.title.c_str(), known.name,
             kHookWaitMs / 1000);
        notify("[PLOADER] %s is loaded, but it didn't get into the game", known.name);
        progress.hooking = nullptr;
    }
}
