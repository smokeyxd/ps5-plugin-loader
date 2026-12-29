#include "util.hpp"

bool path_exists(const std::string& path)
{
    struct stat st;
    return stat(path.c_str(), &st) == 0;
}

bool read_whole_file(const std::string& path, std::string& data)
{
    std::ifstream file(path, std::ios::binary);

    data.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
    return file.good() || file.eof();
}

std::vector<std::string> list_dir(const std::string& path)
{
    std::vector<std::string> names;
    DIR* d = opendir(path.c_str());

    if (!d)
        return names;

    while (struct dirent* ent = readdir(d))
    {
        std::string name = ent->d_name;
        if (name != "." && name != "..")
            names.push_back(name);
    }
    closedir(d);

    std::sort(names.begin(), names.end());
    return names;
}

std::string lower(std::string text)
{
    for (char& c : text)
        c = (char)tolower((unsigned char)c);
    return text;
}

bool is_plugin_file(const std::string& name)
{
    return name[0] != '.' && (has_extension(name, ".prx") || has_extension(name, ".sprx"));
}

bool is_game_title(const std::string& title)
{
    if (title.size() != 9)
        return false;

    for (size_t i = 0; i < title.size(); i++)
    {
        if (i < 4 ? !isupper((unsigned char)title[i]) : !isdigit((unsigned char)title[i]))
            return false;
    }
    return title.compare(0, 4, "NPXS") != 0;
}

std::string firmware_text()
{
    uint32_t version = kernel_get_fw_version();
    return format("%x.%02x", version >> 24, (version >> 16) & 0xff);
}

bool is_kernel_address(uint64_t address)
{
    return address >= 0xffff800000000000ULL;
}
