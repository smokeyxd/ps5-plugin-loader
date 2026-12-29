#include "process.hpp"
#include <sys/user.h>

bool process_is_alive(pid_t pid)
{
    if (pid <= 1)
        return false;
    if (kill(pid, 0) == 0)
        return true;
    return errno == EPERM;
}

int read_app_title_id(pid_t pid, std::string& out)
{
    AppInfo info = {};

    // Some firmwares fill in the title and still return an error.
    sceKernelGetAppInfo(pid, &info);

    size_t length = strnlen(info.title_id, sizeof(info.title_id));
    if (length == 0)
        return -1;

    out.assign(info.title_id, length);
    return 0;
}

std::string process_name(pid_t pid)
{
    char name[0x20] = {};

    if (sceKernelGetProcessName(pid, name) != 0)
        return {};
    return name;
}

// On the PS5 a process is called like the thread that named itself last (PS5Upload measured
// that), so a running game can have any name. Its main file stays the same, and helpers with
// the game's title have another one.
bool is_game_process(pid_t pid)
{
    char path[256] = {};

    return process_name(pid) == "eboot.bin" || (kernel_dynlib_path(pid, 0, path, sizeof(path)) == 0 && strcmp(file_name(path), "eboot.bin") == 0);
}

std::vector<pid_t> collect_process_ids()
{
    int mib[4] = {1, 14, 8, 0};
    size_t size = 0;

    if (sysctl(mib, 4, nullptr, &size, nullptr, 0) < 0)
        return {};

    std::vector<uint8_t> buffer(size > 4096 ? size : 4096);

    if (sysctl(mib, 4, buffer.data(), &size, nullptr, 0) < 0)
        return {};

    std::vector<pid_t> pids;
    uint8_t* begin = buffer.data();
    uint8_t* end = begin + size;

    for (uint8_t* entry = begin; entry + 0x4C <= end;)
    {
        int length = *(int*)entry;
        if (length < 0x4C || entry + length > end)
            break;

        pid_t pid = *(pid_t*)(entry + 0x48);
        if (pid > 1)
            pids.push_back(pid);
        entry += length;
    }
    return pids;
}

time_t process_start_time(pid_t pid)
{
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    std::vector<struct kinfo_proc> info(2);
    size_t size = info.size() * sizeof(info[0]);

    if (sysctl(mib, 4, info.data(), &size, nullptr, 0) < 0 || size < offsetof(struct kinfo_proc, ki_start) + sizeof(info[0].ki_start) || info[0].ki_pid != pid)
        return 0;
    return info[0].ki_start.tv_sec;
}

std::vector<std::string> module_name_candidates(const std::string& path)
{
    std::string base = file_name(path.c_str());
    std::vector<std::string> candidates = {base, path};
    size_t dot = base.rfind('.');

    if (dot != std::string::npos && dot > 0)
    {
        std::string stem = base.substr(0, dot);
        std::string extension = base.substr(dot);

        candidates.push_back(stem);
        candidates.push_back(stem + (iequals(extension, ".prx") ? ".sprx" : ".prx"));
    }

    std::vector<std::string> names;
    for (const std::string& name : candidates)
        if (!name.empty() && std::find(names.begin(), names.end(), name) == names.end())
            names.push_back(name);
    return names;
}

int find_module_handle(pid_t pid, const std::string& path, uint32_t& out_handle)
{
    for (const std::string& name : module_name_candidates(path))
    {
        uint32_t handle = 0;
        if (kernel_dynlib_handle(pid, name.c_str(), &handle) == 0 && handle != 0)
        {
            out_handle = handle;
            return 0;
        }
    }
    return -1;
}

bool module_loaded(pid_t pid, const char* name)
{
    uint32_t handle = 0;
    return find_module_handle(pid, name, handle) == 0;
}

bool named_module_is_mapped(pid_t pid, const char* name)
{
    uint32_t handle = 0;

    if (find_module_handle(pid, name, handle) != 0)
        return 0;
    return kernel_dynlib_mapbase_addr(pid, handle) > 0;
}
