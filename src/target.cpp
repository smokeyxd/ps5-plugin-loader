#include "target.hpp"
#include "config.hpp"
#include "deps.hpp"
#include "plugin.hpp"
#include "process.hpp"
#include "report.hpp"
#include "sandbox.hpp"
#include "util.hpp"
#include <algorithm>

std::list<Target> g_targets;
long g_next_heartbeat_ms = 0;
int g_dump_count = 0;

static const char* const kObservedModules[] = {
    "eboot.bin", "/app0/eboot.bin", "libkernel.sprx", "libkernel_sys.sprx", "libkernel.prx", "libc.prx", "libc.sprx", "libSceLibcInternal.sprx", "libSceFios2.prx", "libSceNet.sprx", "libScePad.sprx", "libSceSysmodule.sprx", "libSceUserService.sprx", "libSceSystemService.sprx", "libSceAppContent.sprx",
};
static_assert(sizeof(kObservedModules) / sizeof(kObservedModules[0]) <= 31, "too many observed modules for the bitmask");

void target_log_modules(Target& target, long now)
{
    constexpr size_t kCount = sizeof(kObservedModules) / sizeof(kObservedModules[0]);
    unsigned int seen = target.modules_seen;

    for (size_t i = 0; i < kCount; i++)
    {
        unsigned int bit = 1u << i;

        if (seen & bit)
            continue;

        uint32_t handle = 0;
        if (kernel_dynlib_handle(target.pid, kObservedModules[i], &handle) != 0 || handle == 0)
            continue;
        intptr_t base = kernel_dynlib_mapbase_addr(target.pid, handle);
        if (base <= 0)
            continue;

        seen |= bit;
        logf("[%s] module: %s handle=%u base=%#lx at +%ld ms (absolute "
             "%ld ms, pid %d)",
             target.title.c_str(), kObservedModules[i], handle, (unsigned long)base, now - target.detected_ms, now, (int)target.pid);
    }
    target.modules_seen = seen;
}

int target_observe(pid_t pid)
{
    int observed = 0;

    if (pid <= 1)
        return 0;
    if (is_game_process(pid))
        observed |= 1 << 0;
    if (kernel_dynlib_mapbase_addr(pid, 0) > 0)
        observed |= 1 << 1;
    if (named_module_is_mapped(pid, "eboot.bin"))
        observed |= 1 << 2;
    if (named_module_is_mapped(pid, "/app0/eboot.bin"))
        observed |= 1 << 3;
    if (named_module_is_mapped(pid, "/app0/sce_module/libSceFios2.prx"))
        observed |= 1 << 4;
    if (named_module_is_mapped(pid, "libSceNet.sprx"))
        observed |= 1 << 5;
    return observed;
}

std::string target_observe_text(int observed)
{
    return format("name=%d main=%d eboot=%d path=%d app=%d net=%d", !!(observed & (1 << 0)), !!(observed & (1 << 1)), !!(observed & (1 << 2)), !!(observed & (1 << 3)), !!(observed & (1 << 4)), !!(observed & (1 << 5)));
}

Target* find_target(pid_t pid)
{
    for (Target& target : g_targets)
        if (target.pid == pid)
            return &target;
    return nullptr;
}

void seen_insert(std::unordered_set<pid_t>& seen, pid_t pid)
{
    if ((int)seen.size() >= kMaxSeenPids)
        seen.erase(seen.begin());
    seen.insert(pid);
}

void add_target(pid_t pid, const std::string& title)
{
    if ((int)g_targets.size() >= kMaxTrackedTargets)
        return;

    Target target;
    target.pid = pid;
    target.title = title;
    target.version = game_version(title);
    target.detected_ms = now_ms();
    g_targets.push_back(target);

    log_target(target);
    if (!collect_plugins(title).empty())
        notify("[PLOADER] %s Detected!", title.c_str());
}

void log_target(const Target& target)
{
    logf("[%s] pid %d%s%ld ms (process \"%s\", main=%#lx, game version %s)", target.title.c_str(), target.pid, kLogGameFound, target.detected_ms - g_log_start_ms, process_name(target.pid).c_str(), (unsigned long)kernel_dynlib_mapbase_addr(target.pid, 0), target.version.empty() ? "unknown" : target.version.c_str());

    for (const ResolvedPlugin& plugin : collect_plugins(target.title))
    {
        auto known = target.progress.find(plugin.path);
        logf("[%s] switched on: %s, waits %g s, %s%s%s", target.title.c_str(), file_name(plugin.path.c_str()), plugin.delay_ms / 1000.0, plugin.blocking ? "blocking" : plugin.main_thread ? "main thread" : "new thread", plugin.full_data ? ", full access to /data" : "", known == target.progress.end() ? "" : format(", %s", known->second.note.c_str()).c_str());
    }
}

void detect_targets(std::unordered_set<pid_t>& seen)
{
    for (pid_t pid : collect_process_ids())
    {
        if (seen.count(pid) || find_target(pid))
            continue;

        std::string title;
        if (read_app_title_id(pid, title) != 0)
            continue;
        if (!is_game_title(title))
            seen_insert(seen, pid);
        else if (is_game_process(pid))
            add_target(pid, title);
    }
}

void drop_dead_targets()
{
    g_targets.erase(std::remove_if(g_targets.begin(), g_targets.end(),
                                   [](Target& target) {
        bool alive = process_is_alive(target.pid);
        if (!alive)
        {
            g_last_end = describe_end(target);
            logf("[%s] pid %d is gone. %s", target.title.c_str(), target.pid, end_text(g_last_end).c_str());
            release_target_data_mount(target);
        }
        return !alive;
    }),
                    g_targets.end());
}

void release_target_data_mount(Target& target)
{
    unmount_data_mounts(target.title, target.data_mounts, target.data_mounted);
}

void heartbeat()
{
    long now = now_ms();
    if (!g_options.verbose || now < g_next_heartbeat_ms)
        return;
    g_next_heartbeat_ms = now + 1000;

    for (const Target& target : g_targets)
    {
        for (const ResolvedPlugin& plugin : collect_plugins(target.title))
        {
            auto known = target.progress.find(plugin.path);
            if (known == target.progress.end() || known->second.state != kStatePending)
                continue;

            std::string next = format("%s (%+ld ms, %s)", file_name(plugin.path.c_str()), target.ready_ms < 0 ? 0L : target.ready_ms + plugin.delay_ms - now, dependencies_text(target.pid, plugin.path).c_str());

            logf("heartbeat: [%s] pid %d up +%ld ms, ready=%d, main=%#lx, next=%s", target.title.c_str(), target.pid, now - target.detected_ms, target.ready_ms >= 0, (unsigned long)kernel_dynlib_mapbase_addr(target.pid, 0), next.c_str());
        }
    }
}
