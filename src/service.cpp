#include "service.hpp"
#include "config.hpp"
#include "cusa.hpp"
#include "deps.hpp"
#include "menus.hpp"
#include "plugin.hpp"
#include "ppsa.hpp"
#include "process.hpp"
#include "remote.hpp"
#include "sandbox.hpp"
#include "settings.hpp"
#include "target.hpp"
#include "tile.hpp"
#include "trace.hpp"
#include "util.hpp"
#include "watch.hpp"
#include "web.hpp"

#include <algorithm>
#include <set>
#include <sys/file.h>

constexpr long kConfigCheckMs = 1000;
constexpr long kSearchTickMs = 250;
constexpr long kPlayTickMs = 500;
constexpr long kPlayScanMs = 2000;
constexpr long kTraceTickMs = 10;
constexpr int kLoadAttempts = 5;
constexpr int kNotReadyLimit = 60;
constexpr uint32_t kErrorBadFormat = 0x80020008;

volatile sig_atomic_t g_stop = 0;

static int g_lock = -1;
static bool g_took_over = false;

void dump_processes()
{
    std::vector<pid_t> pids = collect_process_ids();

    logf("process scan #%d: %d process(es)", g_dump_count, (int)pids.size());

    for (pid_t pid : pids)
    {
        AppInfo info = {};
        int rc = sceKernelGetAppInfo(pid, &info);
        char title[17] = {};

        if (rc == 0)
            memcpy(title, info.title_id, sizeof(info.title_id));

        std::string name = process_name(pid);
        std::string plugins = "-";

        if (title[0] != '\0')
            plugins = collect_plugins(title).empty() ? "none" : "configured";

        logf("  pid %5d %-24s appinfo=%d app_id=%d type=%d title=%s plugins=%s", (int)pid, name.empty() ? "?" : name.c_str(), rc, rc == 0 ? (int)info.app_id : -1, rc == 0 ? (int)info.app_type : -1, title[0] ? title : "-", plugins.c_str());
    }
}

static bool wait_for_dependencies(const Target& target, Progress& progress, const ResolvedPlugin& plugin, long now)
{
    std::vector<std::string> missing;
    int missing_count = missing_dependencies(target.pid, plugin.path, missing);

    if (missing_count > 0)
    {
        if (progress.dep_missing.empty())
        {
            progress.dep_since_ms = now;
            progress.dep_gave_up = false;
        }
        if (progress.dep_missing != missing)
        {
            progress.dep_missing = missing;
            logf("[%s] %s: waiting for %d of %d libraries the plugin "
                 "declares: %s",
                 target.title.c_str(), plugin.path.c_str(), missing_count, (int)plugin_deps(plugin.path).declared.size(), join_names(missing).c_str());
        }

        if (!progress.dep_gave_up && now - progress.dep_since_ms < kDepWaitMs)
            return true;
        if (!progress.dep_gave_up)
        {
            logf("[%s] %s: still missing %s after %ld ms; injecting "
                 "anyway (the title may trap on the first import call)",
                 target.title.c_str(), plugin.path.c_str(), join_names(missing).c_str(), kDepWaitMs);
            progress.dep_gave_up = true;
        }
    }
    else if (!progress.dep_missing.empty())
    {
        logf("[%s] %s: all declared libraries are loaded", target.title.c_str(), plugin.path.c_str());
        progress.dep_missing.clear();
    }
    return false;
}

static void finish_plugin(const Target& target, const ResolvedPlugin& plugin, Progress& progress, PluginState state, const std::string& note)
{
    progress.state = state;
    progress.note = note;
    progress.finished_ms = now_ms();
    progress.dep_missing.clear();
    progress.dep_gave_up = false;
    logf("[%s] %s -> %s", target.title.c_str(), plugin.path.c_str(), note.c_str());
    notify("[PLOADER] %s: %s", file_name(plugin.path.c_str()), note.c_str());
}

// Once per start of the game, before the first attempt.
static void prepare_plugin(const Target& target, const ResolvedPlugin& plugin, Progress& progress)
{
    FileCheck check = check_plugin_file(plugin.path, target.title);
    const char* name = file_name(plugin.path.c_str());

    if (!check.problem.empty())
        logf("[%s] %s: %s", target.title.c_str(), plugin.path.c_str(), check.problem.c_str());
    if (check.data_paths.empty())
        logf("[%s] %s names nothing in /data", target.title.c_str(), plugin.path.c_str());
    for (const std::string& path : check.data_paths)
        logf("[%s] %s names %s%s", target.title.c_str(), name, path.c_str(), path_exists(path) ? "" : " (not there)");

    progress.prepared = true;
    progress.problem = check.problem;
    progress.absent = absent_folders(check.data_paths);
    progress.parts = named_parts(check.data_paths, plugin.path);
    make_loadable(plugin.path);
    if (!plugin.full_data)
        open_plugin_folders(check.data_paths);
    if (!is_ppsa_title(target.title))
        expect_download(target, plugin, progress);
}

static void service_plugin(Target& target, const ResolvedPlugin& plugin, Progress& progress)
{
    long now = now_ms();
    bool ppsa = is_ppsa_title(target.title);

    if (plugin_is_loaded(target.pid, plugin.path))
    {
        finish_plugin(target, plugin, progress, kLoaded, "already loaded");
        return;
    }
    if (!path_exists(plugin.path))
    {
        finish_plugin(target, plugin, progress, kFailed, "file not found");
        return;
    }

    intptr_t load_fn = 0;
    intptr_t pthread_fn = 0;
    bool loader_ready = loader_is_up(target.pid, load_fn, pthread_fn);
    int load_up = load_fn != 0;
    int pthread_up = pthread_fn != 0;

    if (load_up != target.load_up || pthread_up != target.pthread_up)
    {
        target.load_up = load_up;
        target.pthread_up = pthread_up;
        logf("[%s] loader state: load=%d pthread=%d (title loader %s)", target.title.c_str(), load_up, pthread_up, loader_ready ? "ready" : "not up yet");
    }

    if (!loader_ready && now - target.ready_ms < kImageWaitMs)
    {
        progress.next_at_ms = now + kRetryMs;
        return;
    }
    if (wait_for_dependencies(target, progress, plugin, now))
    {
        progress.next_at_ms = now + kRetryMs;
        return;
    }

    if (!progress.prepared)
        prepare_plugin(target, plugin, progress);
    if (ppsa && !progress.problem.empty())
    {
        finish_plugin(target, plugin, progress, kFailed, progress.problem);
        return;
    }
    if (plugin.full_data && !progress.data_opened)
    {
        open_all_data();
        progress.data_opened = true;
    }

    int attempt = progress.attempts + progress.refusals + 1;
    if (!ppsa || attempt == 1)
        watch_start(target.pid, file_name(plugin.path.c_str()));

    CusaOutcome outcome;
    LoadReport& report = outcome.report;
    if (ppsa)
    {
        report.result = ppsa_inject(target.pid, target.title, plugin.path);
        report.note = report.result == LoadResult::Again ? "waiting for the game to read the controller" : "it could not be mapped into the game, the log says why";
    }
    else
    {
        ResolvedPlugin chosen = plugin;
        if (!choose_file(target, plugin, progress, chosen.path))
        {
            finish_plugin(target, plugin, progress, kFailed, "a copy with corrected addresses could not be made");
            return;
        }
        outcome = cusa_inject(target, chosen, attempt);
        if (!outcome.reason.empty())
            report.note = outcome.reason;
        if (outcome.retryable)
            report.result = LoadResult::Refused;
    }

    if (report.result == LoadResult::Confirmed || report.result == LoadResult::Started)
    {
        std::string note = report.result == LoadResult::Confirmed ? "loaded" : report.note;

        if (report.entry_called && report.entry_result != 0)
            note += format(", but its plugin_load returned %lld", (long long)report.entry_result);
        if (!progress.absent.empty())
            note += format(". It also looks for %s, which is not on the PS5", progress.absent.c_str());
        finish_plugin(target, plugin, progress, report.result == LoadResult::Confirmed ? kLoaded : kStarted, note);

        if (g_options.expose_data && !target.data_repaired)
        {
            repair_target_data(target.pid);
            target.data_repaired = true;
        }
        return;
    }

    if (!progress.problem.empty() && report.error && report.result != LoadResult::Again)
        report.note = format("%s (%#x)", progress.problem.c_str(), report.error);
    progress.note = report.note;

    bool gone = !process_is_alive(target.pid);
    bool give_up = gone || outcome.restore_failed || report.result == LoadResult::Failed || report.error == kErrorBadFormat;
    if (report.result == LoadResult::Again)
        give_up = ++progress.refusals >= (ppsa ? kMaxRefusals : kNotReadyLimit) || give_up;
    else
        give_up = ++progress.attempts >= kLoadAttempts || give_up;

    if (give_up)
    {
        progress.took_game_down = gone;
        finish_plugin(target, plugin, progress, kFailed, report.note);
        return;
    }

    long base = ppsa ? kRetryMs : plugin.blocking ? kBlockingRetryMs : kSlowRetryMs;
    long retry_ms = std::min(base << std::min(progress.refusals / 8, 6), kSlowRetryMs);
    logf("[%s] %s: %s (attempt %d), retrying in %ld ms", target.title.c_str(), plugin.path.c_str(), report.note.c_str(), attempt, retry_ms);
    progress.next_at_ms = now_ms() + retry_ms;
}

// A plugin can't be taken out of a running game, so a different one waits for the next
// start instead of going in on top.
bool has_leftovers(const Target& target, const std::vector<ResolvedPlugin>& plugins)
{
    for (const auto& entry : target.progress)
    {
        bool wanted = std::any_of(plugins.begin(), plugins.end(),
                                  [&](const ResolvedPlugin& plugin) { return iequals(plugin.path, entry.first); });

        if (!wanted && (entry.second.state == kLoaded || entry.second.state == kStarted))
            return true;
    }
    return false;
}

static bool mount_data(Target& target, const std::vector<ResolvedPlugin>& plugins)
{
    bool wanted = g_options.expose_data || std::any_of(plugins.begin(), plugins.end(),
                                                       [](const ResolvedPlugin& plugin) { return plugin.full_data; });

    if (!wanted || target.data_mounted || target.bind_passes >= kBindPasses)
        return true;
    if (now_ms() < target.mount_retry_at_ms)
        return false;

    std::vector<std::string> mounts;
    if (mount_system_data(target.pid, target.title, mounts))
    {
        target.data_mounted = true;
        target.data_mounts = mounts;
    }
    else if (target.bind_passes + 1 == kBindPasses)
    {
        logf("[%s] /data mirror unavailable; plugins "
             "use the transient sandbox escape instead",
             target.title.c_str());
    }
    target.bind_passes++;
    target.mount_retry_at_ms = now_ms() + kBindRetryMs;
    return target.data_mounted || target.bind_passes >= kBindPasses;
}

// Returns true while something is about to happen, then it's called more often.
bool service_targets()
{
    bool busy = false;

    for (Target& target : g_targets)
    {
        std::vector<ResolvedPlugin> plugins = collect_plugins(target.title);
        if (plugins.empty())
            continue;

        if (target.ready_ms < 0)
        {
            long now = now_ms();
            int observed = target_observe(target.pid);

            if (observed != target.observed)
            {
                target.observed = observed;
                logf("[%s] image now %s", target.title.c_str(), target_observe_text(observed).c_str());
            }

            bool ready = is_ppsa_title(target.title) ? ppsa_target_ready(target.pid) : cusa_target_ready(target.pid);

            if (!ready && now - target.detected_ms < kImageWaitMs)
            {
                busy = true;
                continue;
            }
            target.ready_ms = now;
            if (ready)
                logf("[%s] image ready +%ld ms after detection (absolute "
                     "%ld ms): the delay clocks start now. The game is at %#lx",
                     target.title.c_str(), now - target.detected_ms, now, (unsigned long)kernel_dynlib_mapbase_addr(target.pid, 0));
            else
                logf("[%s] no image evidence after %ld ms; trying anyway", target.title.c_str(), kImageWaitMs);
        }

        if (!mount_data(target, plugins))
        {
            busy = true;
            continue;
        }

        for (auto& entry : target.progress)
        {
            if (entry.second.state != kLoaded && entry.second.state != kStarted)
                continue;
            busy = follow_download(target, entry.second) || busy;
            follow_parts(target, entry.first, entry.second);
            follow_hook(target, entry.second);
        }

        bool leftovers = has_leftovers(target, plugins);
        for (const ResolvedPlugin& plugin : plugins)
        {
            Progress& progress = target.progress[plugin.path];

            if (plugin.full_data && !progress.data_opened && (progress.state == kLoaded || progress.state == kStarted))
            {
                open_all_data();
                progress.data_opened = true;
            }
            if (progress.state != kStatePending || (leftovers && !progress.right_away))
                continue;
            if (g_options.verbose && !busy)
                target_log_modules(target, now_ms());
            busy = true;

            long now = now_ms();
            if ((!progress.right_away && now < target.ready_ms + plugin.delay_ms) || now < progress.next_at_ms)
                continue;

            service_plugin(target, plugin, progress);
            break;
        }
    }
    return busy;
}

pid_t read_lock_owner(const char* path)
{
    FILE* file = fopen(path, "r");
    if (!file)
        return 0;

    char text[32] = {};
    pid_t owner = 0;
    if (fgets(text, sizeof(text), file))
        owner = (pid_t)atoi(text);
    fclose(file);
    return owner;
}

// flock instead of only a file: the system releases it even after a crash.
static bool grab_lock()
{
    if (g_lock >= 0)
        close(g_lock);
    g_lock = open(kLockPath, O_RDWR | O_CREAT, 0666);
    return g_lock < 0 || flock(g_lock, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK;
}

// Versions up to 2.0 only leave a pid in the file. After a reboot another program
// can have that pid, but then it started later than the file was written.
static bool looks_like_an_old_copy(pid_t owner)
{
    struct stat st;

    if (owner <= 1 || owner == getpid() || stat(kLockPath, &st) != 0 || !process_is_alive(owner))
        return false;

    time_t started = process_start_time(owner);
    return started != 0 && started <= st.st_mtime + 2;
}

static bool wait_until_gone(pid_t pid, long ms)
{
    for (long until = now_ms() + ms; process_is_alive(pid) && now_ms() < until;)
        usleep(100000);
    return !process_is_alive(pid);
}

// Sending ploader again replaces the copy that is running.
bool acquire_lock()
{
    pid_t owner = read_lock_owner(kLockPath);
    bool old_copy = looks_like_an_old_copy(owner);
    bool held = !grab_lock();

    if (held || old_copy)
    {
        logf("asking the running copy (pid %d) to stop", owner);
        if (owner > 1)
            kill(owner, SIGTERM);
        if (!wait_until_gone(owner, 10000))
        {
            // It can be busy with a game for up to 30 s, and killing it then closes the game.
            notify("[PLOADER] Waiting for the running copy to stop");
            if (!wait_until_gone(owner, 25000) && read_lock_owner(kLockPath) == owner)
            {
                logf("it does not react, closing it by force");
                kill(owner, SIGKILL);
                wait_until_gone(owner, 3000);
            }
        }
        if (process_is_alive(owner) || !grab_lock())
        {
            logf("the running copy does not stop");
            return false;
        }
        g_took_over = true;
    }

    std::string text = format("%d\n", (int)getpid());
    if (g_lock < 0 || ftruncate(g_lock, 0) != 0 || write(g_lock, text.data(), text.size()) < 0)
        logf("cannot write %s (errno %d)", kLockPath, errno);
    return true;
}

void release_lock()
{
    if (read_lock_owner(kLockPath) == getpid())
        unlink(kLockPath);
    if (g_lock >= 0)
        close(g_lock);
}

void idle(long ms)
{
    long until = now_ms() + ms;

    for (long left = ms; left > 0 && !g_stop; left = until - now_ms())
    {
        if (web_wait(left))
            break;
    }
}

void log_header()
{
    time_t clock = time(nullptr);
    char stamp[32] = {};

    strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", gmtime(&clock));
    logf("%s", kLogSeparator);
    logf("ploader %s (sdk %s), firmware %s, pid %d, uid %d, %s UTC", PLOADER_VERSION, PLOADER_SDK, firmware_text().c_str(), (int)getpid(), (int)getuid(), stamp);
}

void log_clear()
{
    if (!g_log)
        return;
    fclose(g_log);
    g_log = fopen(kLogPath, "w");
    log_header();
    log_config();
    for (const Target& target : g_targets)
        log_target(target);
}

void announce(const std::string& text)
{
    int enabled = 0;
    std::set<std::string> titles;

    for (const PluginConfig& plugin : g_plugins)
    {
        if (!plugin_enabled(plugin) || plugin.title.empty())
            continue;
        enabled++;
        titles.insert(plugin.title == "*" ? "any game" : plugin.title);
    }

    std::string plugins = "no plugin is switched on";
    if (enabled > 0)
        plugins = format("%d plugin%s on for %s", enabled, enabled == 1 ? "" : "s", join_names({titles.begin(), titles.end()}).c_str());

    std::string address = web_address();
    notify("[PLOADER] %s: %s%s%s", text.c_str(), plugins.c_str(), address.empty() ? "" : "\nSettings: ", address.c_str());

    if (!g_warning.empty())
        notify("[PLOADER] config: %s", g_warning.c_str());
}

void config_changed(bool from_page)
{
    for (Target& target : g_targets)
    {
        for (auto& entry : target.progress)
        {
            if (entry.second.state == kFailed)
                entry.second = Progress();
        }
    }
    log_open(kLogPath);
    if (!from_page)
        log_config();
}

static void follow_config()
{
    if (config_file_changed() && load_config())
    {
        logf("config: the file changed");
        config_changed(false);
        web_start();
        announce("Config updated");
    }

    int added = add_new_plugins();
    if (added > 0)
        notify("[PLOADER] %d new plugin%s added to the config, switched off", added, added == 1 ? "" : "s");
}

// The copy before this one has dealt with a PS5 game that is still running. Doing it
// again would load its plugins twice.
static void skip_running_games(std::unordered_set<pid_t>& seen)
{
    for (pid_t pid : collect_process_ids())
    {
        std::string title;
        if (read_app_title_id(pid, title) != 0 || !is_game_title(title))
            continue;
        if (!g_options.scan_existing || (g_took_over && is_ppsa_title(title)))
            seen_insert(seen, pid);
    }
}

void run()
{
    std::unordered_set<pid_t> seen;
    long started = now_ms();
    long next_dump_ms = started;
    long next_scan_ms = started;
    long next_config_ms = started + kConfigCheckMs;

    skip_running_games(seen);
    follow_config();

    while (!g_stop)
    {
        long now = now_ms();

        // No timeout while a game runs, /data still has to be unmounted after it.
        if (!g_targets.empty())
            started = now;
        else if (g_options.timeout_s > 0 && now - started >= g_options.timeout_s * 1000L)
        {
            logf("timeout after %d s", g_options.timeout_s);
            break;
        }

        if (now >= next_config_ms)
        {
            follow_config();
            tile_tick();
            next_config_ms = now + kConfigCheckMs;
        }

        for (auto it = seen.begin(); it != seen.end();)
        {
            if (process_is_alive(*it))
                ++it;
            else
                it = seen.erase(it);
        }
        watch_tick();
        drop_dead_targets();
        if (g_targets.empty() || now >= next_scan_ms)
        {
            detect_targets(seen);
            next_scan_ms = now + kPlayScanMs;
        }

        if (g_options.verbose && g_targets.empty() && now >= next_dump_ms)
        {
            dump_processes();
            next_dump_ms = now + (g_dump_count < 10 ? 15000 : 300000);
            g_dump_count++;
        }

        bool busy = service_targets();
        heartbeat();
        idle(is_tracing() ? kTraceTickMs : busy ? kScanIntervalMs : g_targets.empty() ? kSearchTickMs : kPlayTickMs);
    }

    // The game is killed if its debugger ends without detaching.
    for (int i = 0; is_tracing() && i < 5; i++)
        trace_stop("ploader stops", true);

    // Only for closed games: a plugin may still be using /data in a running one.
    drop_dead_targets();
}
