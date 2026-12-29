#pragma once

#include "config.hpp"

#include <list>
#include <unordered_set>

enum PluginState
{
    kStatePending = 0,
    kLoaded = 1,
    kFailed = 2,
    kStarted = 3
};

struct KnownDownload;

struct Progress
{
    PluginState state = kStatePending;
    std::string note;
    int attempts = 0;
    int refusals = 0;
    long next_at_ms = 0;
    long finished_ms = 0;
    long dep_since_ms = 0;
    bool dep_gave_up = false;
    std::vector<std::string> dep_missing;
    bool right_away = false;
    bool prepared = false;
    bool data_opened = false;
    bool took_game_down = false;

    // What the file itself tells, see plugin.cpp
    std::string problem;
    std::string absent;
    std::vector<std::string> parts;
    std::string part_missing;

    // Corrected menus, see menus.cpp
    std::string copy;
    const KnownDownload* download = nullptr;
    time_t download_mtime = 0;
    off_t download_size = -1;
    long download_changed_ms = 0;
    bool download_corrected = false;
    std::string download_problem;
    const KnownDownload* hooking = nullptr;
    std::string hook_code;
    long hook_since_ms = 0;
    long hook_next_ms = 0;
};

constexpr const char* kLogGameFound = " detected at +";

struct Target
{
    pid_t pid = -1;
    std::string title;
    std::string version;
    long detected_ms = 0;
    long ready_ms = -1;
    int observed = -1;
    int load_up = -1;
    int pthread_up = -1;
    bool code_checked = false;
    bool data_mounted = false;
    bool data_repaired = false;
    bool mount_fail_notified = false;
    long mount_retry_at_ms = 0;
    int bind_passes = 0;
    unsigned int modules_seen = 0;
    std::vector<std::string> data_mounts;
    std::map<std::string, Progress> progress;
};

extern std::list<Target> g_targets;
extern long g_next_heartbeat_ms;
extern int g_dump_count;

void seen_insert(std::unordered_set<pid_t>& seen, pid_t pid);
void add_target(pid_t pid, const std::string& title);
void log_target(const Target& target);
void detect_targets(std::unordered_set<pid_t>& seen);
void drop_dead_targets();
Target* find_target(pid_t pid);
void release_target_data_mount(Target& target);
void target_log_modules(Target& target, long now);
int target_observe(pid_t pid);
std::string target_observe_text(int observed);
void heartbeat();
