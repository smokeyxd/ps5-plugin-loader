#pragma once

#include "common.hpp"

struct AppInfo
{
    uint32_t app_id;
    uint32_t app_type;
    uint64_t unknown1;
    char title_id[16];
    char reserved[0x100];
};
static_assert(offsetof(AppInfo, title_id) == 16, "unexpected app info layout");

bool process_is_alive(pid_t pid);
int read_app_title_id(pid_t pid, std::string& out);
std::string process_name(pid_t pid);
bool is_game_process(pid_t pid);
std::vector<pid_t> collect_process_ids();
time_t process_start_time(pid_t pid);
std::vector<std::string> module_name_candidates(const std::string& path);
int find_module_handle(pid_t pid, const std::string& path, uint32_t& out_handle);
bool module_loaded(pid_t pid, const char* name);
bool named_module_is_mapped(pid_t pid, const char* name);
