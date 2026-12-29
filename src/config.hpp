#pragma once

#include "common.hpp"

struct PluginConfig
{
    std::string title;
    std::string path;
    int inject = -1;
    int delay_ms = -1;
    int blocking = -1;
    int main_thread = -1;
    int call_entry = -1;
    int keep_privileges = -1;
    int full_data = -1;
    int fix_addresses = -1;
    int header_line = -1;
    int last_line = -1;
    std::map<std::string, int> key_lines;
};

struct Options
{
    int timeout_s = 0;
    int delay_ms = 1000;
    int debug_log = 1;
    int console_log = 0;
    int expose_data = 1;
    int blocking = 0;
    std::string title;
    int inject = 1;
    int main_thread = 1;
    int call_entry = 1;
    int keep_privileges = 0;
    int full_data = 0;
    int fix_addresses = 1;
    int scan_existing = 1;
    int add_new = 1;
    int verbose = 0;
    int unlock_code = 1;
    int web = 1;
    int web_port = 9411;
    int tile = 1;
};

struct ResolvedPlugin
{
    std::string path;
    int delay_ms = 0;
    bool blocking = false;
    bool main_thread = true;
    bool call_entry = true;
    bool keep_privileges = false;
    bool full_data = false;
    bool fix_addresses = true;
};

extern Options g_options;
extern std::vector<PluginConfig> g_plugins;
extern std::string g_warning;
extern PluginConfig g_loader_table;
extern std::vector<std::string> g_lines;

bool parse_bool(const std::string& value, int& out);
bool parse_int(const std::string& value, int& out);
void strip_comment(std::string& line);
std::string normalize_path(const std::string& path);
bool config_load(const char* path);
bool plugin_enabled(const PluginConfig& plugin);
std::vector<ResolvedPlugin> collect_plugins(const std::string& title);
const char* plugin_format_error(const std::string& title, const std::string& path);
