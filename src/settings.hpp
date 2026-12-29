#pragma once

#include "config.hpp"

bool load_config();
bool save_config();
bool write_first_config();
void log_config();
bool config_file_changed();
std::string only_title();
std::string quoted(const std::string& text);
std::string short_path(const std::string& path);
std::vector<std::string> unlisted_plugins();
int add_new_plugins();
void append_plugin_lines(const std::string& title, const std::string& path, int inject);
void set_table_value(PluginConfig& table, const std::string& key, const std::string& value);
void set_plugin_value(size_t index, const std::string& key, const std::string& value);
