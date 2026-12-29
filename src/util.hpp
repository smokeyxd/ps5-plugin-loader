#pragma once

#include "common.hpp"

bool path_exists(const std::string& path);
bool read_whole_file(const std::string& path, std::string& data);
std::vector<std::string> list_dir(const std::string& path);
std::string lower(std::string text);
bool is_plugin_file(const std::string& name);
bool is_game_title(const std::string& title);
std::string firmware_text();
bool is_kernel_address(uint64_t address);
