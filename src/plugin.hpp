#pragma once

#include "target.hpp"

struct FileCheck
{
    std::string problem;
    std::vector<std::string> data_paths;
};

FileCheck check_plugin_file(const std::string& path, const std::string& title);
std::string absent_folders(const std::vector<std::string>& data_paths);
std::vector<std::string> named_parts(const std::vector<std::string>& data_paths, const std::string& plugin);
bool plugin_is_loaded(pid_t pid, const std::string& path);
void make_loadable(const std::string& path);
void follow_parts(const Target& target, const std::string& plugin, Progress& progress);
const char* explain_load_error(uint32_t code);
std::string game_version(const std::string& title);
