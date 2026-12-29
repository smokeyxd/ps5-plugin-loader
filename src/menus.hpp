#pragma once

#include "target.hpp"

const char* known_menu_name(const std::string& path);
bool choose_file(const Target& target, const ResolvedPlugin& plugin, Progress& progress, std::string& path);
void expect_download(const Target& target, const ResolvedPlugin& plugin, Progress& progress);
bool follow_download(const Target& target, Progress& progress);
void follow_hook(const Target& target, Progress& progress);
