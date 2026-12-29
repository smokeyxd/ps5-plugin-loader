#pragma once

#include "common.hpp"
#include "remote.hpp"

bool is_ppsa_title(const std::string& title);
bool ppsa_target_ready(pid_t pid);
LoadResult ppsa_inject(pid_t pid, const std::string& title, const std::string& path);
