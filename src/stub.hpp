#pragma once

#include "remote.hpp"

LoadReport load_with_stub(pid_t pid, const ResolvedPlugin& plugin);
void call_plugin_load(pid_t pid, const ResolvedPlugin& plugin, LoadReport& report);
