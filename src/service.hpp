#pragma once

#include "target.hpp"

constexpr const char* kLogSeparator = "================================================================";

extern volatile sig_atomic_t g_stop;

pid_t read_lock_owner(const char* path);
bool acquire_lock();
void release_lock();
void idle(long ms);
void log_header();
void log_clear();
void announce(const std::string& text);
void config_changed(bool from_page);
bool has_leftovers(const Target& target, const std::vector<ResolvedPlugin>& plugins);
void run();
