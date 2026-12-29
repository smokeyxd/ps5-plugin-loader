#pragma once

#include "report.hpp"

bool is_tracing();
void trace_start(pid_t pid);
void trace_stop(const char* why, bool force = false);
void trace_tick();
void explain_fault(bool crashed, GameEnd& end);
