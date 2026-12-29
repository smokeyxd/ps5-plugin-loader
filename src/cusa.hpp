#pragma once

#include "remote.hpp"
#include "target.hpp"

struct CusaOutcome
{
    LoadReport report;
    bool restore_failed = false;
    bool retryable = false;
    std::string reason;
};

bool cusa_target_ready(pid_t pid);
CusaOutcome cusa_inject(Target& target, const ResolvedPlugin& plugin, int attempt);
