#include "cusa.hpp"
#include "config.hpp"
#include "deps.hpp"
#include "process.hpp"
#include "sandbox.hpp"
#include "unlock.hpp"

#include <signal.h>

bool cusa_target_ready(pid_t pid)
{
    int observed = target_observe(pid);

    return (observed & 3) == 3 && remote_resolve_nid(pid, kNidLoadStartModule) != 0;
}

static bool restore_or_kill(pid_t pid, const std::string& title, const Credentials& saved, const char* why, bool keep_privileges = false)
{
    if (!process_is_alive(pid))
        return true;
    if (!restore_credentials(pid, saved, keep_privileges))
        logf_sev(LogSeverity::Warn, "[%s] could not put every privilege back %s", title.c_str(), why);

    bool restored = credentials_intact(pid, saved) || !process_is_alive(pid);
    if (!restored)
    {
        logf_sev(LogSeverity::Critical,
                 "[%s] CRITICAL: credential restore "
                 "failed %s, killing the process to prevent a filesystem escape",
                 title.c_str(), why);
        notify("[PLOADER] [%s] credential restore failed - process killed for safety", title.c_str());
        kill(pid, SIGKILL);
    }
    return restored;
}

CusaOutcome cusa_inject(Target& target, const ResolvedPlugin& plugin, int attempt)
{
    pid_t pid = target.pid;
    const std::string& title = target.title;
    const std::string& path = plugin.path;
    CusaOutcome outcome;
    Credentials saved;

    if (!capture_credentials(pid, saved))
    {
        outcome.retryable = true;
        outcome.reason = "cannot read credentials";
        return outcome;
    }

    if (!grant_ucred(pid))
    {
        if (!restore_or_kill(pid, title, saved, "after a failed privilege grant"))
        {
            outcome.restore_failed = true;
            outcome.reason = "credential restore failed";
            return outcome;
        }
        outcome.retryable = true;
        outcome.reason = "cannot grant privileges";
        return outcome;
    }

    bool sandbox_escaped = false;

    if (!visible_in_game(title, pid, path))
    {
        logf("[%s] %s: not visible in the title's sandbox; pointing rootdir/jaildir "
             "at the kernel root for this load",
             title.c_str(), path.c_str());

        sandbox_escaped = grant_sandbox(pid);
        if (!sandbox_escaped)
        {
            if (!restore_or_kill(pid, title, saved, "after a failed sandbox escape"))
            {
                outcome.restore_failed = true;
                outcome.reason = "credential restore failed";
                return outcome;
            }
            outcome.retryable = true;
            outcome.reason = "cannot open the sandbox";
            return outcome;
        }
    }

    logf("[%s] injecting %s (attempt %d, sandbox %s, %s); main=%#lx", title.c_str(), path.c_str(), attempt, sandbox_escaped ? "escaped" : "native", dependencies_text(pid, path).c_str(), (unsigned long)kernel_dynlib_mapbase_addr(pid, 0));

    if (!target.code_checked)
    {
        target.code_checked = true;
        allow_code_changes(pid);
    }
    outcome.report = load_plugin(pid, plugin);

    bool loaded = outcome.report.result == LoadResult::Confirmed || outcome.report.result == LoadResult::Started;
    if (!restore_or_kill(pid, title, saved, "after the load attempt", loaded && plugin.keep_privileges))
    {
        outcome.restore_failed = true;
        outcome.reason = "credential restore failed";
    }
    return outcome;
}
