#include "ppsa.hpp"
#include "padhook.hpp"

bool is_ppsa_title(const std::string& title)
{
    return padhook::is_protected_title(title);
}

bool ppsa_target_ready(pid_t pid)
{
    return pid > 1 && kernel_dynlib_mapbase_addr(pid, 0) > 0;
}

LoadResult ppsa_inject(pid_t pid, const std::string& title, const std::string& path)
{
    logf("[%s] %s: protected (PPSA) title, using the pad hook", title.c_str(), path.c_str());

    padhook::Request request;
    request.pid = pid;
    request.title = title;
    request.game_path = path;
    request.source_path = path;
    request.owner = kernel_get_ucred_uid(pid);
    request.group = kernel_get_ucred_rgid(pid);
    request.timeout_s = 60;

    switch (padhook::inject(request))
    {
        case padhook::Result::Loaded:
            return LoadResult::Confirmed;
        case padhook::Result::Pending:
            return LoadResult::Again;
        default:
            return LoadResult::Failed;
    }
}
