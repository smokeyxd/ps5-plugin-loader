#pragma once

#include "config.hpp"

enum class LoadResult
{
    Failed,
    Confirmed,
    Started,
    Again,
    Refused
};

struct LoadReport
{
    LoadResult result = LoadResult::Failed;
    int64_t handle = 0;
    uint32_t error = 0;
    bool entry_called = false;
    int64_t entry_result = 0;
    std::string note;
};

int call_ptrace(int request, pid_t pid, caddr_t addr, int data);
int signal_as_debugger(pid_t pid, int signal);
int wait_for_stop(pid_t pid, int* status, int timeout_ms);
int signal_to_pass(int status);
pid_t stopped_thread(pid_t pid);
int remote_attach(pid_t pid);
int remote_detach(pid_t pid, int signal = 0);
int remote_read(pid_t pid, intptr_t src, void* dst, size_t len);
int remote_write(pid_t pid, const void* src, intptr_t dst, size_t len);
int remote_read_running(pid_t pid, intptr_t src, void* dst, size_t len);
intptr_t remote_resolve_nid(pid_t pid, const char* nid);
int current_syscall(pid_t pid, const struct reg& regs, bool& pending);
bool loader_is_up(pid_t pid, intptr_t& load_fn, intptr_t& pthread_fn);
long remote_syscall(pid_t pid, int sysno, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6);
bool valid_mapping(intptr_t page, bool aligned);
void remote_release_region(pid_t pid, intptr_t region);
intptr_t remote_new_region(pid_t pid, size_t size = kRegionSize);
LoadResult classify_load_result(long result);
LoadReport load_plugin(pid_t pid, const ResolvedPlugin& plugin);
