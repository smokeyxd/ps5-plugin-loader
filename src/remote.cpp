#include "remote.hpp"
#include "plugin.hpp"
#include "process.hpp"
#include "service.hpp"
#include "stub.hpp"

constexpr int kStopWaitMs = 30000;

static int call_as_debugger(int number, long arg1, long arg2, void* arg3, int arg4)
{
    pid_t self = getpid();
    static int warned = 0;
    uint64_t saved = kernel_get_ucred_authid(self);

    if (!saved)
    {
        if (!warned)
        {
            warned = 1;
            logf("own authid read as 0 (read failed); using debugger identity");
        }
        saved = kAuthidDebugger;
    }

    kernel_set_ucred_authid(self, kAuthidDebugger);
    int rc = (int)syscall(number, arg1, arg2, arg3, arg4);
    int saved_errno = errno;
    kernel_set_ucred_authid(self, saved);
    errno = saved_errno;
    return rc;
}

int call_ptrace(int request, pid_t pid, caddr_t addr, int data)
{
    return call_as_debugger(SYS_ptrace, request, pid, addr, data);
}

int signal_as_debugger(pid_t pid, int signal)
{
    return call_as_debugger(SYS_kill, pid, signal, nullptr, 0);
}

int wait_for_stop(pid_t pid, int* status, int timeout_ms)
{
    long started = now_ms();
    useconds_t delay = 100;

    for (;;)
    {
        pid_t rc = waitpid(pid, status, WNOHANG);

        if (rc == pid)
            return 1;
        if (rc < 0)
        {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (now_ms() - started >= timeout_ms)
            return 0;
        usleep(delay);
        if (delay < 5000)
            delay *= 2;
    }
}

int signal_to_pass(int status)
{
    int signal = WSTOPSIG(status);
    return signal == SIGTRAP || signal == SIGSTOP ? 0 : signal;
}

pid_t stopped_thread(pid_t pid)
{
    struct ptrace_lwpinfo info = {};
    return call_ptrace(PT_LWPINFO, pid, (caddr_t)&info, sizeof(info)) == 0 ? info.pl_lwpid : -1;
}

// Another signal can be reported first. The SIGSTOP has to be waited for, left behind it
// would freeze the game later.
static bool wait_for_sigstop(pid_t pid)
{
    for (;;)
    {
        int status = 0;
        int stopped = wait_for_stop(pid, &status, kStopWaitMs);

        if (stopped <= 0 || !WIFSTOPPED(status))
        {
            logf("attach: the title did not stop (wait=%d status=%#x)", stopped, status);
            return false;
        }
        if (WSTOPSIG(status) == SIGSTOP)
            return true;
        call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal_to_pass(status));
    }
}

int remote_attach(pid_t pid)
{
    if (pid <= 1)
        return -1;

    if (call_ptrace(PT_ATTACH, pid, nullptr, 0) != 0)
    {
        logf("attach: PT_ATTACH refused (errno %d)", errno);
        return -1;
    }
    if (wait_for_sigstop(pid))
        return 0;
    if (process_is_alive(pid))
        remote_detach(pid);
    return -1;
}

// For a game that is attached and running.
bool remote_stop(pid_t pid)
{
    return signal_as_debugger(pid, SIGSTOP) == 0 && wait_for_sigstop(pid);
}

// Doesn't give up early: a game that is still attached when ploader leaves stays frozen.
int remote_detach(pid_t pid, int signal)
{
    long started = now_ms();

    while (call_ptrace(PT_DETACH, pid, nullptr, signal) != 0)
    {
        if (errno == ESRCH || !process_is_alive(pid))
        {
            logf_sev(LogSeverity::Warn, "detach: pid %d is already gone", pid);
            return -1;
        }
        if (now_ms() - started > kStopWaitMs)
        {
            logf_sev(LogSeverity::Error,
                     "detach: PT_DETACH failed (errno %d): "
                     "title may be stopped",
                     errno);
            return -1;
        }

        int status = 0;
        if (waitpid(pid, &status, WNOHANG) == pid && WIFSTOPPED(status))
            signal = signal_to_pass(status);
        else
            usleep(5000);
    }
    return 0;
}

int remote_write(pid_t pid, const void* src, intptr_t dst, size_t len)
{
    struct ptrace_io_desc io = {};
    io.piod_op = PIOD_WRITE_D;
    io.piod_offs = (void*)dst;
    io.piod_addr = (void*)src;
    io.piod_len = len;
    return call_ptrace(PT_IO, pid, (caddr_t)&io, 0) == 0 && io.piod_len == len ? 0 : -1;
}

static int direct_read_running(pid_t pid, intptr_t src, void* dst, size_t len)
{
    uint8_t* out = (uint8_t*)dst;
    size_t done = 0;

    memset(dst, 0, len);

    while (done < len)
    {
        intptr_t paddr = 0;
        size_t chunk = 0;

        if (kernel_proc_getpaddr(pid, src + (intptr_t)done, &paddr, &chunk) != 0)
            break;
        if (chunk > len - done)
            chunk = len - done;
        if (chunk == 0)
            break;
        if (kernel_copyout(KERNEL_ADDRESS_DMAP_BASE + paddr, out + done, chunk) != 0)
            break;
        done += chunk;
    }
    return done == len ? 0 : -1;
}

int remote_read_running(pid_t pid, intptr_t src, void* dst, size_t len)
{
    if (direct_read_running(pid, src, dst, len) == 0)
        return 0;
    return kernel_proc_copyout(pid, src, dst, len);
}

intptr_t remote_resolve_nid(pid_t pid, const char* nid)
{
    intptr_t addr = kernel_dynlib_resolve(pid, 0x1, nid);
    return addr ? addr : kernel_dynlib_resolve(pid, 0x2001, nid);
}

bool loader_is_up(pid_t pid, intptr_t& load_fn, intptr_t& pthread_fn)
{
    load_fn = remote_resolve_nid(pid, kNidLoadStartModule);
    pthread_fn = remote_resolve_nid(pid, kNidPthreadCreate);
    return load_fn != 0 && pthread_fn != 0;
}

uintptr_t private_entry_stack(uintptr_t interrupted_rsp)
{
    return (interrupted_rsp & ~(uintptr_t)0xf) - (uintptr_t)0x108;
}

int step_until_return(pid_t pid, pid_t thread, struct reg* live, uintptr_t entry_rsp)
{
    int signal = 0;

    for (int stop = 0; stop < 4096; stop++)
    {
        int status = 0;
        int rc = signal ? call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal) : call_ptrace(PT_STEP, thread, (caddr_t)1, 0);

        if (rc != 0 || wait_for_stop(pid, &status, kStopWaitMs) <= 0 || !WIFSTOPPED(status))
            return -1;

        // Another signal came first. The step still has to be waited for, left behind it
        // would kill the game.
        signal = signal_to_pass(status);
        if (signal)
            continue;

        if (call_ptrace(PT_GETREGS, thread, (caddr_t)live, 0) != 0)
            return -1;
        if ((uintptr_t)live->r_rsp > entry_rsp)
            return 0;
    }
    return -1;
}

static intptr_t find_syscall_gadget(pid_t pid)
{
    uint8_t code[24];
    intptr_t addr = remote_resolve_nid(pid, kNidGetpid);

    if (!addr || remote_read_running(pid, addr, code, sizeof(code)) != 0)
        return addr ? addr + 0xa : 0;

    for (size_t i = 0; i + 1 < sizeof(code); i++)
    {
        if (code[i] == 0x0f && code[i + 1] == 0x05)
            return addr + (intptr_t)i;
    }
    logf("no system call instruction in getpid");
    return 0;
}

// pending: the kernel still has to write the result into the registers, so they can't be
// changed yet.
int current_syscall(pid_t pid, const struct reg& regs, bool& pending)
{
    uint8_t code[14];
    int32_t number = -1;

    pending = false;
    if (remote_read_running(pid, (intptr_t)regs.r_rip - 12, code, sizeof(code)) != 0)
        return -1;

    for (size_t at : {0, 2})
    {
        if (memcmp(code + at, "\x48\xc7\xc0", 3) != 0 || memcmp(code + at + 7, "\x49\x89\xca\x0f\x05", 5) != 0)
            continue;

        memcpy(&number, code + at + 3, sizeof(number));
        pending = at == 0 && (int64_t)regs.r_rax == number;
        return number;
    }
    return -1;
}

long remote_syscall(pid_t pid, int sysno, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6)
{
    intptr_t stub = find_syscall_gadget(pid);
    pid_t thread = stopped_thread(pid);
    if (!stub || thread <= 0)
        return -1;

    struct reg saved;
    if (call_ptrace(PT_GETREGS, thread, (caddr_t)&saved, 0) != 0)
        return -1;

    struct reg live = saved;
    live.r_rip = stub;
    live.r_rsp = private_entry_stack(saved.r_rsp);
    live.r_rax = (uint64_t)sysno;
    live.r_rdi = arg1;
    live.r_rsi = arg2;
    live.r_rdx = arg3;
    live.r_r10 = arg4;
    live.r_r8 = arg5;
    live.r_r9 = arg6;

    // The getpid function returns after the system call. If the stack has garbage there,
    // the game crashes on that return once in a while.
    uint64_t back = (uint64_t)stub;
    if (remote_write(pid, &back, (intptr_t)live.r_rsp, sizeof(back)) != 0)
        return -1;

    if (call_ptrace(PT_SETREGS, thread, (caddr_t)&live, 0) != 0)
    {
        call_ptrace(PT_SETREGS, thread, (caddr_t)&saved, 0);
        return -1;
    }
    if (step_until_return(pid, thread, &live, (uintptr_t)live.r_rsp) != 0)
    {
        logf_sev(LogSeverity::Error,
                 "remote_syscall %d: single-step failed "
                 "or timed out; registers restored (the caller's attach guard detaches)",
                 sysno);
        call_ptrace(PT_SETREGS, thread, (caddr_t)&saved, 0);
        return -1;
    }

    long result = (long)live.r_rax;
    call_ptrace(PT_SETREGS, thread, (caddr_t)&saved, 0);
    return result;
}

intptr_t remote_map(pid_t pid, size_t size)
{
    intptr_t page = (intptr_t)remote_syscall(pid, SYS_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page >= 0x10000 && page < (intptr_t)0x0000800000000000LL && (page & (kRegionBlock - 1)) == 0)
        return page;

    logf_sev(LogSeverity::Error, "  remote mmap returned %#lx", (unsigned long)page);
    return 0;
}

GameMemory& game_memory(pid_t pid)
{
    static GameMemory memory;

    if (memory.pid != pid)
    {
        memory = GameMemory();
        memory.pid = pid;
    }
    return memory;
}

intptr_t remote_new_region(pid_t pid)
{
    GameMemory& memory = game_memory(pid);

    if (memory.left == 0)
    {
        intptr_t block = remote_map(pid, kRegionSize * kRegionCount);
        if (!block)
            return 0;
        memory.next = block;
        memory.left = kRegionCount;
    }

    intptr_t region = memory.next;
    memory.next += kRegionSize;
    memory.left--;
    return region;
}

// A SIGTRAP with a cause is a crash too: a breakpoint in the plugin that nobody handles.
bool thread_crashed(pid_t pid, pid_t thread, int status)
{
    int signal = WSTOPSIG(status);
    struct ptrace_lwpinfo info = {};

    if (call_ptrace(PT_LWPINFO, pid, (caddr_t)&info, sizeof(info)) != 0 || info.pl_lwpid != thread)
        return false;
    if (signal == SIGTRAP)
        return (info.pl_flags & PL_FLAG_SI) != 0;
    return signal == SIGSEGV || signal == SIGBUS || signal == SIGILL || signal == SIGFPE || signal == SIGSYS || signal == SIGABRT;
}

LoadReport load_plugin(pid_t pid, const ResolvedPlugin& plugin)
{
    logf("load %s into pid %d (%s)", plugin.path.c_str(), pid, plugin.blocking ? "title held" : plugin.main_thread ? "main thread" : "new thread");
    return load_with_stub(pid, plugin);
}
