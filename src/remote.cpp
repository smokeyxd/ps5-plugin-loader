#include "remote.hpp"
#include "plugin.hpp"
#include "process.hpp"
#include "service.hpp"
#include "stub.hpp"

constexpr int kStopWaitMs = 30000;
constexpr long kStopHeldLoadMs = 10000;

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

struct AttachGuard
{
    pid_t pid;
    bool attached;

    explicit AttachGuard(pid_t p) : pid(p), attached(remote_attach(p) == 0)
    {
    }
    ~AttachGuard()
    {
        if (attached)
            remote_detach(pid);
    }
    operator bool() const
    {
        return attached;
    }
    void release()
    {
        if (attached)
        {
            remote_detach(pid);
            attached = false;
        }
    }
};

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

bool valid_mapping(intptr_t page, bool aligned = false)
{
    if (page < 0x10000 || page >= (intptr_t)0x0000800000000000LL)
        return false;
    return !aligned || (page & (kRegionBlock - 1)) == 0;
}

void remote_release_region(pid_t pid, intptr_t region)
{
    if (valid_mapping(region))
        remote_syscall(pid, SYS_munmap, (uint64_t)region, kRegionSize, 0, 0, 0, 0);
    else if (region)
        logf_sev(LogSeverity::Warn,
                 "remote_release_region: %#lx is not a "
                 "valid mapping; skipping munmap",
                 (unsigned long)region);
}

intptr_t remote_new_region(pid_t pid, size_t size)
{
    intptr_t region = (intptr_t)remote_syscall(pid, SYS_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (valid_mapping(region, true))
        return region;

    logf_sev(LogSeverity::Error,
             "  remote mmap returned %#lx; not unmapping "
             "or detaching an invalid region",
             (unsigned long)region);
    return 0;
}

// "sub rsp, 0x20" and not 0x28: the stack has to be a multiple of 16 at the call, otherwise
// the first aligned vector access in the loader or the plugin crashes the game.
const uint8_t kMainCallStub[] = {
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xe4, 0xf0, 0x48, 0x83, 0xec, 0x20, 0x49, 0xbf, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0xf6, 0x31, 0xd2, 0x31, 0xc9, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x41, 0xff, 0xd7, 0x48, 0x89, 0xec, 0x5d, 0xcc,
};
constexpr size_t kMainCallFnOffset = 14;
constexpr intptr_t kMainStackSize = 0x100000;
constexpr uint32_t kMaxXstateSize = 0x40000;
static_assert(sizeof(kMainCallStub) >= kMainCallFnOffset + sizeof(uint64_t), "main call stub changed shape");

LoadResult classify_load_result(long result)
{
    uint32_t code = (uint32_t)result;

    if ((int32_t)code > 0)
        return LoadResult::Confirmed;
    if (code == 0x80020016)
    {
        logf("  load refused with %#x (EINVAL): the title is not ready yet", code);
        return LoadResult::Again;
    }
    logf("  load refused with %#x: an error from the module loader", code);
    return LoadResult::Refused;
}

static void log_loaded_module(pid_t pid, const std::string& path, LoadResult result)
{
    if (result != LoadResult::Confirmed)
        return;

    uint32_t handle = 0;
    if (find_module_handle(pid, path, handle) != 0)
    {
        logf("  the load reported a handle but the module table does not list it");
        return;
    }
    logf("  module check: handle %u, mapbase=%#lx entry=%#lx init=%#lx fini=%#lx", handle, (unsigned long)kernel_dynlib_mapbase_addr(pid, handle), (unsigned long)kernel_dynlib_entry_addr(pid, handle), (unsigned long)kernel_dynlib_init_addr(pid, handle), (unsigned long)kernel_dynlib_fini_addr(pid, handle));
}

static bool save_xstate(pid_t pid, std::vector<uint8_t>& out)
{
    struct ptrace_xstate_info info = {};

    if (call_ptrace(PT_GETXSTATE_INFO, pid, (caddr_t)&info, sizeof(info)) != 0)
        return false;
    if (info.xsave_len == 0 || info.xsave_len > kMaxXstateSize)
        return false;

    out.resize(info.xsave_len);
    if (call_ptrace(PT_GETXSTATE, pid, (caddr_t)out.data(), (int)out.size()) != 0)
    {
        out.clear();
        return false;
    }
    return true;
}

static void restore_xstate(pid_t pid, const std::vector<uint8_t>& state)
{
    if (!state.empty())
        call_ptrace(PT_SETXSTATE, pid, (caddr_t)state.data(), (int)state.size());
}

static bool is_crash_signal(int signal)
{
    return signal == SIGSEGV || signal == SIGBUS || signal == SIGILL || signal == SIGFPE || signal == SIGSYS || signal == SIGABRT;
}

// Waits until the held load is over. Whatever else stops the game meanwhile is its own
// business and has to reach it, some engines pause their threads with signals.
static int wait_for_load(pid_t pid, pid_t thread, int* status, long timeout_ms)
{
    long until = now_ms() + timeout_ms;
    long page_ms = 0;

    for (;;)
    {
        int stopped = wait_for_stop(pid, status, 20);

        if (stopped < 0 || (stopped > 0 && !WIFSTOPPED(*status)))
            return stopped;
        if (stopped > 0)
        {
            int signal = WSTOPSIG(*status);

            if (stopped_thread(pid) == thread && (signal == SIGTRAP || is_crash_signal(signal)))
                return 1;
            call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal_to_pass(*status));
        }
        if (g_stop)
            until = std::min(until, now_ms() + kStopHeldLoadMs);
        if (now_ms() >= until)
            return 0;

        // The settings page, but not after every signal, there can be thousands.
        if (stopped == 0 || now_ms() >= page_ms)
        {
            idle(stopped == 0 ? 5 : 1);
            page_ms = now_ms() + 50;
        }
    }
}

// For a load that never ends: the thread goes back to where the game was. In the middle of
// a system call that doesn't work, so that has to finish first. The game is stopped
// afterwards either way, otherwise it couldn't be detached.
static bool leave_held_load(pid_t pid, pid_t thread, struct reg& saved, const std::vector<uint8_t>& xstate)
{
    auto put_back = [&] {
        restore_xstate(thread, xstate);
        return call_ptrace(PT_SETREGS, thread, (caddr_t)&saved, 0) == 0;
    };

    for (int attempt = 0;; attempt++)
    {
        struct reg live;
        bool pending = true;

        if (signal_as_debugger(pid, SIGSTOP) != 0 || !wait_for_sigstop(pid))
            return false;
        if (call_ptrace(PT_GETREGS, thread, (caddr_t)&live, 0) == 0)
            current_syscall(pid, live, pending);
        if (!pending)
            return put_back();
        if (attempt == 3 || call_ptrace(PT_STEP, thread, (caddr_t)1, 0) != 0)
            return false;

        int status = 0;
        long until = now_ms() + 1000;
        while (wait_for_stop(pid, &status, (int)std::max(0L, until - now_ms())) > 0 && WIFSTOPPED(status))
        {
            if (WSTOPSIG(status) == SIGTRAP)
                return put_back();
            call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal_to_pass(status));
        }
    }
}

static int remote_call_main(pid_t pid, intptr_t stub, intptr_t path, long timeout_ms, long& result, intptr_t stack_top, std::vector<uint8_t>& xstate)
{
    pid_t thread = stopped_thread(pid);
    struct reg saved;
    if (call_ptrace(PT_GETREGS, pid, (caddr_t)&saved, 0) != 0)
        return -1;

    static bool xstate_warned = false;
    if (!save_xstate(pid, xstate) && !xstate_warned)
    {
        xstate_warned = true;
        logf_sev(LogSeverity::Warn, "  held load: extended state unavailable; "
                                    "SIMD registers are not preserved");
    }

    struct reg live = saved;
    live.r_rip = (uint64_t)stub;
    live.r_rdi = (uint64_t)path;
    if (stack_top)
        live.r_rsp = (uint64_t)stack_top;

    if (call_ptrace(PT_SETREGS, pid, (caddr_t)&live, 0) != 0)
        return -1;

    logf("  holding thread: interrupted rip=%#llx rsp=%#llx, call rip=%#llx "
         "rsp=%#llx with rdi=%#llx",
         (unsigned long long)saved.r_rip, (unsigned long long)saved.r_rsp, (unsigned long long)live.r_rip, (unsigned long long)live.r_rsp, (unsigned long long)path);

    if (call_ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) != 0)
    {
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -1;
    }

    int status = 0;
    int stopped = wait_for_load(pid, thread, &status, timeout_ms);
    if (stopped > 0 && WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP)
    {
        struct reg done;
        if (call_ptrace(PT_GETREGS, pid, (caddr_t)&done, 0) != 0)
        {
            call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
            return -1;
        }

        result = (long)done.r_rax;
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return 0;
    }

    if (stopped > 0 && WIFSTOPPED(status))
    {
        logf_sev(LogSeverity::Warn,
                 "  held load stopped with signal %d "
                 "(status %#x)",
                 WSTOPSIG(status), status);
        call_ptrace(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -2;
    }

    if (stopped > 0)
    {
        logf("  the title exited during the held load (status %#x)", status);
        return -4;
    }

    logf_sev(LogSeverity::Warn,
             "  held load did not trap within %ld ms "
             "(wait=%d status=%#x)",
             timeout_ms, stopped, status);
    return leave_held_load(pid, thread, saved, xstate) ? -3 : -5;
}

static void release_main_stack(pid_t pid, intptr_t stack)
{
    if (stack)
        remote_syscall(pid, SYS_munmap, (uint64_t)stack, kMainStackSize, 0, 0, 0, 0);
}

static LoadResult load_plugin_held(pid_t pid, const std::string& path, LoadReport& report)
{
    intptr_t load_fn = 0;
    intptr_t pthread_fn = 0;
    if (!loader_is_up(pid, load_fn, pthread_fn))
    {
        logf("  the title's loader is not up yet (load=%#lx pthread=%#lx)", (unsigned long)load_fn, (unsigned long)pthread_fn);
        return LoadResult::Again;
    }

    AttachGuard guard(pid);
    if (!guard)
    {
        logf("  the title would not be paused at this instant");
        return LoadResult::Again;
    }

    struct reg regs;
    bool pending = false;
    if (call_ptrace(PT_GETREGS, pid, (caddr_t)&regs, 0) == 0)
        current_syscall(pid, regs, pending);
    if (pending)
        return LoadResult::Again;

    intptr_t region = remote_new_region(pid);
    if (!region)
        return LoadResult::Failed;

    intptr_t path_addr = region + kRegionContext;
    if (remote_write(pid, path.c_str(), path_addr, path.size() + 1) != 0)
    {
        logf_sev(LogSeverity::Error, "  writing the path failed");
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }

    logf("  region %#lx, path \"%s\"", (unsigned long)region, path.c_str());

    intptr_t stack = (intptr_t)remote_syscall(pid, SYS_mmap, 0, kMainStackSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    intptr_t stack_top = 0;
    if (valid_mapping(stack))
        stack_top = stack + kMainStackSize;
    else
    {
        logf_sev(LogSeverity::Warn, "  private stack mmap returned %#lx", (unsigned long)stack);
        stack = 0;
    }

    intptr_t stub = region + kRegionStub;
    uint8_t code[sizeof(kMainCallStub)];
    uint64_t value = (uint64_t)load_fn;

    memcpy(code, kMainCallStub, sizeof(code));
    memcpy(code + kMainCallFnOffset, &value, sizeof(value));

    if (remote_write(pid, code, stub, sizeof(code)) != 0)
    {
        logf_sev(LogSeverity::Error, "  writing the held loader stub failed");
        release_main_stack(pid, stack);
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }
    if (kernel_mprotect(pid, region, kRegionBlock, PROT_READ | PROT_EXEC) != 0)
    {
        logf_sev(LogSeverity::Error, "  mprotect on the held loader stub failed");
        release_main_stack(pid, stack);
        remote_release_region(pid, region);
        return LoadResult::Failed;
    }

    long started = now_ms();
    long result = 0;
    std::vector<uint8_t> xstate;
    int rc = remote_call_main(pid, stub, path_addr, kBlockingLoadWaitMs, result, stack_top, xstate);

    // After -3 another thread may be the one that stopped, and that one must not be used.
    if (rc > -3 && process_is_alive(pid))
    {
        remote_syscall(pid, SYS_munmap, (uint64_t)region, kRegionSize, 0, 0, 0, 0);
        release_main_stack(pid, stack);
        restore_xstate(pid, xstate);
    }
    else if (rc == -4 || !process_is_alive(pid))
    {
        logf("  the title died while the held load ran");
    }
    guard.release();

    // The PS5 takes a moment to clear the closed game away.
    for (int i = 0; rc == -4 && i < 50 && process_is_alive(pid); i++)
        idle(20);
    if (rc <= -3)
    {
        report.note = rc == -4 ? "the game closed while the plugin was starting" : "it did not finish starting";
        return LoadResult::Failed;
    }
    if (rc == -2)
    {
        uint32_t handle = 0;
        if (find_module_handle(pid, path, handle) == 0)
        {
            logf("  the held load faulted and the module is already mapped "
                 "(handle %u)",
                 handle);
            report.note = "it crashed while it was starting";
            return LoadResult::Failed;
        }
        logf("  the held load faulted; the title was resumed and the load "
             "will be retried");
        report.note = "it crashed while it was starting";
        return LoadResult::Refused;
    }

    if (rc != 0)
    {
        logf_sev(LogSeverity::Error, "  the held load did not return");
        return LoadResult::Again;
    }

    logf("  load returned %ld (%#x) after %ld ms on the held thread", result, (unsigned)result, now_ms() - started);
    LoadResult load_result = classify_load_result(result);
    log_loaded_module(pid, path, load_result);
    report.handle = (int32_t)result;
    report.error = (int32_t)result > 0 ? 0 : (uint32_t)result;
    return load_result;
}

LoadReport load_plugin(pid_t pid, const ResolvedPlugin& plugin)
{
    LoadReport report;

    logf("load %s into pid %d (%s)", plugin.path.c_str(), pid, plugin.blocking ? "title held" : plugin.main_thread ? "main thread" : "new thread");
    if (!plugin.blocking)
        return load_with_stub(pid, plugin);

    report.result = load_plugin_held(pid, plugin.path, report);
    if (report.result == LoadResult::Confirmed)
        call_plugin_load(pid, plugin, report);
    else if (!report.note.empty())
        return report;
    else if (report.error)
        report.note = format("%s (%#x)", explain_load_error(report.error), report.error);
    else
        report.note = report.result == LoadResult::Again ? "the game is not ready" : "the game could not be paused";
    return report;
}
