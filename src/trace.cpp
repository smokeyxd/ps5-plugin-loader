#include "trace.hpp"
#include "remote.hpp"

#include <set>

constexpr long kTraceMs = 120000;
constexpr long kTraceRetryMs = 1000;
constexpr long kTraceStopMs = 2000;
constexpr int kTraceShown = 12;
constexpr int kTraceFaults = 20000;
constexpr uint64_t kHandlerStack = 256 * 1024;
constexpr uint64_t kStackLooks = 64;
constexpr int kStackShown = 8;

// Some menus catch their own crash and then end the game, so the PS5 never reports
// the real error. That's why ploader stays attached as a debugger for a while when
// the verbose log is on.
struct Trace
{
    pid_t pid = -1;
    long started_ms = 0;
    intptr_t game = 0;
    int faults = 0;
    int shown = 0;
    bool gave_up = false;
    bool stopping = false;
    long retry_at_ms = 0;
    std::set<uint64_t> places;
    std::string what;
    std::string file;
    uint64_t address = 0;
};

static Trace g_trace;

struct Fault
{
    int signal = 0;
    int trap = 0;
    unsigned long error = 0;
    unsigned long address = 0;
    unsigned long jump_from = 0;
    unsigned long jump_to = 0;
    bool sent = false;
    struct reg regs = {};
};

bool is_tracing()
{
    return g_trace.pid >= 0;
}

static bool find_place(pid_t pid, uint64_t address, std::string& text, std::string* path_out = nullptr)
{
    uint32_t handle = 0;
    char path[256] = {};

    if (kernel_dynlib_find_handle(pid, (intptr_t)address, &handle) != 0)
        return false;
    if (kernel_dynlib_path(pid, handle, path, sizeof(path) - 1) != 0 || !path[0])
        snprintf(path, sizeof(path), "module %u", handle);
    if (path_out)
        *path_out = path;
    text = format("%s+%#lx", file_name(path),
                  (unsigned long)(address - (uint64_t)kernel_dynlib_mapbase_addr(pid, handle)));
    return true;
}

static void note_file(const std::string& path)
{
    bool plugin = path.find("/data/") != std::string::npos;

    if (path.empty() || (!g_trace.file.empty() && (!plugin || g_trace.file.find("/data/") != std::string::npos)))
        return;
    g_trace.file = path;
}

static std::string place_text(pid_t pid, uint64_t address, bool note = false)
{
    std::string text;
    std::string path;

    if (!find_place(pid, address, text, &path))
        return format("%#lx", (unsigned long)address);
    if (note)
        note_file(path);
    return text;
}

static std::string fault_text(const Fault& fault)
{
    switch (fault.trap)
    {
        case 1:
            return "invalid instruction";
        case 3:
            return "breakpoint";
        case 9:
            return "protection fault, the address makes no sense";
        case 12:
        {
            bool there = (fault.error & 1) != 0;
            bool writing = (fault.error & 2) != 0;
            bool running = (fault.error & 16) != 0;

            if (fault.address < 0x10000)
                return format("a pointer that was never set (0x%lx)", fault.address);
            return format("page fault, %s %#lx, which %s", running ? "running" : writing ? "writing"
                                                                                         : "reading",
                          fault.address, !there ? "does not exist" : running ? "is not code"
                                                                 : writing   ? "is write-protected"
                                                                             : "may not be read");
        }
        case 18:
            return "division by zero";
    }
    if (fault.signal == SIGSYS)
        return "a system call that games may not make, or the game was told to exit";
    return format("signal %d, trap %d, address %#lx", fault.signal, fault.trap, fault.address);
}

static std::string callers_text(pid_t pid, const struct reg& regs, bool note = false)
{
    std::string text;
    uint64_t frame = (uint64_t)regs.r_rbp;

    for (int i = 0; i < 10; i++)
    {
        uint64_t pair[2] = {};

        if (frame < 0x10000 || (frame & 7) != 0 ||
            remote_read_running(pid, (intptr_t)frame, pair, sizeof(pair)) != 0 || pair[1] < 0x10000)
            break;
        text += (text.empty() ? "" : " < ") + place_text(pid, pair[1], note);
        if (pair[0] <= frame)
            break;
        frame = pair[0];
    }
    return text.empty() ? "unknown" : text;
}

// Unused pages in the middle of a large variable don't exist. They read as zero,
// stopping there would miss everything behind them.
static std::vector<uint64_t> read_stack(pid_t pid, uint64_t from, uint64_t to)
{
    std::vector<uint64_t> stack;

    for (uint64_t at = from & ~7ul; at < to;)
    {
        uint64_t page[4096 / 8] = {};
        size_t len = std::min<uint64_t>(4096 - (at & 4095), (to - at + 7) & ~7ul);

        remote_read_running(pid, (intptr_t)at, page, len);
        stack.insert(stack.end(), page, page + len / 8);
        at += len;
    }
    return stack;
}

// Not every function keeps a frame pointer, so callers_text() misses some.
static std::string stack_text(pid_t pid, const std::vector<uint64_t>& stack, uint64_t top, int most)
{
    std::map<uint64_t, bool> regions;
    std::set<uint64_t> seen;
    std::string text;

    for (uint64_t value : stack)
    {
        std::string place;

        if (value < 0x10000 || value >= 0x800000000000 || (value > top - 0x100000 && value < top + 0x1000000))
            continue;
        auto region = regions.find(value >> 16);
        if ((region != regions.end() && !region->second) || !seen.insert(value).second)
            continue;
        bool found = find_place(pid, value, place);
        if (region == regions.end())
            regions[value >> 16] = found;
        if (!found)
            continue;
        text += (text.empty() ? "" : ", ") + place;
        if (--most <= 0)
            break;
    }
    return text.empty() ? "nothing from any file" : text;
}

static std::string code_text(pid_t pid, intptr_t address, size_t len)
{
    uint8_t code[32] = {};
    std::string text;

    if (remote_read_running(pid, address, code, std::min(len, sizeof(code))) != 0)
        return "cannot be read ";
    for (size_t i = 0; i < std::min(len, sizeof(code)); i++)
        text += format("%02x ", code[i]);
    return text;
}

static void log_fault(pid_t pid, const Fault& fault)
{
    const struct reg& regs = fault.regs;
    const std::pair<const char*, uint64_t> named[] = {
        {"rax", regs.r_rax},
        {"rbx", regs.r_rbx},
        {"rcx", regs.r_rcx},
        {"rdx", regs.r_rdx},
        {"rsi", regs.r_rsi},
        {"rdi", regs.r_rdi},
        {"r8", regs.r_r8},
        {"r9", regs.r_r9},
        {"r10", regs.r_r10},
        {"r11", regs.r_r11},
        {"r12", regs.r_r12},
        {"r13", regs.r_r13},
        {"r14", regs.r_r14},
        {"r15", regs.r_r15},
    };
    std::string pointers;

    for (const auto& entry : named)
    {
        std::string place;
        if (entry.second >= 0x10000 && entry.second < 0x800000000000 && find_place(pid, entry.second, place))
            pointers += format("%s%s = %s", pointers.empty() ? "" : ", ", entry.first, place.c_str());
    }

    logf("trace:   at %s < %s", place_text(pid, (uint64_t)regs.r_rip, true).c_str(),
         callers_text(pid, regs, true).c_str());
    uint64_t top = (uint64_t)regs.r_rsp;
    logf("trace:   on the stack: %s", stack_text(pid, read_stack(pid, top, top + kStackLooks * 8), top,
                                                 kStackShown)
                                          .c_str());
    logf("trace:   code %s| before it %s", code_text(pid, regs.r_rip, 16).c_str(),
         code_text(pid, regs.r_rip - 32, 32).c_str());
    if (fault.jump_from)
        logf("trace:   last jump from %s to %s", place_text(pid, fault.jump_from).c_str(),
             place_text(pid, fault.jump_to).c_str());
    logf("trace:   rax=%lx rbx=%lx rcx=%lx rdx=%lx rsi=%lx rdi=%lx rbp=%lx rsp=%lx", regs.r_rax, regs.r_rbx,
         regs.r_rcx, regs.r_rdx, regs.r_rsi, regs.r_rdi, regs.r_rbp, regs.r_rsp);
    logf("trace:   r8=%lx r9=%lx r10=%lx r11=%lx r12=%lx r13=%lx r14=%lx r15=%lx", regs.r_r8, regs.r_r9,
         regs.r_r10, regs.r_r11, regs.r_r12, regs.r_r13, regs.r_r14, regs.r_r15);
    if (!pointers.empty())
        logf("trace:   %s", pointers.c_str());
}

// The PS5 doesn't report an error to the debugger when the program has a handler for
// it. But the kernel leaves the thread's state (mcontext_t) on the stack for that
// handler, so it can be read from there while the handler runs.
static bool find_caught_fault(const std::vector<uint64_t>& stack, Fault& fault)
{
    enum
    {
        kRdi = 1,
        kRsi,
        kRdx,
        kRcx,
        kR8,
        kR9,
        kRax,
        kRbx,
        kRbp,
        kR10,
        kR11,
        kR12,
        kR13,
        kR14,
        kR15,
        kTrap,
        kAddress,
        kDataSegments,
        kError,
        kRip,
        kCodeSegment,
        kFlags,
        kRsp,
        kStackSegment,
        kSize,
        kStateEnd
    };
    constexpr uint64_t kPs5Size = 0x480;
    constexpr size_t kJumpFrom = 28;
    bool found = false;

    for (size_t i = 0; i + kStateEnd <= stack.size(); i++)
    {
        const uint64_t* state = &stack[i];
        uint64_t size = state[kSize];

        if ((state[kCodeSegment] != 0x43 && state[kCodeSegment] != 0x33) || state[kStackSegment] != 0x3b ||
            size < 0x300 || size > 0x1000 || (size & 7) != 0)
            continue;

        Fault caught;
        struct __siginfo info = {};
        size_t behind = i + (size + 52 + 15) / 16 * 2;

        if (behind + sizeof(info) / 8 <= stack.size())
            memcpy(&info, &stack[behind], sizeof(info));
        if (info.si_signo > 0 && info.si_signo < 32)
        {
            caught.signal = info.si_signo;
            caught.sent = info.si_code == SI_LWP || info.si_code == SI_USER;
        }
        caught.trap = (int)(uint32_t)state[kTrap];
        caught.address = state[kAddress];
        caught.error = state[kError];
        if (size == kPs5Size && i + kJumpFrom + 1 < stack.size())
        {
            caught.jump_from = state[kJumpFrom];
            caught.jump_to = state[kJumpFrom + 1];
        }
        caught.regs.r_rdi = (register_t)state[kRdi];
        caught.regs.r_rsi = (register_t)state[kRsi];
        caught.regs.r_rdx = (register_t)state[kRdx];
        caught.regs.r_rcx = (register_t)state[kRcx];
        caught.regs.r_r8 = (register_t)state[kR8];
        caught.regs.r_r9 = (register_t)state[kR9];
        caught.regs.r_rax = (register_t)state[kRax];
        caught.regs.r_rbx = (register_t)state[kRbx];
        caught.regs.r_rbp = (register_t)state[kRbp];
        caught.regs.r_r10 = (register_t)state[kR10];
        caught.regs.r_r11 = (register_t)state[kR11];
        caught.regs.r_r12 = (register_t)state[kR12];
        caught.regs.r_r13 = (register_t)state[kR13];
        caught.regs.r_r14 = (register_t)state[kR14];
        caught.regs.r_r15 = (register_t)state[kR15];
        caught.regs.r_rip = (register_t)state[kRip];
        caught.regs.r_rsp = (register_t)state[kRsp];

        // This can be a signal the program sent itself, then the real error is
        // further down.
        if (!found || !caught.sent)
            fault = caught;
        found = true;
        if (!caught.sent)
            break;
        i += kStateEnd;
    }
    return found;
}

static bool read_caught_fault(pid_t pid, const struct reg& now, Fault& fault, std::vector<uint64_t>& stack)
{
    uint64_t start = (uint64_t)now.r_rsp & ~7ul;
    uint64_t end = start + kHandlerStack;
    uint64_t frame = (uint64_t)now.r_rbp;
    uint64_t last = 0;

    // What comes long after the outermost frame belongs to other threads.
    for (int i = 0; i < 64 && frame >= start && frame < end && (frame & 7) == 0; i++)
    {
        uint64_t next = 0;

        last = frame;
        if (remote_read_running(pid, (intptr_t)frame, &next, sizeof(next)) != 0 || next <= frame)
            break;
        frame = next;
    }
    if (last)
        end = std::min(end, last + 8192);

    stack = read_stack(pid, start, end);
    return find_caught_fault(stack, fault);
}

static void count_fault(const Fault& fault)
{
    g_trace.faults++;
    g_trace.file.clear();
    g_trace.what = fault_text(fault);
    g_trace.address = fault.trap == 12 ? fault.address : 0;
}

static bool note_fault(int signal)
{
    struct ptrace_lwpinfo info = {};
    pid_t pid = g_trace.pid;
    Fault fault;

    if (call_ptrace(PT_LWPINFO, pid, (caddr_t)&info, sizeof(info)) != 0 ||
        call_ptrace(PT_GETREGS, info.pl_lwpid, (caddr_t)&fault.regs, 0) != 0)
    {
        logf("trace: signal %d, but not from where (errno %d)", signal, errno);
        return true;
    }

    std::string thread = format("thread %d \"%.*s\"", (int)info.pl_lwpid, (int)sizeof(info.pl_tdname), info.pl_tdname);
    fault.signal = signal;
    fault.error = fault.regs.r_err;
    if (info.pl_flags & PL_FLAG_SI)
    {
        const struct __siginfo& cause = info.pl_siginfo;
        fault.trap = cause.si_trapno;
        fault.address = (unsigned long)cause.si_addr;
        fault.sent = cause.si_code == SI_LWP || cause.si_code == SI_USER;
    }

    if (fault.sent)
    {
        Fault caught;
        std::vector<uint64_t> stack;

        logf("trace: %s was sent signal %d by the program itself, at %s < %s", thread.c_str(), signal,
             place_text(pid, (uint64_t)fault.regs.r_rip).c_str(), callers_text(pid, fault.regs).c_str());
        if (!read_caught_fault(pid, fault.regs, caught, stack))
        {
            if (g_trace.faults == 0)
            {
                log_fault(pid, fault);
                logf("trace: no error that it caught before that, further down the stack: %s",
                     stack_text(pid, stack, (uint64_t)fault.regs.r_rsp, kStackShown * 5).c_str());
            }
        }
        else if (!g_trace.places.count((uint64_t)caught.regs.r_rip))
        {
            count_fault(caught);
            logf("trace: that is only how it ends the game. The error it caught before: %s", g_trace.what.c_str());
            log_fault(pid, caught);
        }
        g_trace.gave_up = g_trace.faults > 0;
        return false;
    }

    count_fault(fault);

    // Plugins that probe addresses cause the same fault over and over.
    if (g_trace.shown >= kTraceShown || !g_trace.places.insert((uint64_t)fault.regs.r_rip).second)
    {
        place_text(pid, (uint64_t)fault.regs.r_rip, true);
        return g_trace.faults < kTraceFaults;
    }
    g_trace.shown++;
    logf("trace: fault %d %ld ms after the start, %s: %s", g_trace.faults, now_ms() - g_trace.started_ms,
         thread.c_str(), g_trace.what.c_str());
    log_fault(pid, fault);
    return true;
}

static int read_signal(int status, bool& more)
{
    int signal = WSTOPSIG(status);

    switch (signal)
    {
        case SIGSEGV:
        case SIGBUS:
        case SIGILL:
        case SIGFPE:
        case SIGSYS:
        case SIGABRT:
            more = note_fault(signal);
            return signal;
        case SIGTRAP:
        {
            // Breakpoints of the plugin itself have to reach the plugin.
            struct ptrace_lwpinfo info = {};
            if (call_ptrace(PT_LWPINFO, g_trace.pid, (caddr_t)&info, sizeof(info)) != 0 ||
                !(info.pl_flags & PL_FLAG_SI) || info.pl_siginfo.si_trapno != 3)
                return 0;
            more = note_fault(signal);
            return signal;
        }
        case SIGSTOP:
            return 0;
    }
    return signal;
}

static void trace_lost()
{
    logf("trace: the game is gone, %d fault%s", g_trace.faults, g_trace.faults == 1 ? "" : "s");
    g_trace.pid = -1;
}

static void leave_stopped_game(const char* why, int signal)
{
    pid_t pid = g_trace.pid;

    g_trace.pid = -1;
    if (remote_detach(pid, signal) == 0)
        logf("trace: %s, %d fault%s", why, g_trace.faults, g_trace.faults == 1 ? "" : "s");
}

// PT_DETACH only works on a stopped game.
void trace_stop(const char* why, bool force)
{
    if (!is_tracing() || (!force && now_ms() < g_trace.retry_at_ms))
        return;

    long until = now_ms() + kTraceStopMs;
    bool more = true;

    if (!g_trace.stopping && signal_as_debugger(g_trace.pid, SIGSTOP) != 0)
    {
        if (errno == ESRCH)
            trace_lost();
        else
            logf("trace: cannot stop the game (errno %d)", errno);
        g_trace.retry_at_ms = now_ms() + kTraceRetryMs;
        return;
    }
    g_trace.stopping = true;

    for (long left = kTraceStopMs; left > 0; left = until - now_ms())
    {
        int status = 0;
        int stopped = wait_for_stop(g_trace.pid, &status, (int)left);

        if (stopped < 0 || (stopped > 0 && !WIFSTOPPED(status)))
            return trace_lost();
        if (stopped == 0)
            break;
        if (WSTOPSIG(status) == SIGSTOP)
            return leave_stopped_game(why, 0);
        call_ptrace(PT_CONTINUE, g_trace.pid, (caddr_t)1, read_signal(status, more));
    }
    g_trace.retry_at_ms = now_ms() + kTraceRetryMs;
}

void trace_start(pid_t pid)
{
    g_trace = Trace();
    g_trace.game = kernel_dynlib_mapbase_addr(pid, 0);
    g_trace.started_ms = now_ms();
    if (call_ptrace(PT_CONTINUE, pid, (caddr_t)1, 0) != 0)
    {
        logf("trace: not possible (errno %d)", errno);
        remote_detach(pid);
        return;
    }
    g_trace.pid = pid;
}

void trace_tick()
{
    // The whole game stands still until a signal is answered, so don't leave after
    // the first one.
    for (int i = 0; is_tracing() && i < 256; i++)
    {
        int status = 0;
        int stopped = wait_for_stop(g_trace.pid, &status, i == 0 ? 0 : 2);

        if (stopped == 0)
            break;
        if (stopped < 0 || !WIFSTOPPED(status))
            return trace_lost();

        bool more = true;
        bool asked_for = g_trace.stopping && WSTOPSIG(status) == SIGSTOP;
        int signal = read_signal(status, more);

        if (asked_for)
            return leave_stopped_game("done", 0);
        if (!more)
        {
            return leave_stopped_game(g_trace.gave_up ? "the plugin gave up by itself, the console only sees that"
                                                      : "leaving the game alone",
                                      signal);
        }
        if (call_ptrace(PT_CONTINUE, g_trace.pid, (caddr_t)1, signal) != 0 && errno != ESRCH)
        {
            return leave_stopped_game("the game did not run on", signal);
        }
    }
    if (is_tracing() && now_ms() - g_trace.started_ms >= kTraceMs)
        trace_stop("done");
}

void explain_fault(bool crashed, GameEnd& end)
{
    if (g_trace.faults == 0 || (!g_trace.gave_up && !crashed))
        return;

    end.crash = g_trace.what;
    end.crashed_in = file_name(g_trace.file.c_str());
    end.wait_may_help = g_trace.address < 0x10000;
    end.fixed_address = g_trace.game > kPs4GameBase * 2 && !end.crashed_in.empty() && end.crashed_in != "eboot.bin" &&
                        g_trace.address >= (uint64_t)kPs4GameBase && g_trace.address < (uint64_t)kPs4GameBase + 2 * kGameDataSize;
}
