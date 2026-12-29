#include "stub.hpp"
#include "plugin.hpp"
#include "process.hpp"
#include "service.hpp"
#include "trace.hpp"
#include "watch.hpp"

constexpr intptr_t kStubPage = 0x4000;
constexpr uint64_t kContextMagic = 0x3172656461306c70ULL;
constexpr uint32_t kFlagNewThread = 1;
constexpr uint64_t kThreadStackSize = 1024 * 1024;
constexpr long kArmWaitMs = 20000;
constexpr long kStubLoadWaitMs = 120000;
constexpr long kStopHeldLoadMs = 10000;
constexpr int kAttachAttempts = 40;
constexpr int kQuietAttempts = 15;

// dynlib_dlsym to dynlib_get_info_ex
constexpr int kFirstModuleSyscall = 591;
constexpr int kLastModuleSyscall = 608;

constexpr uint32_t kErrorNotReady = 0x80020016;

enum LoadState : uint32_t
{
    kStateArmed = 0,
    kStateLoading = 1,
    kStateEntry = 2,
    kStateDone = 3,
};

struct LoadContext
{
    uint64_t resume;
    uint64_t load_start_module; // 0 = the module is already loaded
    uint64_t find_symbol;       // 0 = do not look for plugin_load
    uint64_t entry;
    int64_t result;
    int64_t entry_result;
    uint64_t pthread_create;
    uint64_t attr_init;
    uint64_t attr_setstacksize;
    int64_t create_result;
    uint64_t thread;
    uint64_t attr;
    uint32_t state;
    uint32_t flags;
    uint64_t stack_size;
    uint64_t magic;
    uint64_t stack; // for a blocking plugin, 0 = the game's own
    char symbol[0x20];
    char path[0x100];
    uint64_t frame;
};

static_assert(offsetof(LoadContext, resume) == 0x00, "stub layout");
static_assert(offsetof(LoadContext, load_start_module) == 0x08, "stub layout");
static_assert(offsetof(LoadContext, find_symbol) == 0x10, "stub layout");
static_assert(offsetof(LoadContext, entry) == 0x18, "stub layout");
static_assert(offsetof(LoadContext, result) == 0x20, "stub layout");
static_assert(offsetof(LoadContext, entry_result) == 0x28, "stub layout");
static_assert(offsetof(LoadContext, pthread_create) == 0x30, "stub layout");
static_assert(offsetof(LoadContext, attr_init) == 0x38, "stub layout");
static_assert(offsetof(LoadContext, attr_setstacksize) == 0x40, "stub layout");
static_assert(offsetof(LoadContext, create_result) == 0x48, "stub layout");
static_assert(offsetof(LoadContext, thread) == 0x50, "stub layout");
static_assert(offsetof(LoadContext, attr) == 0x58, "stub layout");
static_assert(offsetof(LoadContext, state) == 0x60, "stub layout");
static_assert(offsetof(LoadContext, flags) == 0x64, "stub layout");
static_assert(offsetof(LoadContext, stack_size) == 0x68, "stub layout");
static_assert(offsetof(LoadContext, stack) == 0x78, "stub layout");
static_assert(offsetof(LoadContext, symbol) == 0x80, "stub layout");
static_assert(offsetof(LoadContext, path) == 0xa0, "stub layout");
static_assert(offsetof(LoadContext, frame) == 0x1a0, "stub layout");
static_assert(sizeof(LoadContext) <= kStubPage, "stub layout");
static_assert(kStubPage * 2 == kRegionSize, "stub layout");

extern "C" {
extern const uint8_t ploader_stub[];
extern const uint8_t ploader_stub_enter[];
extern const uint8_t ploader_stub_leave[];
extern const uint8_t ploader_stub_end[];
}

// This runs inside the game, on one of its own threads. That thread was taken out of
// the middle of something and has to go back to the exact same instruction, so every
// register is saved and restored, the vector state too.
__asm__(R"(
    .intel_syntax noprefix
    .pushsection .rodata.ploader_stub, "a", @progbits
    .balign 16
    .globl ploader_stub, ploader_stub_enter, ploader_stub_leave, ploader_stub_end

ploader_stub:
.Lploader_stub:
    # A thread that was stopped in a system call which gets restarted comes back
    # two bytes early, at the "jmp" right before ploader_stub_enter. It has to
    # return to the system call instruction then.
.Lrestarted:
    lea     rsp, [rsp - 0x100]
    pushfq
    sub     qword ptr [rip + .Lploader_stub + 0x4000], 2
    popfq
    lea     rsp, [rsp + 0x100]
    jmp     .Lploader_enter
    jmp     .Lrestarted

ploader_stub_enter:
.Lploader_enter:
    # Red zone: the interrupted function may keep data below its stack pointer.
    # lea because sub would change the flags.
    lea     rsp, [rsp - 0x100]
    pushfq
    push    rax
    push    rbx
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    push    rbp
    push    r8
    push    r9
    push    r10
    push    r11
    push    r12
    push    r13
    push    r14
    push    r15
    cld
    mov     rbp, rsp
    lea     rbx, [rip + .Lploader_stub + 0x4000]
    mov     [rbx + 0x1a0], rbp

    # xsave area: 512 legacy + 64 header + 256 AVX
    sub     rsp, 0x340
    and     rsp, -64
    mov     r12, rsp
    xor     eax, eax
    mov     [r12 + 0x200], rax
    mov     [r12 + 0x208], rax
    mov     [r12 + 0x210], rax
    mov     [r12 + 0x218], rax
    mov     [r12 + 0x220], rax
    mov     [r12 + 0x228], rax
    mov     [r12 + 0x230], rax
    mov     [r12 + 0x238], rax
    mov     eax, 7
    xor     edx, edx
    # The kernel only sets this state up on first use, stmxcsr is that use.
    stmxcsr [r12 + 0x18]
    xsave64 [r12]
    fninit

    test    dword ptr [rbx + 0x64], 1
    jnz     .Lnew_thread
    mov     rdi, rbx
    mov     rax, [rbx + 0x78]
    test    rax, rax
    cmovnz  rsp, rax
    call    .Lload
    jmp     .Lleave

.Lnew_thread:
    xor     r13d, r13d
    mov     rax, [rbx + 0x38]
    test    rax, rax
    jz      .Lcreate
    lea     rdi, [rbx + 0x58]
    call    rax
    test    eax, eax
    jnz     .Lcreate
    lea     rdi, [rbx + 0x58]
    mov     rsi, [rbx + 0x68]
    call    qword ptr [rbx + 0x40]
    test    eax, eax
    jnz     .Lcreate
    lea     r13, [rbx + 0x58]
.Lcreate:
    lea     rdi, [rbx + 0x50]
    mov     rsi, r13
    lea     rdx, [rip + .Lload]
    mov     rcx, rbx
    call    qword ptr [rbx + 0x30]
    cdqe
    test    rax, rax
    jz      .Lcreated
    test    r13, r13
    jz      .Lcreated
    xor     r13d, r13d
    jmp     .Lcreate
.Lcreated:
    mov     [rbx + 0x48], rax
    jmp     .Lleave

    # ploader sends the thread here if a blocking plugin crashed or never came back. It
    # can be in a system call as well, so there are the same two bytes in front.
    jmp     .Lgive_up
ploader_stub_leave:
.Lgive_up:
    lea     rbx, [rip + .Lploader_stub + 0x4000]
    mov     rbp, [rbx + 0x1a0]
    lea     r12, [rbp - 0x340]
    and     r12, -64

.Lleave:
    mov     eax, 7
    xor     edx, edx
    stmxcsr [r12 - 8]
    xrstor64 [r12]
    mov     rsp, rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     r11
    pop     r10
    pop     r9
    pop     r8
    pop     rbp
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rbx
    pop     rax
    popfq
    lea     rsp, [rsp + 0x100]
    jmp     qword ptr [rip + .Lploader_stub + 0x4000]

.Lload:
    push    rbx
    mov     rbx, rdi
    mov     dword ptr [rbx + 0x60], 1
    mov     rax, [rbx + 0x08]
    test    rax, rax
    jz      .Lentry
    lea     rdi, [rbx + 0xa0]
    xor     esi, esi
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    xor     r9d, r9d
    call    rax
    cdqe
    mov     [rbx + 0x20], rax
    test    eax, eax
    jle     .Ldone
    mov     rcx, [rbx + 0x10]
    test    rcx, rcx
    jz      .Lentry
    mov     edi, eax
    lea     rsi, [rbx + 0x80]
    lea     rdx, [rbx + 0x18]
    call    rcx
.Lentry:
    mov     rax, [rbx + 0x18]
    test    rax, rax
    jz      .Ldone
    mov     dword ptr [rbx + 0x60], 2
    xor     edi, edi
    xor     esi, esi
    call    rax
    cdqe
    mov     [rbx + 0x28], rax
.Ldone:
    mov     dword ptr [rbx + 0x60], 3
    xor     eax, eax
    pop     rbx
    ret
ploader_stub_end:
    .popsection
    .att_syntax prefix
)");

static intptr_t remote_resolve(pid_t pid, const char* symbol)
{
    intptr_t addr = kernel_dynlib_dlsym(pid, 0x1, symbol);
    return addr ? addr : kernel_dynlib_dlsym(pid, 0x2001, symbol);
}

static pid_t main_thread_of(pid_t pid)
{
    lwpid_t first = 0;
    return call_ptrace(PT_GETLWPLIST, pid, (caddr_t)&first, 1) == 1 && first > 0 ? first : stopped_thread(pid);
}

// Loading a module takes locks inside the system libraries. If the main thread is
// paused while it holds one of them, the load can hang.
static bool is_quiet_moment(pid_t pid, const struct reg& regs)
{
    uint32_t handle = 1;
    bool pending = false;
    int number = current_syscall(pid, regs, pending);

    if (number >= 0)
        return number != SYS_mmap && number != SYS_munmap && number != SYS_mprotect &&
               (number < kFirstModuleSyscall || number > kLastModuleSyscall);
    return kernel_dynlib_find_handle(pid, (intptr_t)regs.r_rip, &handle) == 0 && handle == 0;
}

// 0: not possible right now, -1: the game refused.
static intptr_t map_region(pid_t pid, bool blocking)
{
    GameMemory& memory = game_memory(pid);
    struct reg regs;
    bool pending = false;
    bool first = !memory.next;

    if (memory.left > 0)
        return remote_new_region(pid);

    if (call_ptrace(PT_GETREGS, stopped_thread(pid), (caddr_t)&regs, 0) != 0)
        return 0;
    current_syscall(pid, regs, pending);
    if (pending)
        return 0;

    intptr_t region = remote_new_region(pid);
    if (region && first && blocking)
        memory.stack = remote_map(pid, kHeldStackSize);
    return region ? region : -1;
}

// kernel_mprotect changes the whole mapping, so code and data have to share one.
// Both pages are written first, otherwise they don't exist yet when it's called.
static bool place_stub(pid_t pid, pid_t thread, struct reg regs, intptr_t region, LoadContext& context)
{
    context.resume = (uint64_t)regs.r_rip;
    context.magic = kContextMagic;
    regs.r_rip = region + (ploader_stub_enter - ploader_stub);

    return remote_write(pid, ploader_stub, region, (size_t)(ploader_stub_end - ploader_stub)) == 0 &&
           remote_write(pid, &context, region + kStubPage, sizeof(context)) == 0 &&
           kernel_mprotect(pid, region, kRegionSize, PROT_READ | PROT_WRITE | PROT_EXEC) == 0 &&
           call_ptrace(PT_SETREGS, thread, (caddr_t)&regs, 0) == 0;
}

// With "held" the game stays attached and stopped, that's for blocking plugins.
static intptr_t arm_stub(pid_t pid, LoadContext context, bool& gone, pid_t* held = nullptr)
{
    intptr_t region = 0;
    struct reg regs = {};
    pid_t thread = -1;
    bool armed = false;

    trace_stop("making room for the next plugin", true);
    for (int attempt = 0; !armed && attempt < kAttachAttempts; attempt++)
    {
        if (attempt > 0)
            idle(kRetryMs);
        if (!process_is_alive(pid))
        {
            gone = true;
            return 0;
        }
        if (remote_attach(pid) != 0)
            return 0;

        if (!region)
            region = map_region(pid, held != nullptr);
        if (region > 0)
        {
            if (held && game_memory(pid).stack)
                context.stack = (uint64_t)(game_memory(pid).stack + kHeldStackSize);

            // All threads ran during that call, so the main thread has moved since
            // the attach.
            thread = main_thread_of(pid);
            if (call_ptrace(PT_GETREGS, thread, (caddr_t)&regs, 0) == 0 &&
                (attempt >= kQuietAttempts || is_quiet_moment(pid, regs)))
                armed = place_stub(pid, thread, regs, region, context);
        }

        if (armed && held)
            *held = thread;
        else if (armed && g_options.verbose && g_options.debug_log)
            trace_start(pid);
        else
            remote_detach(pid);
        if (region < 0)
            return 0;
    }
    if (!armed)
    {
        logf("the main thread could not be borrowed (errno %d)", errno);
        return 0;
    }

    logf("main thread %d borrowed at rip=%#lx rsp=%#lx, stub at %#lx", (int)thread,
         (unsigned long)regs.r_rip, (unsigned long)regs.r_rsp, (unsigned long)region);
    return region;
}

// A finished one gets read again: the first copy can have the new state with the old result.
static bool read_context(pid_t pid, intptr_t region, LoadContext& context, long started)
{
    for (;;)
    {
        LoadContext seen = {};
        uint32_t before = context.state;

        if (remote_read_running(pid, region + kStubPage, &seen, sizeof(seen)) != 0 || seen.magic != kContextMagic)
            return false;
        context = seen;
        if (context.state == before)
            return true;
        logf("stub: %s after %ld ms",
             context.state == kStateLoading ? "loading the module" : context.state == kStateEntry ? "in plugin_load"
                                                                                                  : "done",
             now_ms() - started);
    }
}

static bool follow_stub(pid_t pid, intptr_t region, LoadContext& context, bool& finished)
{
    long started = now_ms();

    finished = false;
    for (;;)
    {
        if (read_context(pid, region, context, started))
        {
            bool no_thread = (context.flags & kFlagNewThread) && context.create_result != 0 &&
                             context.create_result != INT64_MIN;
            if (context.state == kStateDone || no_thread)
            {
                finished = true;
                return true;
            }
        }

        watch_tick();
        if (!process_is_alive(pid))
            return false;

        long elapsed = now_ms() - started;
        if (elapsed > (context.state == kStateArmed ? kArmWaitMs : kStubLoadWaitMs) || g_stop)
            return true;
        idle(is_tracing() ? 5 : 25);
    }
}

// For a blocking plugin, ploader stays attached until it has loaded. If it crashes or never
// comes back, the main thread gets sent back and the game goes on without the plugin.
static bool follow_held_stub(pid_t pid, pid_t thread, intptr_t region, LoadContext& context, bool& finished, bool& crashed)
{
    long started = now_ms();
    long until = started + kBlockingLoadWaitMs;
    long idle_ms = 0;

    finished = false;
    crashed = false;
    call_ptrace(PT_CONTINUE, pid, (caddr_t)1, 0);
    for (;;)
    {
        int status = 0;
        int stopped = wait_for_stop(pid, &status, 5);

        if (stopped < 0 || (stopped > 0 && !WIFSTOPPED(status)))
        {
            // The PS5 takes a moment to clear the closed game away.
            for (int i = 0; i < 50 && process_is_alive(pid); i++)
                idle(20);
            return false;
        }

        read_context(pid, region, context, started);
        crashed = stopped > 0 && context.state == kStateLoading && thread_crashed(pid, thread, status);
        if (crashed)
        {
            logf_sev(LogSeverity::Warn, "stub: the plugin crashed with signal %d after %ld ms", WSTOPSIG(status), now_ms() - started);
            break;
        }

        // Any other signal is the game's own business and has to reach it, some engines
        // pause their threads that way.
        if (stopped > 0)
            call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal_to_pass(status));

        // A game that ploader leaves with a hanging main thread stays frozen.
        if (g_stop)
            until = std::min(until, now_ms() + kStopHeldLoadMs);
        if (context.state == kStateDone || now_ms() >= until || (context.state == kStateArmed && now_ms() - started > kArmWaitMs))
            break;

        // The settings page, but not after every signal, there can be thousands.
        if (stopped == 0 || now_ms() >= idle_ms)
        {
            watch_tick();
            idle(stopped == 0 ? 5 : 1);
            idle_ms = now_ms() + 50;
        }
    }

    if (!crashed)
    {
        remote_stop(pid);
        read_context(pid, region, context, started);
        finished = context.state == kStateDone;
        if (!process_is_alive(pid))
            return finished;
    }

    if (crashed || context.state == kStateLoading)
    {
        struct reg regs;

        if (call_ptrace(PT_GETREGS, thread, (caddr_t)&regs, 0) == 0)
        {
            regs.r_rip = (uint64_t)(region + (ploader_stub_leave - ploader_stub));
            call_ptrace(PT_SETREGS, thread, (caddr_t)&regs, 0);
        }
    }
    if (finished && g_options.verbose && g_options.debug_log)
        trace_start(pid);
    else
        remote_detach(pid);
    return true;
}

static LoadContext new_context(pid_t pid, bool new_thread)
{
    LoadContext context = {};

    context.pthread_create = remote_resolve_nid(pid, kNidPthreadCreate);
    if (new_thread)
    {
        context.flags = kFlagNewThread;
        context.create_result = INT64_MIN;
        context.stack_size = kThreadStackSize;
        context.attr_init = remote_resolve(pid, "pthread_attr_init");
        context.attr_setstacksize = remote_resolve(pid, "pthread_attr_setstacksize");
        if (!context.attr_setstacksize)
            context.attr_init = 0;
    }
    return context;
}

void call_plugin_load(pid_t pid, const ResolvedPlugin& plugin, LoadReport& report)
{
    intptr_t entry = plugin.call_entry && !report.entry_called
                         ? kernel_dynlib_dlsym(pid, (uint32_t)report.handle, "plugin_load")
                         : 0;
    bool finished = false;
    bool gone = false;

    if (entry <= 0)
        return;
    logf("calling plugin_load at %#lx", (unsigned long)entry);

    LoadContext context = new_context(pid, !plugin.main_thread);
    context.entry = (uint64_t)entry;
    intptr_t region = arm_stub(pid, context, gone);

    if (region && follow_stub(pid, region, context, finished))
    {
        report.entry_called = true;
        report.entry_result = context.entry_result;
        if (!finished)
            report.result = LoadResult::Started;
    }
    else
        logf("plugin_load of %s could not be called", file_name(plugin.path.c_str()));
}

LoadReport load_with_stub(pid_t pid, const ResolvedPlugin& plugin)
{
    LoadReport report;
    LoadContext context = new_context(pid, !plugin.main_thread && !plugin.blocking);

    context.load_start_module = remote_resolve_nid(pid, kNidLoadStartModule);
    if (!context.load_start_module || !context.pthread_create)
    {
        report.result = LoadResult::Again;
        report.note = "the game is not ready";
        return report;
    }
    if (plugin.path.size() >= sizeof(context.path))
    {
        report.note = "its path is too long";
        return report;
    }

    // A blocking plugin only has to load while the game waits, plugin_load comes after that.
    if (plugin.call_entry && !plugin.blocking)
        context.find_symbol = remote_resolve(pid, "sceKernelDlsym");
    strlcpy(context.symbol, "plugin_load", sizeof(context.symbol));
    strlcpy(context.path, plugin.path.c_str(), sizeof(context.path));

    bool gone = false;
    pid_t held = -1;
    intptr_t region = arm_stub(pid, context, gone, plugin.blocking ? &held : nullptr);
    if (!region)
    {
        report.result = gone ? LoadResult::Failed : LoadResult::Again;
        report.note = gone ? "the game closed" : "the game could not be paused";
        return report;
    }

    bool finished = false;
    bool crashed = false;
    if (!(plugin.blocking ? follow_held_stub(pid, held, region, context, finished, crashed)
                          : follow_stub(pid, region, context, finished)))
    {
        report.note = "the game closed while the plugin was starting";
        return report;
    }

    if (crashed)
    {
        uint32_t handle = 0;
        if (find_module_handle(pid, plugin.path, handle) != 0)
            report.result = LoadResult::Refused;
        report.note = "it crashed while it was starting";
        return report;
    }
    if (plugin.blocking && context.state == kStateLoading)
    {
        game_memory(pid).stack = 0; // what it started may still use that one
        report.note = "it did not finish starting";
        return report;
    }

    if (finished && context.state != kStateDone)
    {
        logf("pthread_create failed with %lld", (long long)context.create_result);
        report.note = "the game could not start a new thread";
        return report;
    }

    report.handle = context.result;
    if (!finished)
    {
        report.result = LoadResult::Started;
        report.note = context.state == kStateArmed ? "waiting for the game's main thread" : "still starting";
        report.entry_called = context.state == kStateEntry;
        return report;
    }

    if ((int32_t)context.result <= 0)
    {
        report.error = (uint32_t)context.result;
        report.result = report.error == kErrorNotReady ? LoadResult::Again : LoadResult::Refused;
        report.note = format("%s (%#x)", explain_load_error(report.error), report.error);
        return report;
    }

    report.result = LoadResult::Confirmed;
    report.entry_called = context.entry != 0;
    report.entry_result = context.entry_result;

    // sceKernelDlsym doesn't always find it, the kernel's module table can.
    call_plugin_load(pid, plugin, report);

    logf("%s: handle %lld at %#lx, plugin_load %s", file_name(plugin.path.c_str()), (long long)report.handle,
         (unsigned long)kernel_dynlib_mapbase_addr(pid, (uint32_t)report.handle),
         report.entry_called ? format("returned %lld", (long long)report.entry_result).c_str() : "not exported");
    return report;
}
