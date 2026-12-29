#include "watch.hpp"
#include "process.hpp"
#include "sandbox.hpp"
#include "trace.hpp"
#include "util.hpp"

#include <sstream>

constexpr const char* kConsoleLogPath = "/dev/klog";
constexpr intptr_t kProcThreads = 0x10;
constexpr intptr_t kThreadNext = 0x10;
constexpr long kWatchReportsMs[] = {5000, 30000, 90000};
constexpr long kWatchAfterMs = 2000;
constexpr size_t kMaxConsoleLog = 128 * 1024;
constexpr int kCrashReportLines = 400;
constexpr int kMaxDataDepth = 12;
constexpr int kMaxDataEntries = 200000;
constexpr size_t kWrittenShown = 12;
constexpr int kWrittenLines = 30;

struct Module
{
    std::string path;
    uint64_t start = 0;
    uint64_t end = 0;
};

struct CrashReport
{
    int lines_left = 0;
    bool ours = false;
    bool skip_module = false;
    std::string signal;
    std::string reason;
    uint64_t address = 0;
    uint64_t code = 0;
    std::vector<Module> modules;
};

struct Watch
{
    pid_t pid = -1;
    std::string plugin;
    long started_ms = 0;
    long closed_ms = 0;
    long crashed_ms = 0;
    time_t started_at = 0;
    size_t reports = 0;
    size_t copied = 0;
    CrashReport report;
    CrashReport crash;
    std::string last_line;
    int repeats = 0;
    std::map<int, std::string> threads;
};

static Watch g_watch;
static int g_console_log = -1;
static std::string g_console_line;

// There is no call that lists another program's threads, so this reads the kernel's
// list. The offsets come from ploader's own thread, whose number and name are known.
struct ThreadLayout
{
    int number = -1;
    int name = -1;
};

static const ThreadLayout& thread_layout()
{
    static ThreadLayout layout;
    static bool tried = false;
    constexpr const char* kProbe = "ploader-names";

    if (tried)
        return layout;
    tried = true;

    long self = 0;
    char bytes[0x400] = {};
    intptr_t thread = 0;

    if (syscall(SYS_thr_self, &self) != 0 || syscall(SYS_thr_set_name, self, kProbe) != 0)
        return layout;
    thread = (intptr_t)kernel_getlong(kernel_get_proc(getpid()) + kProcThreads);
    if (!is_kernel_address(thread) || kernel_copyout(thread, bytes, sizeof(bytes)) != 0)
        return layout;

    for (int i = 0x20; i + 32 < (int)sizeof(bytes); i += 4)
    {
        int32_t value = 0;
        memcpy(&value, bytes + i, sizeof(value));
        if (layout.number < 0 && value == (int32_t)self)
            layout.number = i;
        if (layout.name < 0 && strncmp(bytes + i, kProbe, strlen(kProbe) + 1) == 0)
            layout.name = i;
    }
    return layout;
}

static std::map<int, std::string> game_threads(pid_t pid)
{
    std::map<int, std::string> threads;
    const ThreadLayout& layout = thread_layout();
    intptr_t proc = kernel_get_proc(pid);

    if (!proc || layout.number < 0 || layout.name < 0)
        return threads;

    uint64_t thread = kernel_getlong(proc + kProcThreads);
    for (int i = 0; is_kernel_address(thread) && i < 512; i++)
    {
        int32_t number = 0;
        char name[20] = {};

        // The thread may have ended in the meantime.
        if ((intptr_t)kernel_getlong(thread + 8) != proc ||
            kernel_copyout(thread + layout.number, &number, sizeof(number)) != 0 ||
            kernel_copyout(thread + layout.name, name, sizeof(name) - 1) != 0)
            break;
        threads[number] = name;
        thread = kernel_getlong(thread + kThreadNext);
    }
    return threads;
}

static std::string value_after(const std::string& line, const char* name)
{
    size_t at = line.find(name);
    return at == std::string::npos ? std::string() : trim(line.substr(at + strlen(name)));
}

static uint64_t hex_after(const std::string& line, const char* name)
{
    std::string value = value_after(line, name);
    return value.empty() ? 0 : strtoull(value.c_str(), nullptr, 16);
}

static std::string without_number(const std::string& line)
{
    size_t start = line[0] == '<' && line.find('>') != std::string::npos ? line.find('>') + 1 : 0;
    start = line.find_first_not_of(" \t", start);
    return start == std::string::npos ? std::string() : line.substr(start);
}

static bool is_report_line(const std::string& line)
{
    std::string text = without_number(line);
    return text == "#" || text.compare(0, 2, "# ") == 0;
}

static bool read_crash_line(const std::string& line)
{
    CrashReport& report = g_watch.report;

    if (line.find("receives a fatal signal") != std::string::npos)
    {
        report = CrashReport();
        report.lines_left = kCrashReportLines;
        return true;
    }
    if (report.lines_left <= 0)
        return false;
    report.lines_left--;
    if (!is_report_line(line))
        return false;

    std::string pid = value_after(line, "# proc ID:");
    if (!pid.empty())
    {
        report.ours = atoi(pid.c_str()) == g_watch.pid;
        if (report.ours && g_watch.crashed_ms == 0)
            g_watch.crashed_ms = now_ms();
    }
    if (report.signal.empty())
        report.signal = value_after(line, "# signal:");
    if (report.reason.empty())
        report.reason = value_after(line, "# reason:");
    if (report.address == 0)
        report.address = hex_after(line, "# fault address:");
    if (report.code == 0)
        report.code = hex_after(line, "# rip:");

    bool useful = true;
    if (line.find("# /") != std::string::npos)
    {
        Module module;
        module.path = value_after(line, "# ");
        report.skip_module = module.path.find("/common/lib/") != std::string::npos;
        report.modules.push_back(module);
        useful = !report.skip_module;
    }
    else if (line.find("text:") != std::string::npos && !report.modules.empty())
    {
        Module& module = report.modules.back();
        if (sscanf(value_after(line, "text:").c_str(), "%lx:%lx", &module.start, &module.end) != 2)
            module.start = module.end = 0;
        useful = !report.skip_module;
    }
    else if (line.find("fingerprint:") != std::string::npos)
        useful = false;

    if (report.ours && !report.signal.empty())
        g_watch.crash = report;
    return useful;
}

static bool is_console_noise(const std::string& line)
{
    static const char* const kNoise[] = {
        "[PFS]",
        "[NPTXO]",
        "[kstuff",
        "kstuff-",
        "[SceShell",
        "[SceLnc",
        "[Syscore",
        "[ResArbitrator]",
        "[CRS",
        "[AvControl]",
        "[SceSystemStateMgr]",
        "[PlayGoCore]",
        "[RNPS]",
        "[CloudConnectMgr]",
        "[AppMgr",
        "[SceRnps",
        "[nexHEN",
        "[libSceSaveData]",
        "[VnaUI",
        "[notification]",
        "[coredump]",
        "[STORAGE",
        "[sceProcessStarter]",
        "[KERNEL]",
        "[BAPM]",
        "[dce-",
        "[mbus]",
        "[TTS",
        "[NoticeScreen",
        "[NPDRM]",
        "[SYSCTL]",
        "HID LOG",
        "#LOGIN",
        "#PROFILE",
        "#### GPU",
        "dipsw(",
        "dl_get_sdk_version",
        "SetDeviceIndex",
        "MSG ",
        "metadbg_",
        "mDBG",
        "@ removeSession",
        "* updateVibration",
        "ERROR: sceSbl",
        "W:/",
        "W:\\",
        "[PS]",
        "ClearSlotInfo",
        "app_param",
        "_sdma_",
        "copyin:",
        "Terminating pid",
        "# process pid",
        "bsize=",
        "EnableEval",
        "InitialSize",
        "SoftLimit",
        "MaxLimit",
        "EnableDebugger",
        "--------",
        "PPRBUG",
        "unregistered",
        "registered.",
        "+++ num clients",
        "original_user",
        "is not approved",
        "Please report",
        "getPidWithIndex",
        "appId(",
        "ly unregistered",
        "pid_td",
        "data",
        "}",
    };
    std::string text = without_number(line);

    if (text.size() < 3 || text.compare(0, 5, "EXEC ") == 0)
        return true;
    return std::any_of(std::begin(kNoise), std::end(kNoise), [&](const char* noise) {
        return text.compare(0, strlen(noise), noise) == 0;
    });
}

static void end_repeats()
{
    if (g_watch.repeats > 0)
        logf("console: the same %d more time%s", g_watch.repeats, g_watch.repeats == 1 ? "" : "s");
    g_watch.repeats = 0;
}

static void copy_console_line(const std::string& line)
{
    bool in_report = g_watch.report.lines_left > 0;
    bool useful = read_crash_line(line);

    if (!useful && ((in_report && is_report_line(line)) || is_console_noise(line)))
        return;
    if (line == g_watch.last_line)
    {
        g_watch.repeats++;
        return;
    }
    if (!useful && g_watch.copied >= kMaxConsoleLog)
        return;
    end_repeats();
    logf("console: %s", line.c_str());
    g_watch.copied += line.size();
    g_watch.last_line = line;
}

static void copy_console_log(bool discard)
{
    char buffer[4096];
    ssize_t size;

    while (g_console_log >= 0 && (size = read(g_console_log, buffer, sizeof(buffer))) > 0)
    {
        for (ssize_t i = 0; i < size && !discard; i++)
        {
            if (buffer[i] != '\n' && buffer[i] != '\r')
                g_console_line.push_back(buffer[i]);
            else if (!g_console_line.empty())
            {
                copy_console_line(g_console_line);
                g_console_line.clear();
            }
        }
    }
}

static void watch_stop()
{
    if (g_console_log >= 0)
        close(g_console_log);
    g_console_log = -1;
    g_watch.pid = -1;
}

void watch_start(pid_t pid, const std::string& plugin)
{
    if (!g_options.verbose || !g_options.debug_log)
        return;

    watch_stop();
    g_watch = Watch();
    g_watch.pid = pid;
    g_watch.plugin = plugin;
    g_watch.started_ms = now_ms();
    g_watch.started_at = time(nullptr);
    g_watch.threads = game_threads(pid);
    g_console_line.clear();

    // Only one program can read it at a time, so a running klog server blocks this.
    g_console_log = open(kConsoleLogPath, O_RDONLY | O_NONBLOCK);
    if (g_console_log < 0 && errno != EBUSY)
    {
        SystemCreds creds(getpid());
        g_console_log = open(kConsoleLogPath, O_RDONLY | O_NONBLOCK);
    }
    if (g_console_log < 0)
        logf("verbose: cannot read %s (errno %d)", kConsoleLogPath, errno);
    copy_console_log(true);
    logf("verbose: watching the game, it has %zu threads", g_watch.threads.size());
}

static void explain_crash(const CrashReport& crash, GameEnd& end)
{
    end.crash = crash.reason.empty() ? crash.signal : crash.reason;
    if (end.crash.empty())
        return;

    // This is what the PS5 reports when a game calls exit().
    if (atoi(end.crash.c_str()) == SIGSYS)
    {
        end.crash = "it was told to exit, or made a system call that games may not make (SIGSYS)";
        end.wait_may_help = false;
        return;
    }

    for (const Module& module : crash.modules)
    {
        if (crash.code >= module.start && crash.code < module.end)
            end.crashed_in = file_name(module.path.c_str());
        if (strcmp(file_name(module.path.c_str()), "eboot.bin") == 0 && module.start > (uint64_t)kPs4GameBase * 2)
        {
            uint64_t size = module.end - module.start + kGameDataSize;
            end.fixed_address = crash.address >= (uint64_t)kPs4GameBase && crash.address < kPs4GameBase + size;
        }
    }
    end.fixed_address = end.fixed_address && !end.crashed_in.empty() && end.crashed_in != "eboot.bin";
}

static void watch_report(long elapsed)
{
    int added = 0;

    for (const auto& thread : game_threads(g_watch.pid))
    {
        if (g_watch.threads.count(thread.first))
            continue;
        logf("verbose: %ld s after %s went in: new thread %d \"%s\"", elapsed / 1000, g_watch.plugin.c_str(),
             thread.first, thread.second.c_str());
        added++;
    }
    if (added == 0)
        logf("verbose: %ld s after %s went in: no new threads in the game", elapsed / 1000,
             g_watch.plugin.c_str());
}

struct WrittenFile
{
    time_t when = 0;
    off_t size = 0;
    std::string path;
};

static void find_written(const std::string& path, int depth, dev_t device, time_t since, int& budget,
                         std::vector<WrittenFile>& found)
{
    struct stat st;

    if (budget-- <= 0 || (depth == 0 ? stat(path.c_str(), &st) : lstat(path.c_str(), &st)) != 0)
        return;
    if (depth == 0)
        device = st.st_dev;
    else if (st.st_dev != device)
        return;

    if (S_ISREG(st.st_mode) && st.st_mtime >= since && strncmp(file_name(path.c_str()), "ploader.", 8) != 0)
    {
        WrittenFile file;
        file.when = st.st_mtime;
        file.size = st.st_size;
        file.path = path;
        found.push_back(file);
    }
    else if (S_ISDIR(st.st_mode) && depth < kMaxDataDepth)
    {
        for (const std::string& name : list_dir(path))
            find_written(path + "/" + name, depth + 1, device, since, budget, found);
    }
}

static bool is_named_after(const std::string& entry, const std::string& plugin)
{
    std::string names[] = {lower(entry.substr(0, entry.rfind('.'))), lower(plugin.substr(0, plugin.rfind('.')))};

    return names[0].size() >= 4 && names[1].size() >= 4 &&
           (names[0].find(names[1]) != std::string::npos || names[1].find(names[0]) != std::string::npos);
}

static bool is_log_name(const std::string& file)
{
    static const char* const kWords[] = {"log", "crash", "error", "debug", "trace", "dump", ".txt"};

    std::string name = lower(file);
    return std::any_of(std::begin(kWords), std::end(kWords), [&](const char* word) {
        return name.find(word) != std::string::npos;
    });
}

static void log_file_end(const std::string& path, off_t size)
{
    char buffer[8192];
    FILE* file = fopen(path.c_str(), "rb");
    size_t len = 0;

    if (!file)
        return;
    off_t from = std::max<off_t>(0, size - (off_t)sizeof(buffer));
    if (fseeko(file, from, SEEK_SET) == 0)
        len = fread(buffer, 1, sizeof(buffer), file);
    fclose(file);

    std::vector<std::string> lines(1);
    size_t strange = 0;
    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)buffer[i];
        if (c == '\n')
            lines.emplace_back();
        else if (c == '\t' || c >= ' ')
            lines.back().push_back((char)c);
        else if (c != '\r')
            strange++;
    }
    if (strange * 20 > len)
    {
        logf("written:   is not text");
        return;
    }
    if (from > 0)
        lines.erase(lines.begin());
    if (!lines.empty() && lines.back().empty())
        lines.pop_back();
    for (size_t i = lines.size() > kWrittenLines ? lines.size() - kWrittenLines : 0; i < lines.size(); i++)
        logf("written:   %s", lines[i].substr(0, 300).c_str());
}

// Only the names of other files are logged, because people post this log.
static void log_written_files(time_t since, const std::string& plugin)
{
    SystemCreds creds(getpid());
    std::vector<WrittenFile> found;
    size_t prefix = 0;
    int budget = kMaxDataEntries;

    for (const char* source : kDataDirs)
    {
        if (list_dir(source).empty())
            continue;
        find_written(source, 0, 0, since, budget, found);
        prefix = strlen(source);
        break;
    }

    std::sort(found.begin(), found.end(), [](const WrittenFile& a, const WrittenFile& b) { return a.when > b.when; });
    if (found.empty())
        logf("written: nothing in /data since %s went in", plugin.c_str());
    for (size_t i = 0; i < found.size() && i < kWrittenShown; i++)
    {
        std::string path = found[i].path.substr(prefix + 1);
        std::stringstream parts(path);
        std::string part;
        bool own = false;

        while (std::getline(parts, part, '/'))
            own = own || is_named_after(part, plugin);
        logf("written: /data/%s, %ld bytes", path.c_str(), (long)found[i].size);
        if (own && is_log_name(file_name(path.c_str())))
            log_file_end(found[i].path, found[i].size);
    }
    if (found.size() > kWrittenShown)
        logf("written: and %zu more", found.size() - kWrittenShown);
}

void watch_tick()
{
    trace_tick();
    if (g_watch.pid < 0)
        return;
    copy_console_log(false);

    // The crash report can arrive a little after the game is gone.
    if (g_watch.closed_ms != 0 || !process_is_alive(g_watch.pid))
    {
        if (g_watch.closed_ms == 0)
            g_watch.closed_ms = now_ms();
        if (now_ms() - g_watch.closed_ms < kWatchAfterMs)
            return;

        end_repeats();
        explain_crash(g_watch.crash, g_last_end);
        explain_fault(!g_watch.crash.signal.empty(), g_last_end);
        if (g_watch.crashed_ms != 0)
            g_last_end.after_s = (g_watch.crashed_ms - g_watch.started_ms + 500) / 1000;
        if (!g_last_end.crash.empty() || g_last_end.early)
            log_written_files(g_watch.started_at - 1, g_watch.plugin);
        logf("verbose: done watching, %s", g_last_end.crash.empty() ? "the console did not report a crash"
                                                                    : end_text(g_last_end).c_str());
        watch_stop();
        return;
    }

    long elapsed = now_ms() - g_watch.started_ms;
    if (g_watch.reports < std::size(kWatchReportsMs) && elapsed >= kWatchReportsMs[g_watch.reports])
    {
        g_watch.reports++;
        watch_report(elapsed);
    }
}
