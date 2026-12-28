#include <ps5/kernel.h>

#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <machine/reg.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include "addresses.hpp"
#include "stub.hpp"

#ifndef PLOADER_VERSION
#define PLOADER_VERSION "unknown"
#endif
#ifndef PLOADER_SDK
#define PLOADER_SDK "unknown"
#endif

extern "C" {
	int  sceKernelGetProcessName(pid_t pid, char* name);
	int  sceKernelGetAppInfo(pid_t pid, void* info);
	int  sceKernelSendNotificationRequest(int, const void*, size_t, int);
	int  kernel_proc_getpaddr(pid_t pid, intptr_t addr, intptr_t* paddr, size_t* len);
	int  kernel_dynlib_find_handle(pid_t pid, intptr_t addr, uint32_t* handle);
	intptr_t kernel_get_vmem_entry(pid_t pid, intptr_t addr);
	int  kernel_dynlib_path(pid_t pid, uint32_t handle, char* path, size_t size);
	extern intptr_t KERNEL_ADDRESS_DMAP_BASE;
}

#ifndef PLOADER_ROOT
#define PLOADER_ROOT ""
#endif
#ifndef PLOADER_MAX_PROTECTION
#define PLOADER_MAX_PROTECTION 0x66
#endif

namespace {

	constexpr const char* kPluginDir = PLOADER_ROOT "/data/plugins/";
	constexpr const char* kConfigPath = PLOADER_ROOT "/data/plugins/ploader.toml";
	constexpr const char* kOldConfigPath = PLOADER_ROOT "/data/plugins/ploader.ini";
	constexpr const char* kLogPath = PLOADER_ROOT "/data/plugins/ploader.log";
	constexpr const char* kLockPath = PLOADER_ROOT "/data/plugins/ploader.lock";
	constexpr const char* kSandboxDir = PLOADER_ROOT "/mnt/sandbox/";
	constexpr const char* kGameInfoDirs[] = {
		PLOADER_ROOT "/system_data/priv/appmeta/", PLOADER_ROOT "/system_data/priv/appmeta/external/",
	};
	constexpr const char* kConsoleLogPath = "/dev/klog";
	constexpr const char* kDataDirs[] = { PLOADER_ROOT "/data", PLOADER_ROOT "/user/data" };

	constexpr uint64_t kAuthidDebugger = 0x4800000000010003ULL;
	constexpr uint64_t kAuthidSystem = 0x4801000000000013ULL;

	// Kernel offsets, the same on 12.00 and newer.
	constexpr intptr_t kProcCalls = 0xa08;
	constexpr intptr_t kCallSize = 0x30;
	constexpr intptr_t kEntryNext = 0x08;
	constexpr intptr_t kEntryStart = 0x20;
	constexpr intptr_t kEntryEnd = 0x28;
	constexpr intptr_t kEntryMaxProtection = PLOADER_MAX_PROTECTION;
	constexpr intptr_t kProcThreads = 0x10;
	constexpr intptr_t kThreadNext = 0x10;
	constexpr uint32_t kFirmware14 = 0x14000000;

	constexpr intptr_t kPs4GameBase = 0x400000;
	constexpr uint32_t kNoFunction = 0xdeadbeef;
	constexpr uint64_t kGameDataSize = 64 * 1024 * 1024;
	constexpr uint64_t kMarkStart = 0xcbf29ce484222325;

	constexpr const char* kNidLoadStartModule = "wzvqT4UqKX8";
	constexpr const char* kNidPthreadCreate = "OxhIB8LB-PQ";
	constexpr const char* kNidGetpid = "HoLVWNanBBc";

	constexpr long kBusyTickMs = 50;
	constexpr long kSearchTickMs = 250;
	constexpr long kPlayTickMs = 500;
	constexpr long kTraceTickMs = 10;
	constexpr long kTraceMs = 120000;
	constexpr long kTraceRetryMs = 1000;
	constexpr int  kTraceShown = 12;
	constexpr int  kTraceFaults = 20000;
	constexpr uint64_t kHandlerStack = 256 * 1024;
	constexpr uint64_t kStackLooks = 64;
	constexpr int  kStackShown = 8;
	constexpr size_t kWrittenShown = 12;
	constexpr int  kWrittenLines = 30;
	constexpr long kPlayScanMs = 2000;
	constexpr long kConfigCheckMs = 1000;
	constexpr long kRetryMs = 50;
	constexpr long kDepRetryMs = 250;
	constexpr long kLoadRetryMs = 1000;
	constexpr long kBindRetryMs = 1000;
	constexpr int  kBindPasses = 5;
	constexpr long kImageWaitMs = 60000;
	constexpr long kArmWaitMs = 20000;
	constexpr long kLoadWaitMs = 120000;
	constexpr long kDepWaitMs = 15000;
	constexpr int  kNotReadyLimit = 60;
	constexpr int  kLoadAttempts = 5;
	constexpr int  kAttachAttempts = 40;
	constexpr int  kQuietAttempts = 15;
	constexpr long kStopWaitMs = 30000;
	constexpr long kMaxLogSize = 512 * 1024;
	constexpr long kWatchReportsMs[] = { 5000, 30000, 90000 };
	constexpr long kWatchAfterMs = 2000;
	constexpr long kPartCheckMs = 500;
	constexpr long kPartWaitMs = 60000;
	constexpr long kSettledMs = 250;
	constexpr long kDownloadWaitMs = 300000;
	constexpr long kHookWaitMs = 90000;
	constexpr long kShortWaitMs = 30000;
	constexpr long kSoonMs = 60000;
	constexpr size_t kMaxConsoleLog = 128 * 1024;
	constexpr const char* kLogSeparator = "================================================================";
	constexpr const char* kLogGameFound = " found";
	constexpr int  kCrashReportLines = 400;
	constexpr int  kMaxDataDepth = 12;
	constexpr int  kMaxDataEntries = 200000;

	constexpr uint64_t kThreadStackSize = 1024 * 1024;

	// dynlib_dlsym to dynlib_get_info_ex
	constexpr int kFirstModuleSyscall = 591;
	constexpr int kLastModuleSyscall = 608;

	constexpr uint32_t kErrorBadFormat = 0x80020008;
	constexpr uint32_t kErrorNotReady = 0x80020016;

	constexpr size_t kMaxPluginsPerTitle = 32;
	constexpr int kMaxDelayMs = 3600000;

	// A game that gets paused earlier than this never finishes starting.
	constexpr int kMinDelayMs = 1000;

	struct AppInfo {
		uint32_t app_id;
		uint32_t app_type;
		uint64_t unknown1;
		char     title_id[16];
		char     reserved[0x100];
	};
	static_assert(offsetof(AppInfo, title_id) == 16, "unexpected app info layout");

	struct Credentials {
		intptr_t ucred = 0;
		uid_t    uid = 0;
		uid_t    ruid = 0;
		uid_t    svuid = 0;
		gid_t    rgid = 0;
		gid_t    svgid = 0;
		uint32_t ngroups = 0;
		uint64_t authid = 0;
		uint8_t  caps[16] = {};
		uint8_t  attrs[32] = {};
		intptr_t rootdir = 0;
		intptr_t jaildir = 0;
	};

	enum class LoadResult {
		Loaded,
		Started,
		Again,
		Refused,
		Failed,
	};

	enum PluginState { kPending = 0, kLoaded = 1, kStarted = 2, kFailed = 3 };

	struct PluginConfig {
		std::string title;
		std::string path;
		int inject = -1;
		int delay_ms = -1;
		int main_thread = -1;
		int call_entry = -1;
		int keep_privileges = -1;
		int full_data = -1;
		int fix_addresses = -1;
		int header_line = -1;
		int last_line = -1;
		std::map<std::string, int> key_lines;
	};

	struct Options {
		std::string title;
		int timeout_s = 0;
		int delay_ms = 1000;
		int inject = 1;
		int main_thread = 1;
		int call_entry = 1;
		int keep_privileges = 0;
		int full_data = 0;
		int fix_addresses = 1;
		int scan_existing = 1;
		int add_new = 1;
		int debug_log = 1;
		int verbose = 0;
		int unlock_code = 1;
		int console_log = 0;
		int expose_data = 1;
		int web = 1;
		int web_port = 9411;
		int tile = 1;
	};

	struct ResolvedPlugin {
		std::string path;
		int delay_ms = 0;
		bool main_thread = true;
		bool call_entry = true;
		bool keep_privileges = false;
		bool full_data = false;
		bool fix_addresses = true;
	};

	struct Progress {
		PluginState state = kPending;
		int  attempts = 0;
		int  not_ready = 0;
		long next_at_ms = 0;
		long dep_since_ms = 0;
		bool dep_gave_up = false;
		bool right_away = false;
		bool data_opened = false;
		bool took_game_down = false;
		std::string copy;
		const KnownDownload* download = nullptr;
		time_t download_mtime = 0;
		off_t download_size = -1;
		long download_changed_ms = 0;
		bool download_corrected = false;
		std::string download_problem;
		const KnownDownload* hooking = nullptr;
		std::string hook_code;
		long hook_since_ms = 0;
		long hook_next_ms = 0;
		std::string absent;
		std::vector<std::string> parts;
		std::string part_missing;
		std::vector<std::string> missing;
		std::string note;
		long finished_ms = 0;
	};

	struct Target {
		pid_t pid = -1;
		std::string title;
		std::string version;
		long detected_ms = 0;
		long ready_ms = -1;
		bool data_ready = false;
		std::string data_mount;
		bool code_checked = false;
		int  bind_passes = 0;
		long mount_retry_at_ms = 0;
		std::map<std::string, Progress> progress;
	};

	struct PluginDeps {
		std::string              reason;
		std::vector<std::string> declared;
	};

	struct LoadReport {
		LoadResult result = LoadResult::Failed;
		int64_t handle = 0;
		bool entry_called = false;
		int64_t entry_result = 0;
		uint32_t error = 0;
		std::string note;
	};

	FILE*       g_log = nullptr;
	long        g_log_start_ms = 0;
	Options     g_options;
	std::vector<PluginConfig> g_plugins;
	PluginConfig g_loader_table;
	std::vector<std::string> g_lines;
	std::string g_warning;

	struct GameEnd {
		std::string plugin;
		std::string crash;
		std::string crashed_in;
		long after_s = 0;
		bool early = false;
		bool wait_may_help = true;
		bool fixed_address = false;
		bool corrected = false;
		std::string uncorrected;
	};

	GameEnd g_last_end;
	time_t      g_config_mtime = 0;
	off_t       g_config_size = -1;
	time_t      g_folder_mtime = 0;
	std::vector<Target> g_targets;
	std::set<pid_t> g_ignored;
	std::map<std::string, PluginDeps> g_deps;

	int g_lock = -1;
	volatile sig_atomic_t g_stop = 0;

	bool web_wait(long ms);
	std::string web_address();

	long now_ms()
	{
		struct timespec ts;
		clock_gettime(CLOCK_MONOTONIC, &ts);
		return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
	}

	std::string format(const char* fmt, va_list args)
	{
		char buffer[2048];

		vsnprintf(buffer, sizeof(buffer), fmt, args);
		return buffer;
	}

	__attribute__((format(printf, 1, 2)))
	std::string format(const char* fmt, ...)
	{
		va_list args;

		va_start(args, fmt);
		std::string out = format(fmt, args);
		va_end(args);
		return out;
	}

	__attribute__((format(printf, 1, 2)))
	void logf(const char* fmt, ...)
	{
		va_list args;

		va_start(args, fmt);
		std::string message = format(fmt, args);
		va_end(args);

		if (g_log) {
			fprintf(g_log, "[%7ld ms] %s\n", now_ms() - g_log_start_ms, message.c_str());
			fflush(g_log);
		}

		if (g_options.console_log) {
			printf("[%7ld ms] %s\n", now_ms() - g_log_start_ms, message.c_str());
			fflush(stdout);
		}
	}

	void log_open()
	{
		if (!g_options.debug_log) {
			if (g_log)
				fclose(g_log);
			g_log = nullptr;
			return;
		}
		if (g_log)
			return;

		struct stat st;
		bool too_big = stat(kLogPath, &st) == 0 && st.st_size > kMaxLogSize;
		g_log = fopen(kLogPath, too_big ? "w" : "a");
	}

	__attribute__((format(printf, 1, 2)))
	void notify(const char* fmt, ...)
	{
		va_list args;
		va_start(args, fmt);
		std::string message = format(fmt, args);
		va_end(args);

		struct {
			char unused[45];
			char text[3075];
		} request = {};

		snprintf(request.text, sizeof(request.text), "[ploader] %s", message.c_str());
		sceKernelSendNotificationRequest(0, &request, sizeof(request), 0);
		logf("notify: %s", message.c_str());
	}

	void idle(long ms)
	{
		long until = now_ms() + ms;

		for (long left = ms; left > 0 && !g_stop; left = until - now_ms()) {
			if (web_wait(left))
				break;
		}
	}

	bool iequals(const std::string& a, const std::string& b)
	{
		if (a.size() != b.size())
			return false;

		for (size_t i = 0; i < a.size(); i++) {
			if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i]))
				return false;
		}
		return true;
	}

	bool ends_with(const std::string& text, const char* suffix)
	{
		size_t length = strlen(suffix);
		return text.size() > length && iequals(text.substr(text.size() - length), suffix);
	}

	std::string trim(const std::string& text)
	{
		size_t begin = 0;
		size_t end = text.size();

		while (begin < end && isspace((unsigned char)text[begin]))
			begin++;
		while (end > begin && isspace((unsigned char)text[end - 1]))
			end--;

		return text.substr(begin, end - begin);
	}

	std::string lower(std::string text)
	{
		for (char& c : text)
			c = (char)tolower((unsigned char)c);
		return text;
	}

	const char* file_name(const char* path)
	{
		const char* slash = strrchr(path, '/');
		return slash ? slash + 1 : path;
	}

	bool is_plugin_file(const std::string& name)
	{
		return name[0] != '.' && (ends_with(name, ".prx") || ends_with(name, ".sprx"));
	}

	bool path_exists(const std::string& path)
	{
		struct stat st;
		return stat(path.c_str(), &st) == 0;
	}

	std::vector<std::string> list_dir(const std::string& path)
	{
		std::vector<std::string> names;
		DIR* d = opendir(path.c_str());

		if (!d)
			return names;

		while (struct dirent* ent = readdir(d)) {
			std::string name = ent->d_name;
			if (name != "." && name != "..")
				names.push_back(name);
		}
		closedir(d);

		std::sort(names.begin(), names.end());
		return names;
	}

	std::string firmware_text()
	{
		uint32_t version = kernel_get_fw_version();
		return format("%x.%02x", version >> 24, (version >> 16) & 0xff);
	}

	bool process_is_alive(pid_t pid)
	{
		if (pid <= 1)
			return false;
		if (kill(pid, 0) == 0)
			return true;
		return errno == EPERM;
	}

	std::string process_name(pid_t pid)
	{
		char name[0x40] = {};

		if (sceKernelGetProcessName(pid, name) != 0)
			return {};
		return name;
	}

	bool is_game_title(const std::string& title)
	{
		if (title.size() != 9)
			return false;

		for (size_t i = 0; i < title.size(); i++) {
			if (i < 4 ? !isupper((unsigned char)title[i]) : !isdigit((unsigned char)title[i]))
				return false;
		}
		return title.compare(0, 4, "NPXS") != 0;
	}

	// Some firmwares fill in the title and still return an error.
	std::string read_app_title_id(pid_t pid)
	{
		AppInfo info = {};

		sceKernelGetAppInfo(pid, &info);
		return std::string(info.title_id, strnlen(info.title_id, sizeof(info.title_id)));
	}

	template <typename F>
	void for_each_process(int what, int arg, F&& callback)
	{
		int    mib[4] = { CTL_KERN, KERN_PROC, what, arg };
		size_t size = 0;

		if (sysctl(mib, 4, nullptr, &size, nullptr, 0) < 0)
			return;

		std::vector<uint8_t> buffer(size + 16 * sizeof(struct kinfo_proc));
		size = buffer.size();

		if (sysctl(mib, 4, buffer.data(), &size, nullptr, 0) < 0)
			return;

		for (size_t offset = 0; offset + 0x4C <= size;) {
			const struct kinfo_proc* entry = (const struct kinfo_proc*)(buffer.data() + offset);
			int length = entry->ki_structsize;

			if (length < 0x4C || offset + length > size)
				break;
			callback(*entry, (size_t)length);
			offset += length;
		}
	}

	std::vector<pid_t> find_game_processes()
	{
		std::vector<pid_t> pids;

		for_each_process(KERN_PROC_PROC, 0, [&](const struct kinfo_proc& entry, size_t length) {
			if (length >= offsetof(struct kinfo_proc, ki_comm) + sizeof(entry.ki_comm) && entry.ki_pid > 1 &&
				entry.ki_stat != SZOMB && strncmp(entry.ki_comm, "eboot.bin", sizeof(entry.ki_comm)) == 0)
				pids.push_back(entry.ki_pid);
		});
		return pids;
	}

	time_t process_start_time(pid_t pid)
	{
		time_t start = 0;

		for_each_process(KERN_PROC_PID, pid, [&](const struct kinfo_proc& entry, size_t length) {
			if (entry.ki_pid == pid && length >= offsetof(struct kinfo_proc, ki_start) + sizeof(entry.ki_start))
				start = entry.ki_start.tv_sec;
		});
		return start;
	}

	void strip_comment(std::string& line)
	{
		char quote = '\0';

		for (size_t i = 0; i < line.size(); i++) {
			char c = line[i];

			if (quote != '\0') {
				if (c == '\\' && quote == '"' && i + 1 < line.size())
					i++;
				else if (c == quote)
					quote = '\0';
				continue;
			}

			if (c == '"' || c == '\'') {
				quote = c;
				continue;
			}

			if ((c == '#' || c == ';') &&
				(i == 0 || line[i - 1] == ' ' || line[i - 1] == '\t')) {
				line.resize(i);
				return;
			}
		}
	}

	bool parse_bool(const std::string& value, int& out)
	{
		static const char* const yes[] = { "1", "true", "yes", "on" };
		static const char* const no[] = { "0", "false", "no", "off" };

		for (const char* word : yes) {
			if (iequals(value, word)) {
				out = 1;
				return true;
			}
		}
		for (const char* word : no) {
			if (iequals(value, word)) {
				out = 0;
				return true;
			}
		}
		return false;
	}

	bool parse_int(const std::string& value, int& out)
	{
		errno = 0;
		char* end = nullptr;
		long parsed = strtol(value.c_str(), &end, 10);

		if (end == value.c_str() || errno == ERANGE || parsed < INT_MIN || parsed > INT_MAX)
			return false;

		while (*end == ' ' || *end == '\t')
			end++;
		if (*end != '\0')
			return false;

		out = (int)parsed;
		return true;
	}

	std::string parse_string(const std::string& value)
	{
		if (value.empty())
			return {};

		char quote = value[0];
		if (quote != '"' && quote != '\'')
			return trim(value);

		std::string out;
		for (size_t i = 1; i < value.size(); i++) {
			char c = value[i];

			if (c == quote)
				return out;

			if (c == '\\' && quote == '"' && i + 1 < value.size()) {
				char next = value[++i];
				if (next == 'n')
					out.push_back('\n');
				else if (next == 't')
					out.push_back('\t');
				else
					out.push_back(next);
				continue;
			}

			out.push_back(c);
		}

		return {};
	}

	void set_warning(const std::string& warning)
	{
		if (g_warning.find(warning) != std::string::npos)
			return;
		if (!g_warning.empty())
			g_warning += "; ";
		g_warning += warning;
	}

	std::string normalize_path(const std::string& path)
	{
		if (path.empty() || path.size() >= sizeof(LoadContext::path) || path.find("..") != std::string::npos)
			return {};
		if (path[0] == '/')
			return path;

		std::string full = std::string(kPluginDir) + path;
		return full.size() < sizeof(LoadContext::path) ? full : std::string();
	}

	bool read_switch(const std::string& key, const std::string& value, int& out)
	{
		int parsed = 0;

		if (!parse_bool(value, parsed)) {
			set_warning("bad " + key + " value");
			return false;
		}
		out = parsed;
		return true;
	}

	bool read_number(const std::string& key, const std::string& value, int low, int high, int& out)
	{
		int parsed = 0;

		if (!parse_int(value, parsed) || parsed < low || parsed > high) {
			set_warning("bad " + key + " value");
			return false;
		}
		out = parsed;
		return true;
	}

	bool read_delay(const std::string& key, const std::string& value, int& out)
	{
		int parsed = 0;

		if (iequals(key, "delay_s")) {
			if (!read_number(key, value, 0, kMaxDelayMs / 1000, parsed))
				return false;
			out = parsed * 1000;
			return true;
		}
		return read_number(key, value, 0, kMaxDelayMs, out);
	}

	// 1.x used restore_sandbox = false to leave /data open for the plugin.
	void apply_restore_sandbox(const std::string& key, const std::string& value, int& keep_privileges)
	{
		int restore = 1;

		if (read_switch(key, value, restore) && !restore) {
			keep_privileges = 1;
			g_options.expose_data = 1;
		}
	}

	void apply_loader_option(const std::string& key, const std::string& value)
	{
		if (iequals(key, "timeout_s"))
			read_number(key, value, 0, 86400, g_options.timeout_s);
		else if (iequals(key, "title") || iequals(key, "title_id"))
			g_options.title = parse_string(value);
		else if (iequals(key, "delay_ms") || iequals(key, "plugin_delay_ms") || iequals(key, "delay_s"))
			read_delay(key, value, g_options.delay_ms);
		else if (iequals(key, "inject") || iequals(key, "default_inject"))
			read_switch(key, value, g_options.inject);
		else if (iequals(key, "main_thread"))
			read_switch(key, value, g_options.main_thread);
		else if (iequals(key, "plugin_load"))
			read_switch(key, value, g_options.call_entry);
		else if (iequals(key, "keep_privileges"))
			read_switch(key, value, g_options.keep_privileges);
		else if (iequals(key, "full_data_access"))
			read_switch(key, value, g_options.full_data);
		else if (iequals(key, "fix_addresses"))
			read_switch(key, value, g_options.fix_addresses);
		else if (iequals(key, "restore_sandbox") || iequals(key, "default_restore_sandbox"))
			apply_restore_sandbox(key, value, g_options.keep_privileges);
		else if (iequals(key, "scan_existing"))
			read_switch(key, value, g_options.scan_existing);
		else if (iequals(key, "expose_data"))
			read_switch(key, value, g_options.expose_data);
		else if (iequals(key, "add_new"))
			read_switch(key, value, g_options.add_new);
		else if (iequals(key, "debug_log"))
			read_switch(key, value, g_options.debug_log);
		else if (iequals(key, "verbose"))
			read_switch(key, value, g_options.verbose);
		else if (iequals(key, "unlock_code"))
			read_switch(key, value, g_options.unlock_code);
		else if (iequals(key, "console_log"))
			read_switch(key, value, g_options.console_log);
		else if (iequals(key, "web"))
			read_switch(key, value, g_options.web);
		else if (iequals(key, "web_port"))
			read_number(key, value, 1024, 65535, g_options.web_port);
		else if (iequals(key, "tile"))
			read_switch(key, value, g_options.tile);
		else
			set_warning("unknown option " + key);
	}

	void apply_plugin_option(PluginConfig& pending, const std::string& key, const std::string& value)
	{
		if (iequals(key, "title") || iequals(key, "title_id")) {
			pending.title = parse_string(value);
			if (pending.title.empty())
				set_warning("bad plugin title");
		}
		else if (iequals(key, "path")) {
			pending.path = parse_string(value);
			if (pending.path.empty())
				set_warning("bad plugin path");
		}
		else if (iequals(key, "inject"))
			read_switch(key, value, pending.inject);
		else if (iequals(key, "delay_ms") || iequals(key, "delay_s"))
			read_delay(key, value, pending.delay_ms);
		else if (iequals(key, "main_thread"))
			read_switch(key, value, pending.main_thread);
		else if (iequals(key, "plugin_load"))
			read_switch(key, value, pending.call_entry);
		else if (iequals(key, "keep_privileges"))
			read_switch(key, value, pending.keep_privileges);
		else if (iequals(key, "full_data_access"))
			read_switch(key, value, pending.full_data);
		else if (iequals(key, "fix_addresses"))
			read_switch(key, value, pending.fix_addresses);
		else if (iequals(key, "restore_sandbox"))
			apply_restore_sandbox(key, value, pending.keep_privileges);
		else
			set_warning("unknown option " + key);
	}

	void flush_plugin(PluginConfig& pending)
	{
		PluginConfig done = pending;
		pending = PluginConfig();

		if (done.header_line < 0)
			return;
		if (done.path.empty()) {
			set_warning("a plugin has no path");
			return;
		}

		std::string path = normalize_path(done.path);
		if (path.empty()) {
			set_warning("bad plugin path " + done.path);
			return;
		}

		done.path = path;
		g_plugins.push_back(done);
	}

	bool split_line(const std::string& line, std::string& key, std::string& value)
	{
		char quote = '\0';

		for (size_t i = 0; i < line.size(); i++) {
			char c = line[i];

			if (quote != '\0') {
				if (c == quote)
					quote = '\0';
			}
			else if (c == '"' || c == '\'')
				quote = c;
			else if (c == '=') {
				key = trim(line.substr(0, i));
				value = trim(line.substr(i + 1));
				return true;
			}
		}
		return false;
	}

	std::vector<std::string> read_lines(const char* path, bool& ok)
	{
		std::ifstream file(path, std::ios::binary);

		ok = (bool)file;
		if (!ok)
			return {};

		std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

		if (text.compare(0, 3, "\xEF\xBB\xBF") == 0)
			text.erase(0, 3);
		else if (text.compare(0, 2, "\xFF\xFE") == 0 || text.compare(0, 2, "\xFE\xFF") == 0)
			text.erase(0, 2);

		// Some editors save as UTF-16. Everything ploader needs is ASCII, so dropping
		// the zero bytes is enough.
		text.erase(std::remove(text.begin(), text.end(), '\0'), text.end());

		std::vector<std::string> lines;
		std::string line;

		for (size_t i = 0; i < text.size(); i++) {
			char c = text[i];

			if (c == '\r' || c == '\n') {
				lines.push_back(line);
				line.clear();
				if (c == '\r' && i + 1 < text.size() && text[i + 1] == '\n')
					i++;
			}
			else
				line.push_back(c);
		}
		if (!line.empty())
			lines.push_back(line);
		return lines;
	}

	void parse_toml(const std::vector<std::string>& lines)
	{
		enum Section { kNone, kLoader, kPlugin } section = kNone;
		PluginConfig pending;

		for (size_t number = 0; number < lines.size(); number++) {
			std::string line = lines[number];

			strip_comment(line);
			line = trim(line);
			if (line.empty())
				continue;

			if (line.front() == '[') {
				flush_plugin(pending);

				size_t begin = line.compare(0, 2, "[[") == 0 ? 2 : 1;
				size_t end = line.find(']', begin);
				std::string table = end == std::string::npos
					? std::string() : trim(line.substr(begin, end - begin));

				if (iequals(table, "loader")) {
					section = kLoader;
					g_loader_table.header_line = (int)number;
					g_loader_table.last_line = (int)number;
				}
				else if (iequals(table, "plugin")) {
					section = kPlugin;
					pending.header_line = (int)number;
					pending.last_line = (int)number;
				}
				else {
					set_warning("unknown table [" + table + "]");
					section = kNone;
				}
				continue;
			}

			std::string key;
			std::string value;

			if (!split_line(line, key, value))
				set_warning("cannot read line: " + line);
			else if (section == kLoader) {
				apply_loader_option(key, value);
				g_loader_table.key_lines[lower(key)] = (int)number;
				g_loader_table.last_line = (int)number;
			}
			else if (section == kPlugin) {
				apply_plugin_option(pending, key, value);
				pending.key_lines[lower(key)] = (int)number;
				pending.last_line = (int)number;
			}
			else
				set_warning(key + " is outside any table");
		}

		flush_plugin(pending);
	}

	// ploader.ini from 1.0 and 1.1: [TITLE], then "path = true", "= 1" or "= 2".
	void parse_ini(const std::vector<std::string>& lines)
	{
		std::string title;

		for (std::string line : lines) {
			strip_comment(line);
			line = trim(line);
			if (line.empty())
				continue;

			if (line.front() == '[' && line.back() == ']') {
				title = trim(line.substr(1, line.size() - 2));
				continue;
			}

			std::string key;
			std::string value;
			if (title.empty() || !split_line(line, key, value))
				continue;

			PluginConfig plugin;
			plugin.title = title;
			plugin.path = normalize_path(key);
			plugin.inject = !iequals(value, "0") && !iequals(value, "false");
			if (value == "2")
				plugin.delay_ms = 15000;
			if (!plugin.path.empty())
				g_plugins.push_back(plugin);
		}
	}

	bool config_load()
	{
		bool ok = false;

		g_options = Options();
		g_plugins.clear();
		g_loader_table = PluginConfig();
		g_lines.clear();
		g_warning.clear();

		std::vector<std::string> lines = read_lines(kConfigPath, ok);
		if (ok) {
			g_lines = lines;
			parse_toml(lines);

			struct stat st;
			if (stat(kConfigPath, &st) == 0) {
				g_config_mtime = st.st_mtime;
				g_config_size = st.st_size;
			}
		}
		else {
			lines = read_lines(kOldConfigPath, ok);
			if (!ok)
				return false;
			parse_ini(lines);
		}

		for (PluginConfig& plugin : g_plugins) {
			if (plugin.title.empty())
				plugin.title = g_options.title;
			if (plugin.title.empty() && plugin.inject != 0)
				set_warning(std::string(file_name(plugin.path.c_str())) + " has no title");
		}
		return true;
	}

	bool config_save()
	{
		std::string text;
		std::string temporary = std::string(kConfigPath) + ".tmp";

		for (const std::string& line : g_lines)
			text += line + "\n";

		FILE* file = fopen(temporary.c_str(), "wb");
		if (!file)
			return false;

		bool written = fwrite(text.data(), 1, text.size(), file) == text.size();
		written = fclose(file) == 0 && written;

		if (!written || rename(temporary.c_str(), kConfigPath) != 0) {
			logf("config: could not save %s (errno %d)", kConfigPath, errno);
			unlink(temporary.c_str());
			return false;
		}
		chmod(kConfigPath, 0666);
		return true;
	}

	std::string quoted(const std::string& text)
	{
		std::string out = "\"";

		for (char c : text) {
			if (c == '"' || c == '\\')
				out.push_back('\\');
			out.push_back(c);
		}
		return out + "\"";
	}

	std::string short_path(const std::string& path)
	{
		return path.compare(0, strlen(kPluginDir), kPluginDir) == 0 ? path.substr(strlen(kPluginDir)) : path;
	}

	void append_plugin_lines(const std::string& title, const std::string& path, int inject)
	{
		if (!g_lines.empty() && !trim(g_lines.back()).empty())
			g_lines.push_back("");
		g_lines.push_back("[[plugin]]");
		if (!title.empty() && !iequals(title, g_options.title))
			g_lines.push_back("title = " + quoted(title));
		g_lines.push_back("path = " + quoted(short_path(path)));
		g_lines.push_back(std::string("inject = ") + (inject ? "true" : "false"));
	}

	void set_table_value(PluginConfig& table, const std::string& key, const std::string& value)
	{
		if (table.header_line < 0)
			return;

		auto known = table.key_lines.find(key);
		if (known != table.key_lines.end() && known->second < (int)g_lines.size()) {
			std::string& line = g_lines[known->second];
			std::string bare = line;

			strip_comment(bare);
			std::string comment = line.substr(bare.size());
			std::string indent = line.substr(0, line.find_first_not_of(" \t"));

			line = indent + key + " = " + value;
			if (!comment.empty())
				line += " " + comment;
			return;
		}

		int at = table.last_line + 1;
		g_lines.insert(g_lines.begin() + at, key + " = " + value);

		auto shift = [at](PluginConfig& other) {
			if (other.header_line >= at)
				other.header_line++;
			if (other.last_line >= at)
				other.last_line++;
			for (auto& entry : other.key_lines) {
				if (entry.second >= at)
					entry.second++;
			}
		};
		for (PluginConfig& plugin : g_plugins)
			shift(plugin);
		shift(g_loader_table);

		table.key_lines[key] = at;
		table.last_line = at;
	}

	void set_plugin_value(size_t index, const std::string& key, const std::string& value)
	{
		if (index < g_plugins.size())
			set_table_value(g_plugins[index], key, value);
	}

	bool plugin_enabled(const PluginConfig& plugin)
	{
		return plugin.inject < 0 ? g_options.inject != 0 : plugin.inject != 0;
	}

	std::string only_title()
	{
		if (!g_options.title.empty())
			return g_options.title;

		std::string title;
		for (const PluginConfig& plugin : g_plugins) {
			if (plugin.title.empty() || plugin.title == "*")
				continue;
			if (title.empty())
				title = plugin.title;
			else if (!iequals(title, plugin.title))
				return {};
		}
		return title;
	}

	std::vector<std::string> unlisted_plugins()
	{
		std::vector<std::string> names;

		for (const std::string& name : list_dir(kPluginDir)) {
			if (!is_plugin_file(name))
				continue;

			bool listed = false;
			for (const PluginConfig& plugin : g_plugins)
				listed = listed || iequals(file_name(plugin.path.c_str()), name);
			if (!listed)
				names.push_back(name);
		}
		return names;
	}

	int add_new_plugins()
	{
		std::string title = only_title();

		if (!g_options.add_new || title.empty() || g_lines.empty())
			return 0;

		std::vector<std::string> names = unlisted_plugins();
		if (names.empty())
			return 0;

		for (const std::string& name : names) {
			append_plugin_lines(title, name, 0);
			logf("config: added %s, switched off", name.c_str());
		}
		if (!config_save())
			return 0;

		config_load();
		return (int)names.size();
	}

	bool write_first_config()
	{
		g_lines = {
			"# Save this file any time, ploader picks up the changes by itself.",
			"# Set inject = true on the plugin you want. One mod menu at a time.",
			"",
			"[loader]",
			"# title = \"CUSA00000\"   # the game, for every plugin that does not name one",
			"delay_s = 1              # seconds to wait once the game is up",
			"",
		};
		for (const std::string& name : list_dir(kPluginDir)) {
			if (is_plugin_file(name))
				append_plugin_lines("", name, 0);
		}
		return config_save() && config_load();
	}

	std::vector<ResolvedPlugin> collect_plugins(const std::string& title)
	{
		std::vector<ResolvedPlugin> out;

		auto add = [&](const PluginConfig& plugin) {
			if (!plugin_enabled(plugin) || out.size() >= kMaxPluginsPerTitle)
				return;

			for (const ResolvedPlugin& entry : out) {
				if (iequals(entry.path, plugin.path))
					return;
			}

			ResolvedPlugin entry;
			entry.path = plugin.path;
			entry.delay_ms = std::max(plugin.delay_ms < 0 ? g_options.delay_ms : plugin.delay_ms, kMinDelayMs);
			entry.main_thread = (plugin.main_thread < 0 ? g_options.main_thread : plugin.main_thread) != 0;
			entry.call_entry = (plugin.call_entry < 0 ? g_options.call_entry : plugin.call_entry) != 0;
			entry.keep_privileges = (plugin.keep_privileges < 0 ? g_options.keep_privileges : plugin.keep_privileges) != 0;
			entry.full_data = (plugin.full_data < 0 ? g_options.full_data : plugin.full_data) != 0;
			entry.fix_addresses = (plugin.fix_addresses < 0 ? g_options.fix_addresses : plugin.fix_addresses) != 0;
			out.push_back(entry);
		};

		if (!is_game_title(title))
			return out;

		for (const PluginConfig& plugin : g_plugins) {
			if (plugin.title == "*")
				add(plugin);
		}
		for (const PluginConfig& plugin : g_plugins) {
			if (iequals(plugin.title, title))
				add(plugin);
		}
		return out;
	}

	bool target_is_ready(pid_t pid)
	{
		return process_name(pid) == "eboot.bin" && kernel_dynlib_mapbase_addr(pid, 0) > 0;
	}

	std::vector<std::string> module_name_candidates(const std::string& path)
	{
		std::string base = file_name(path.c_str());
		std::vector<std::string> candidates = { base, path };

		size_t dot = base.rfind('.');
		if (dot != std::string::npos && dot > 0) {
			std::string stem = base.substr(0, dot);
			std::string extension = base.substr(dot);

			if (iequals(extension, ".prx"))
				candidates.push_back(stem + ".sprx");
			else if (iequals(extension, ".sprx"))
				candidates.push_back(stem + ".prx");
		}
		return candidates;
	}

	int find_module_handle(pid_t pid, const std::string& path, uint32_t& out_handle)
	{
		for (const std::string& name : module_name_candidates(path)) {
			uint32_t handle = 0;
			if (kernel_dynlib_handle(pid, name.c_str(), &handle) == 0 && handle != 0) {
				out_handle = handle;
				return 0;
			}
		}
		return -1;
	}

	bool plugin_is_loaded(pid_t pid, const std::string& path)
	{
		uint32_t handle = 0;
		return kernel_dynlib_handle(pid, file_name(path.c_str()), &handle) == 0 && handle != 0;
	}

#ifndef DT_NEEDED
#define DT_NEEDED 1
#endif
#ifndef DT_NULL
#define DT_NULL 0
#endif
#ifndef PT_DYNAMIC
#define PT_DYNAMIC 2
#endif
#ifndef PT_DYNLIBDATA
#define PT_DYNLIBDATA 0x61000000
#endif

	constexpr int    kMaxDependencies = 32;
	constexpr size_t kDependencyNameLen = 64;
	constexpr long   kDynlibStringBase = 0x18;

	bool looks_like_module_name(const char* name, size_t length)
	{
		if (length < 5 || length >= kDependencyNameLen)
			return false;

		for (size_t i = 0; i < length; i++) {
			if (name[i] < 0x20 || name[i] > 0x7e)
				return false;
		}

		return strcmp(name + length - 4, ".prx") == 0 || strncmp(name + length - 5, ".sprx", 5) == 0;
	}

	void read_declared_dependencies(FILE* file, PluginDeps& deps)
	{
		auto read_at = [file](long offset, void* out, size_t size) {
			return fseek(file, offset, SEEK_SET) == 0 && fread(out, 1, size, file) == size;
		};

		auto dependency_name_at = [&](long dynlib_offset, uint64_t name_offset, std::string& out) {
			const long bases[] = { dynlib_offset + kDynlibStringBase, dynlib_offset, 0 };

			for (long base : bases) {
				char buffer[kDependencyNameLen];

				if (base < 0 || name_offset > (uint64_t)LONG_MAX)
					continue;
				if (!read_at(base + (long)name_offset, buffer, sizeof(buffer)))
					continue;

				size_t length = strnlen(buffer, sizeof(buffer));
				if (!looks_like_module_name(buffer, length))
					continue;

				out.assign(buffer, length);
				return true;
			}

			return false;
		};

		Elf64_Ehdr header = {};

		if (!read_at(0, &header, sizeof(header))) {
			deps.reason = "cannot read the ELF header";
			return;
		}

		// Signed files keep their tables somewhere else and load without this.
		if (memcmp(header.e_ident, "\x7f" "ELF", 4) != 0)
			return;

		if (header.e_phentsize != sizeof(Elf64_Phdr) || header.e_phnum == 0 || header.e_phnum > 64) {
			deps.reason = format("unexpected program headers (%u)", header.e_phnum);
			return;
		}

		long   dynamic_offset = -1;
		long   dynlib_offset = -1;
		size_t dynamic_size = 0;

		for (int i = 0; i < header.e_phnum; i++) {
			Elf64_Phdr phdr = {};
			long offset = (long)header.e_phoff + (long)i * sizeof(phdr);

			if (!read_at(offset, &phdr, sizeof(phdr))) {
				deps.reason = "an unreadable program header";
				return;
			}

			if (phdr.p_type == PT_DYNAMIC) {
				dynamic_offset = (long)phdr.p_offset;
				dynamic_size = phdr.p_filesz;
			}
			else if (phdr.p_type == PT_DYNLIBDATA)
				dynlib_offset = (long)phdr.p_offset;
		}

		if (dynamic_offset < 0 || dynlib_offset < 0) {
			deps.reason = "no dynamic table";
			return;
		}

		int needed = 0;

		for (size_t offset = 0; offset + sizeof(Elf64_Dyn) <= dynamic_size;
			offset += sizeof(Elf64_Dyn)) {
			Elf64_Dyn entry = {};

			if (!read_at(dynamic_offset + (long)offset, &entry, sizeof(entry)))
				break;
			if (entry.d_tag == DT_NULL)
				break;
			if (entry.d_tag != DT_NEEDED)
				continue;

			needed++;

			std::string name;
			if (!dependency_name_at(dynlib_offset, entry.d_un.d_val, name))
				continue;
			if (std::find(deps.declared.begin(), deps.declared.end(), name) !=
				deps.declared.end())
				continue;
			if ((int)deps.declared.size() >= kMaxDependencies)
				continue;

			deps.declared.push_back(name);
		}

		if (needed > 0 && deps.declared.empty())
			deps.reason = "declared dependencies could not be named";
	}

	const PluginDeps& plugin_deps(const std::string& path)
	{
		auto cached = g_deps.find(path);
		if (cached != g_deps.end())
			return cached->second;

		PluginDeps deps;
		FILE* file = fopen(path.c_str(), "rb");

		if (!file)
			deps.reason = format("cannot open (errno %d)", errno);
		else {
			read_declared_dependencies(file, deps);
			fclose(file);
		}
		if (!deps.reason.empty())
			logf("%s: %s, not waiting for its libraries", path.c_str(), deps.reason.c_str());

		return g_deps.emplace(path, deps).first->second;
	}

	std::vector<std::string> missing_dependencies(pid_t pid, const std::string& path)
	{
		std::vector<std::string> missing;

		for (const std::string& name : plugin_deps(path).declared) {
			uint32_t handle = 0;
			if (find_module_handle(pid, name, handle) != 0)
				missing.push_back(name);
		}
		return missing;
	}

	std::string join_names(const std::vector<std::string>& names)
	{
		std::string out;

		for (const std::string& name : names)
			out += std::string(out.empty() ? "" : ", ") + name;
		return out;
	}

	const char* explain_load_error(uint32_t code)
	{
		switch (code) {
		case 0x80020002:
			return "the game cannot see the file";
		case kErrorBadFormat:
			return "not a plugin this game can use, wrong format or not signed";
		case 0x8002000C:
			return "the game is out of memory";
		case 0x8002000D:
			return "the console denied access to the file";
		case kErrorNotReady:
			return "the game is not ready";
		default:
			return "the console refused it";
		}
	}

	std::string sfo_text(const std::string& sfo, const char* wanted)
	{
		auto number = [&](size_t at, size_t size) {
			uint32_t value = 0;
			if (at + size <= sfo.size())
				memcpy(&value, sfo.data() + at, size);
			return (size_t)value;
		};

		if (sfo.compare(0, 4, std::string("\0PSF", 4)) != 0)
			return {};

		for (size_t i = 0; i < number(0x10, 4) && i < 256; i++) {
			size_t entry = 0x14 + i * 16;
			size_t key = number(0x08, 4) + number(entry, 2);
			size_t value = number(0x0c, 4) + number(entry + 12, 4);
			size_t length = number(entry + 4, 4);

			if (key < sfo.size() && strcmp(sfo.c_str() + key, wanted) == 0 && value <= sfo.size())
				return std::string(sfo.c_str() + value, strnlen(sfo.c_str() + value, std::min(length, sfo.size() - value)));
		}
		return {};
	}

	std::string game_version(const std::string& title)
	{
		for (const char* dir : kGameInfoDirs) {
			std::ifstream file(dir + title + "/param.sfo", std::ios::binary);
			std::string sfo((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
			std::string version = sfo_text(sfo, "APP_VER");

			if (!version.empty())
				return version[0] == '0' ? version.substr(1) : version;
		}
		return {};
	}

	struct FileCheck {
		std::string problem;
		std::vector<std::string> data_paths;
	};

	FileCheck check_plugin_file(const std::string& path, const std::string& title)
	{
		FileCheck check;
		std::ifstream file(path, std::ios::binary);

		std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

		size_t elf = text.substr(0, 0x1000).find("\x7f" "ELF");
		if (text.empty())
			check.problem = "the file is empty";
		else if (elf == std::string::npos)
			check.problem = "this is not a plugin file";
		else if (elf == 0)
			check.problem = "the file is not signed";
		else if (elf + 8 < text.size() && (uint8_t)text[elf + 8] < 2 && title.compare(0, 4, "PPSA") == 0)
			check.problem = "this is a PS4 plugin and the game is a PS5 one";

		for (size_t at = text.find("/data/"); at != std::string::npos; at = text.find("/data/", at + 1)) {
			size_t end = at;

			while (end < text.size() && end - at < 200 && isgraph((unsigned char)text[end]) &&
				text[end] != '%' && text[end] != '"' && text[end] != '*')
				end++;

			std::string found = text.substr(at, end - at);
			if (end < text.size() && text[end] == '%')
				found = found.substr(0, found.rfind('/') + 1);

			if (found.size() > strlen("/data/") && found.find("..") == std::string::npos &&
				std::find(check.data_paths.begin(), check.data_paths.end(), found) == check.data_paths.end() &&
				check.data_paths.size() < 64)
				check.data_paths.push_back(found);
		}
		return check;
	}

	std::string absent_folders(const std::vector<std::string>& data_paths)
	{
		std::vector<std::string> absent;

		for (const std::string& path : data_paths) {
			size_t end = path.find('/', strlen("/data/"));
			std::string folder = path.substr(0, end);

			if (folder.find('.') == std::string::npos && !path_exists(PLOADER_ROOT + folder) &&
				std::find(absent.begin(), absent.end(), folder) == absent.end())
				absent.push_back(folder);
		}
		return join_names(absent);
	}

	// Some menus are only a starter that loads the real one from /data.
	std::vector<std::string> named_parts(const std::vector<std::string>& data_paths, const std::string& plugin)
	{
		std::vector<std::string> parts;

		for (const std::string& path : data_paths) {
			if (is_plugin_file(file_name(path.c_str())) && path_exists(PLOADER_ROOT + path) &&
				!iequals(file_name(path.c_str()), file_name(plugin.c_str())))
				parts.push_back(path);
		}
		return parts;
	}

	bool capture_credentials(pid_t pid, Credentials& out)
	{
		if (pid <= 1 || kernel_get_proc(pid) == 0)
			return false;

		out = Credentials();
		out.ucred = kernel_get_proc_ucred(pid);
		out.uid = kernel_get_ucred_uid(pid);
		out.ruid = kernel_get_ucred_ruid(pid);
		out.svuid = kernel_get_ucred_svuid(pid);
		out.rgid = kernel_get_ucred_rgid(pid);
		out.svgid = kernel_get_ucred_svgid(pid);
		out.authid = kernel_get_ucred_authid(pid);

		if (!out.ucred || !out.authid)
			return false;

		if (kernel_copyout(out.ucred + 0x10, &out.ngroups, sizeof(out.ngroups)) < 0)
			return false;
		if (kernel_get_ucred_caps(pid, out.caps) < 0)
			return false;
		if (kernel_get_ucred_attrs(pid, out.attrs) < 0)
			return false;

		out.rootdir = kernel_get_proc_rootdir(pid);
		out.jaildir = kernel_get_proc_jaildir(pid);
		return out.rootdir && out.jaildir;
	}

	bool grant_ucred(pid_t pid)
	{
		static const uint8_t full_caps[16] = {
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		};

		if (pid <= 1 || kernel_get_proc(pid) == 0)
			return false;

		if (kernel_set_ucred_uid(pid, 0) != 0 ||
			kernel_set_ucred_ruid(pid, 0) != 0 ||
			kernel_set_ucred_svuid(pid, 0) != 0 ||
			kernel_set_ucred_rgid(pid, 0) != 0 ||
			kernel_set_ucred_svgid(pid, 0) != 0 ||
			kernel_set_ucred_caps(pid, full_caps) != 0)
			return false;

		uint8_t attrs[32] = {};
		if (kernel_get_ucred_attrs(pid, attrs) != 0)
			return false;
		attrs[3] |= 0x80;
		return kernel_set_ucred_attrs(pid, attrs) == 0;
	}

	bool grant_sandbox(pid_t pid)
	{
		intptr_t root = kernel_get_root_vnode();
		if (!root)
			return false;

		return kernel_set_proc_rootdir(pid, root) == 0 &&
			kernel_set_proc_jaildir(pid, root) == 0;
	}

	// The user, the authority id and the root folder always go back, even with
	// keep_privileges: saves and /app0 break without them.
	bool restore_credentials(pid_t pid, const Credentials& creds, bool keep_privileges = false)
	{
		if (pid <= 1 || !creds.ucred)
			return false;

		bool restored = kernel_set_ucred_uid(pid, creds.uid) == 0 &&
			kernel_set_ucred_ruid(pid, creds.ruid) == 0 &&
			kernel_set_ucred_svuid(pid, creds.svuid) == 0 &&
			kernel_set_ucred_rgid(pid, creds.rgid) == 0 &&
			kernel_set_ucred_svgid(pid, creds.svgid) == 0 &&
			kernel_set_ucred_authid(pid, creds.authid) == 0;

		if (!keep_privileges)
			restored = kernel_set_ucred_caps(pid, creds.caps) == 0 &&
				kernel_set_ucred_attrs(pid, creds.attrs) == 0 && restored;

		restored = kernel_set_proc_rootdir(pid, creds.rootdir) == 0 &&
			kernel_set_proc_jaildir(pid, creds.jaildir) == 0 && restored;

		// The load can take a while, so the address from before it may be stale.
		intptr_t ucred = kernel_get_proc_ucred(pid);
		return ucred && kernel_copyin(&creds.ngroups, ucred + 0x10, sizeof(creds.ngroups)) == 0 && restored;
	}

	class Elevated {
	public:
		Elevated()
		{
			captured = capture_credentials(getpid(), self);
			authid = captured ? self.authid : kernel_get_ucred_authid(getpid());

			if (kernel_set_ucred_authid(getpid(), kAuthidSystem) != 0 || !grant_ucred(getpid()))
				logf("cannot raise ploader's own privileges (errno %d)", errno);
		}

		~Elevated()
		{
			int saved_errno = errno;

			if (captured)
				restore_credentials(getpid(), self);
			else if (authid)
				kernel_set_ucred_authid(getpid(), authid);
			errno = saved_errno;
		}

		Elevated(const Elevated&) = delete;
		Elevated& operator=(const Elevated&) = delete;

	private:
		Credentials self;
		bool captured = false;
		uint64_t authid = 0;
	};

	int mount_nullfs(const char* source, const char* target)
	{
		const char* const values[] = {
			"fstype", "nullfs", "from", source, "fspath", target
		};

		struct iovec iov[6] = {};
		for (int i = 0; i < 6; i++)
			iov[i] = { (void*)values[i], strlen(values[i]) + 1 };

		return nmount(iov, 6, 0);
	}

	// After a crash the old sandbox can still be there. The newest one with the game
	// in it is the live one.
	std::string find_sandbox_root(const std::string& title)
	{
		std::string prefix = title + "_";
		std::string newest;
		std::string live;

		for (const std::string& name : list_dir(kSandboxDir)) {
			if (name.compare(0, prefix.size(), prefix) != 0)
				continue;
			newest = kSandboxDir + name;
			if (path_exists(newest + "/app0/eboot.bin"))
				live = newest;
		}
		return live.empty() ? newest : live;
	}

	bool expose_data(Target& target)
	{
		std::string root = find_sandbox_root(target.title);
		if (root.empty()) {
			logf("data: the sandbox of %s is not there yet", target.title.c_str());
			return false;
		}

		std::string mount_point = root + "/data";
		Elevated elevated;

		// Already mounted by nexHEN, etaHEN or an earlier ploader.
		if (!list_dir(mount_point).empty()) {
			struct statfs fs;
			if (statfs(mount_point.c_str(), &fs) == 0 && mount_point == fs.f_mntonname)
				target.data_mount = mount_point;
			logf("data: %s is already visible in the game", mount_point.c_str());
			return true;
		}

		if (mkdir(mount_point.c_str(), 0777) != 0 && errno != EEXIST) {
			logf("data: mkdir %s: %s", mount_point.c_str(), strerror(errno));
			return false;
		}

		for (const char* source : kDataDirs) {
			if (list_dir(source).empty())
				continue;
			if (mount_nullfs(source, mount_point.c_str()) == 0) {
				target.data_mount = mount_point;
				logf("data: %s is now visible in the game (%s)", source, mount_point.c_str());
				return true;
			}
			logf("data: mount %s on %s: %s", source, mount_point.c_str(), strerror(errno));
		}

		rmdir(mount_point.c_str());
		return false;
	}

	void release_data(Target& target)
	{
		if (target.data_mount.empty())
			return;

		Elevated elevated;
		const char* path = target.data_mount.c_str();

		if (unmount(path, 0) == 0 || unmount(path, MNT_FORCE) == 0) {
			logf("[%s] released %s", target.title.c_str(), path);

			// The system couldn't remove the sandbox when the game closed, because this
			// was still mounted in it.
			std::string root = target.data_mount.substr(0, target.data_mount.rfind('/'));
			if (rmdir(path) == 0 && !process_is_alive(target.pid))
				rmdir(root.c_str());
		}
		else if (errno != EINVAL && errno != ENOENT)
			logf("[%s] could not release %s: %s", target.title.c_str(), path, strerror(errno));
		target.data_mount.clear();
	}

	void widen(const std::string& path, int depth, dev_t device, int& budget)
	{
		struct stat st;

		if (budget-- <= 0 || (depth == 0 ? stat(path.c_str(), &st) : lstat(path.c_str(), &st)) != 0)
			return;
		if (depth == 0)
			device = st.st_dev;
		else if (st.st_dev != device)
			return;

		if (S_ISREG(st.st_mode)) {
			// The PS5 doesn't load files without the execute bits.
			mode_t wanted = is_plugin_file(file_name(path.c_str())) ? 0777 : 0666;
			if ((st.st_mode & wanted) != wanted)
				chmod(path.c_str(), (st.st_mode & 07777) | wanted);
		}
		else if (S_ISDIR(st.st_mode)) {
			if ((st.st_mode & 0777) != 0777)
				chmod(path.c_str(), 0777);
			if (depth < kMaxDataDepth) {
				for (const std::string& name : list_dir(path))
					widen(path + "/" + name, depth + 1, device, budget);
			}
		}
	}

	// The game loses its extra rights after the load, so the plugin's folders have
	// to be open for everyone.
	void open_plugin_folders(const std::vector<std::string>& data_paths)
	{
		Elevated elevated;
		std::set<std::string> done;
		int budget = 20000;

		for (const std::string& path : data_paths) {
			std::string top = path.substr(0, path.find('/', strlen("/data/")));

			if (!done.insert(top).second)
				continue;
			if (path_exists(PLOADER_ROOT + top)) {
				widen(PLOADER_ROOT + top, 0, 0, budget);
				logf("data: the plugin may read and write %s", top.c_str());
			}
			else {
				chmod(PLOADER_ROOT "/data", 0777);
				logf("data: the plugin may create %s", top.c_str());
			}
		}
	}

	// For plugins that build their paths while they run: nothing in the file tells
	// which folders they need.
	void open_all_data()
	{
		Elevated elevated;
		long started = now_ms();
		int budget = kMaxDataEntries;

		for (const char* source : kDataDirs) {
			if (list_dir(source).empty())
				continue;
			widen(source, 0, 0, budget);
			logf("data: the plugin may read and write everything in %s, %d entries checked in %ld ms", source,
				kMaxDataEntries - std::max(budget, 0), now_ms() - started);
			return;
		}
	}

	struct WrittenFile {
		time_t when = 0;
		off_t size = 0;
		std::string path;
	};

	void find_written(const std::string& path, int depth, dev_t device, time_t since, int& budget,
		std::vector<WrittenFile>& found)
	{
		struct stat st;

		if (budget-- <= 0 || (depth == 0 ? stat(path.c_str(), &st) : lstat(path.c_str(), &st)) != 0)
			return;
		if (depth == 0)
			device = st.st_dev;
		else if (st.st_dev != device)
			return;

		if (S_ISREG(st.st_mode) && st.st_mtime >= since && strncmp(file_name(path.c_str()), "ploader.", 8) != 0) {
			WrittenFile file;
			file.when = st.st_mtime;
			file.size = st.st_size;
			file.path = path;
			found.push_back(file);
		}
		else if (S_ISDIR(st.st_mode) && depth < kMaxDataDepth) {
			for (const std::string& name : list_dir(path))
				find_written(path + "/" + name, depth + 1, device, since, budget, found);
		}
	}

	bool is_named_after(const std::string& entry, const std::string& plugin)
	{
		std::string names[] = { entry.substr(0, entry.rfind('.')), plugin.substr(0, plugin.rfind('.')) };

		for (std::string& name : names)
			std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return (char)tolower(c); });
		return names[0].size() >= 4 && names[1].size() >= 4 &&
			(names[0].find(names[1]) != std::string::npos || names[1].find(names[0]) != std::string::npos);
	}

	bool is_log_name(std::string name)
	{
		static const char* const kWords[] = { "log", "crash", "error", "debug", "trace", "dump", ".txt" };

		std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return (char)tolower(c); });
		return std::any_of(std::begin(kWords), std::end(kWords), [&](const char* word) {
			return name.find(word) != std::string::npos;
		});
	}

	void log_file_end(const std::string& path, off_t size)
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
		for (size_t i = 0; i < len; i++) {
			unsigned char c = (unsigned char)buffer[i];
			if (c == '\n')
				lines.emplace_back();
			else if (c == '\t' || c >= ' ')
				lines.back().push_back((char)c);
			else if (c != '\r')
				strange++;
		}
		if (strange * 20 > len) {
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
	void log_written_files(time_t since, const std::string& plugin)
	{
		Elevated elevated;
		std::vector<WrittenFile> found;
		size_t prefix = 0;
		int budget = kMaxDataEntries;

		for (const char* source : kDataDirs) {
			if (list_dir(source).empty())
				continue;
			find_written(source, 0, 0, since, budget, found);
			prefix = strlen(source);
			break;
		}

		std::sort(found.begin(), found.end(), [](const WrittenFile& a, const WrittenFile& b) { return a.when > b.when; });
		if (found.empty())
			logf("written: nothing in /data since %s went in", plugin.c_str());
		for (size_t i = 0; i < found.size() && i < kWrittenShown; i++) {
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

	// The PS5 doesn't load files without the execute bits, and some FTP apps don't
	// set them.
	void make_loadable(const std::string& path)
	{
		struct stat st;

		if (stat(path.c_str(), &st) != 0 || (st.st_mode & 0555) == 0555)
			return;

		Elevated elevated;
		if (chmod(path.c_str(), (st.st_mode & 07777) | 0555) != 0)
			logf("%s has mode %04o and it cannot be changed: %s", path.c_str(),
				(unsigned)(st.st_mode & 07777), strerror(errno));
	}

	bool read_whole_file(const std::string& path, std::string& data)
	{
		std::ifstream file(path, std::ios::binary);

		data.assign(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
		return file.good() || file.eof();
	}

	uint64_t add_to_mark(uint64_t mark, const char* data, size_t size)
	{
		for (size_t i = 0; i < size; i++)
			mark = (mark ^ (uint8_t)data[i]) * 0x100000001b3;
		return mark;
	}

	struct KnownMenu {
		time_t mtime = 0;
		off_t size = -1;
		const KnownFile* file = nullptr;
		const KnownDownload* download = nullptr;
		const char* name = "";
	};

	// Cached, because the settings page asks every two seconds.
	const KnownMenu& known_menu(const std::string& path)
	{
		static std::map<std::string, KnownMenu> all;
		KnownMenu& menu = all[path];
		struct stat st;
		std::string data;

		if (stat(path.c_str(), &st) != 0)
			return menu = KnownMenu();
		if (menu.size == st.st_size && menu.mtime == st.st_mtime)
			return menu;

		menu = KnownMenu();
		menu.size = st.st_size;
		menu.mtime = st.st_mtime;
		if (!read_whole_file(path, data))
			return menu;

		for (const KnownFile& known : kKnownFiles) {
			if (data.size() == known.size && add_to_mark(kMarkStart, data.data(), data.size()) == known.mark) {
				menu.file = &known;
				menu.name = known.name;
			}
		}
		for (const KnownDownload& known : kKnownDownloads) {
			if (data.find(known.path) != std::string::npos) {
				menu.download = &known;
				menu.name = known.name;
			}
		}
		return menu;
	}

	// The Synapse patch, the list is in addresses.hpp. Synapse expects GTA at 0x400000,
	// but on 14.xx the game is somewhere else at every start and Synapse crashes. The
	// XOR only changes the address, whatever the file has it mixed with.
	bool correct_addresses(std::string& data, const KnownFile& known, uint32_t moved)
	{
		if (data.size() != known.size || known.swap_at + known.swap_size > data.size())
			return false;
		memcpy(&data[known.swap_at], known.swap, known.swap_size);

		for (size_t i = 0; i < known.count; i++) {
			bool subtracted = (known.places[i].at & kSubtracted) != 0;
			uint32_t at = known.places[i].at & ~kSubtracted;
			uint32_t value = known.places[i].value;
			uint32_t right = subtracted ? value - moved : value + moved;
			uint32_t stored = 0;

			// These instructions can't hold an address above 2 GB.
			if (at + sizeof(stored) > data.size() || (right >> 31) != (subtracted ? 1u : 0u))
				return false;
			memcpy(&stored, &data[at], sizeof(stored));
			stored ^= value ^ right;
			memcpy(&data[at], &stored, sizeof(stored));
		}
		return true;
	}

	// Some menus look for themselves by name, so the copy keeps it.
	std::string write_copy(const std::string& path, const std::string& data)
	{
		Elevated elevated;
		std::string folder = std::string(kPluginDir) + ".ploader";
		std::string copy = folder + "/" + file_name(path.c_str());

		mkdir(folder.c_str(), 0777);
		chmod(folder.c_str(), 0777);

		int fd = open(copy.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0777);
		if (fd < 0)
			return {};
		bool written = write(fd, data.data(), data.size()) == (ssize_t)data.size() && fchmod(fd, 0777) == 0;
		return close(fd) == 0 && written ? copy : std::string();
	}

	bool choose_file(const Target& target, const ResolvedPlugin& plugin, Progress& progress, std::string& path)
	{
		intptr_t base = kernel_dynlib_mapbase_addr(target.pid, 0);
		const KnownFile* known = plugin.fix_addresses ? known_menu(plugin.path).file : nullptr;
		std::string data;

		if (known && base > 0 && base != kPs4GameBase && progress.copy.empty()) {
			uint32_t moved = (uint32_t)(base - kPs4GameBase);

			if (!read_whole_file(plugin.path, data) || !correct_addresses(data, *known, moved)) {
				logf("[%s] the addresses in %s could not be corrected", target.title.c_str(), plugin.path.c_str());
				return false;
			}
			progress.copy = write_copy(plugin.path, data);
			if (progress.copy.empty()) {
				logf("[%s] no copy of %s: %s", target.title.c_str(), plugin.path.c_str(), strerror(errno));
				return false;
			}
			logf("[%s] %s is %s, made for a game at 0x400000: loading a copy with %zu addresses moved by %#x",
				target.title.c_str(), file_name(plugin.path.c_str()), known->name, known->count, moved);
		}
		path = progress.copy.empty() ? plugin.path : progress.copy;
		return true;
	}

	bool correct_download(std::string& data, const KnownDownload& known, uint32_t moved)
	{
		std::vector<uint32_t> places(known.places, known.places + known.count);
		uint64_t mark = kMarkStart;

		for (size_t i = 0; i < known.table_count; i++)
			places.push_back(known.table + (uint32_t)i * 16);
		if (data.size() != known.size)
			return false;
		for (uint32_t at : places)
			mark = add_to_mark(mark, &data[at], sizeof(uint32_t));
		if (mark != known.mark)
			return false;

		for (uint32_t at : places) {
			uint32_t value = 0;

			memcpy(&value, &data[at], sizeof(value));
			if (value == kNoFunction)
				continue;
			value += moved;
			if (value >> 31)
				return false;
			memcpy(&data[at], &value, sizeof(value));
		}
		for (const AddressPlace& end : known.ends) {
			uint32_t value = end.value + moved;

			if (value >> 31)
				return false;
			memcpy(&data[end.at], &value, sizeof(value));
		}
		for (size_t i = 0; i < known.patch_count; i++)
			memcpy(&data[known.patches[i].at], known.patches[i].bytes, known.patches[i].size);
		return true;
	}

	// What's there before the plugin starts is left over from an earlier start.
	void expect_download(const Target& target, const ResolvedPlugin& plugin, Progress& progress)
	{
		const KnownDownload* known = plugin.fix_addresses ? known_menu(plugin.path).download : nullptr;
		intptr_t base = kernel_dynlib_mapbase_addr(target.pid, 0);
		struct stat st;

		progress.download = nullptr;
		if (!known || base <= 0 || base == kPs4GameBase)
			return;

		progress.download = known;
		if (stat((PLOADER_ROOT + std::string(known->path)).c_str(), &st) == 0) {
			progress.download_mtime = st.st_mtime;
			progress.download_size = st.st_size;
		}
		if (std::find(progress.parts.begin(), progress.parts.end(), known->path) == progress.parts.end())
			progress.parts.push_back(known->path);
		logf("[%s] %s downloads %s, its addresses get corrected once it's there", target.title.c_str(),
			file_name(plugin.path.c_str()), known->path);
	}

	// Cyprus saves its download with write access for the game only, and on the PS5 not
	// even root gets past that.
	int open_download(const Target& target, const std::string& path, const struct stat& st)
	{
		int fd = open(path.c_str(), O_WRONLY);
		if (fd >= 0)
			return fd;

		logf("[%s] %s belongs to user %d with rights %o, opening it up", target.title.c_str(), path.c_str(),
			(int)st.st_uid, (unsigned)(st.st_mode & 07777));
		if (chmod(path.c_str(), 0777) == 0)
			fd = open(path.c_str(), O_WRONLY);
		if (fd < 0 && kernel_set_ucred_uid(getpid(), st.st_uid) == 0)
			fd = open(path.c_str(), O_WRONLY);
		return fd;
	}

	// Returns true while it has to be called often: the download gets loaded half a second
	// after it was written.
	bool follow_download(const Target& target, Progress& progress)
	{
		const KnownDownload* known = progress.download;
		struct stat st;

		if (!known)
			return false;

		bool expected = now_ms() - progress.finished_ms < kDownloadWaitMs;
		std::string path = PLOADER_ROOT + std::string(known->path);
		if (stat(path.c_str(), &st) != 0)
			return expected;
		if (st.st_mtime != progress.download_mtime || st.st_size != progress.download_size) {
			progress.download_mtime = st.st_mtime;
			progress.download_size = st.st_size;
			progress.download_changed_ms = now_ms();
		}
		if (progress.download_changed_ms == 0)
			return expected;

		long started = now_ms();
		uint32_t moved = (uint32_t)(kernel_dynlib_mapbase_addr(target.pid, 0) - kPs4GameBase);
		std::string data;

		if ((size_t)st.st_size == known->size && read_whole_file(path, data) && correct_download(data, *known, moved)) {
			Elevated elevated;
			int fd = open_download(target, path, st);
			bool written = fd >= 0 && pwrite(fd, data.data(), data.size(), 0) == (ssize_t)data.size();
			int error = errno;

			if (fd >= 0)
				close(fd);
			progress.download = nullptr;
			progress.download_corrected = written;
			if (written && known->hook) {
				progress.hooking = known;
				progress.hook_since_ms = now_ms();
			}
			if (written)
				logf("[%s] %s is there: moved %zu addresses in it by %#x in %ld ms", target.title.c_str(), known->path,
					known->count + known->table_count, moved, now_ms() - started);
			else {
				progress.download_problem = format("ploader couldn't correct %s: %s", file_name(known->path), strerror(error));
				logf("[%s] cannot write %s: %s", target.title.c_str(), path.c_str(), strerror(error));
				notify("%s", progress.download_problem.c_str());
			}
			return false;
		}

		if (now_ms() - progress.download_changed_ms >= kSettledMs) {
			progress.download_changed_ms = 0;
			logf("[%s] ploader doesn't know this version of %s (%ld bytes), its addresses stay as they are",
				target.title.c_str(), known->path, (long)st.st_size);
			progress.download_problem = format("ploader can't correct this version of %s yet", file_name(known->path));
			notify("%s", progress.download_problem.c_str());
		}
		return true;
	}

	// Mod menus change the game's code, and sceKernelMprotect only allows that because
	// kstuff watches the call. Some kstuff builds for 14.xx watch it for PS5 programs
	// only. PS4 games have a call table of their own, so it can be fixed there.
	struct CallTable {
		intptr_t address = 0;
		int32_t  count = -1;
		int32_t  getppid_args = -1;
		int32_t  mprotect_args = -1;
		uint64_t getppid = 0; // kstuff always watches this one
		uint64_t mprotect = 0;
	};

	bool is_kernel_address(uint64_t address)
	{
		return address >= 0xffff800000000000ULL;
	}

	bool read_call_table(pid_t pid, CallTable& out)
	{
		intptr_t proc = kernel_get_proc(pid);
		intptr_t vector = 0;

		auto read = [](intptr_t address, auto& value) {
			return kernel_copyout(address, &value, sizeof(value)) == 0;
		};

		if (!proc || !read(proc + kProcCalls, vector) || !is_kernel_address(vector) || !read(vector, out.count) ||
			out.count < 600 || out.count > 1000 || !read(vector + 8, out.address) || !is_kernel_address(out.address))
			return false;

		intptr_t first = out.address + SYS_getppid * kCallSize;
		intptr_t second = out.address + SYS_mprotect * kCallSize;

		return read(first, out.getppid_args) && out.getppid_args == 0 && read(first + 8, out.getppid) &&
			read(second, out.mprotect_args) && out.mprotect_args == 3 && read(second + 8, out.mprotect) &&
			is_kernel_address(out.getppid) && is_kernel_address(out.mprotect);
	}

	int lift_limit(pid_t pid, intptr_t base)
	{
		intptr_t entry = base > 0 ? kernel_get_vmem_entry(pid, base) : 0;
		uint64_t previous_end = 0;
		int lifted = 0;

		for (int i = 0; entry && i < 16; i++) {
			uint64_t start = 0;
			uint64_t end = 0;
			uint16_t limit = 0;

			if (kernel_copyout(entry + kEntryStart, &start, sizeof(start)) != 0 ||
				kernel_copyout(entry + kEntryEnd, &end, sizeof(end)) != 0 ||
				kernel_copyout(entry + kEntryMaxProtection, &limit, sizeof(limit)) != 0 || start >= end ||
				(previous_end != 0 && start != previous_end))
				break;

			if ((limit & 7) != 0 && (limit & 7) != 7) {
				limit |= 7;
				if (kernel_copyin(&limit, entry + kEntryMaxProtection, sizeof(limit)) == 0)
					lifted++;
			}
			previous_end = end;
			if (kernel_copyout(entry + kEntryNext, &entry, sizeof(entry)) != 0)
				break;
		}
		return lifted;
	}

	void allow_code_changes(pid_t pid)
	{
		CallTable game;
		CallTable own;

		if (!g_options.unlock_code || kernel_get_fw_version() < kFirmware14)
			return;

		if (!read_call_table(pid, game) || !read_call_table(getpid(), own)) {
			logf("code: the call tables look different here (%d/%d/%d and %d/%d/%d), nothing is changed in them",
				game.count, game.getppid_args, game.mprotect_args, own.count, own.getppid_args, own.mprotect_args);
		}
		else if (game.mprotect == game.getppid) {
			logf("code: kstuff lets this game change its own code");
			return;
		}
		else if (own.mprotect == own.getppid && own.getppid == game.getppid) {
			// Same value kstuff wrote for PS5 programs, its handler takes both kinds.
			intptr_t entry = game.address + SYS_mprotect * kCallSize + 8;
			if (kernel_copyin(&game.getppid, entry, sizeof(game.getppid)) == 0) {
				logf("code: kstuff only let PS5 programs change their code, now PS4 games as well");
				return;
			}
			logf("code: cannot switch it on for PS4 games");
		}
		else
			logf("code: kstuff does not let programs change their code");

		int lifted = lift_limit(pid, kernel_dynlib_mapbase_addr(pid, 0));
		logf("code: lifted the limit of the game's own code by hand (%d parts)", lifted);
	}

	struct Module {
		std::string path;
		uint64_t start = 0;
		uint64_t end = 0;
	};

	struct CrashReport {
		int lines_left = 0;
		bool ours = false;
		bool skip_module = false;
		std::string signal;
		std::string reason;
		uint64_t address = 0;
		uint64_t code = 0;
		std::vector<Module> modules;
	};

	struct Watch {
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

	Watch g_watch;
	int g_console_log = -1;
	std::string g_console_line;

	// There is no call that lists another program's threads, so this reads the kernel's
	// list. The offsets come from ploader's own thread, whose number and name are known.
	struct ThreadLayout {
		int number = -1;
		int name = -1;
	};

	const ThreadLayout& thread_layout()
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

		for (int i = 0x20; i + 32 < (int)sizeof(bytes); i += 4) {
			int32_t value = 0;
			memcpy(&value, bytes + i, sizeof(value));
			if (layout.number < 0 && value == (int32_t)self)
				layout.number = i;
			if (layout.name < 0 && strncmp(bytes + i, kProbe, strlen(kProbe) + 1) == 0)
				layout.name = i;
		}
		return layout;
	}

	std::map<int, std::string> game_threads(pid_t pid)
	{
		std::map<int, std::string> threads;
		const ThreadLayout& layout = thread_layout();
		intptr_t proc = kernel_get_proc(pid);

		if (!proc || layout.number < 0 || layout.name < 0)
			return threads;

		uint64_t thread = kernel_getlong(proc + kProcThreads);
		for (int i = 0; is_kernel_address(thread) && i < 512; i++) {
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

	std::string value_after(const std::string& line, const char* name)
	{
		size_t at = line.find(name);
		return at == std::string::npos ? std::string() : trim(line.substr(at + strlen(name)));
	}

	uint64_t hex_after(const std::string& line, const char* name)
	{
		std::string value = value_after(line, name);
		return value.empty() ? 0 : strtoull(value.c_str(), nullptr, 16);
	}

	std::string without_number(const std::string& line)
	{
		size_t start = line[0] == '<' && line.find('>') != std::string::npos ? line.find('>') + 1 : 0;
		start = line.find_first_not_of(" \t", start);
		return start == std::string::npos ? std::string() : line.substr(start);
	}

	bool is_report_line(const std::string& line)
	{
		std::string text = without_number(line);
		return text == "#" || text.compare(0, 2, "# ") == 0;
	}

	bool read_crash_line(const std::string& line)
	{
		CrashReport& report = g_watch.report;

		if (line.find("receives a fatal signal") != std::string::npos) {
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
		if (!pid.empty()) {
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
		if (line.find("# /") != std::string::npos) {
			Module module;
			module.path = value_after(line, "# ");
			report.skip_module = module.path.find("/common/lib/") != std::string::npos;
			report.modules.push_back(module);
			useful = !report.skip_module;
		}
		else if (line.find("text:") != std::string::npos && !report.modules.empty()) {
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

	bool is_console_noise(const std::string& line)
	{
		static const char* const kNoise[] = {
			"[PFS]", "[NPTXO]", "[kstuff", "kstuff-", "[SceShell", "[SceLnc", "[Syscore", "[ResArbitrator]", "[CRS",
			"[AvControl]", "[SceSystemStateMgr]", "[PlayGoCore]", "[RNPS]", "[CloudConnectMgr]", "[AppMgr", "[SceRnps",
			"[nexHEN", "[libSceSaveData]", "[VnaUI", "[notification]", "[coredump]", "[STORAGE", "[sceProcessStarter]",
			"[KERNEL]", "[BAPM]", "[dce-", "[mbus]", "[TTS", "[NoticeScreen", "[NPDRM]", "[SYSCTL]", "HID LOG", "#LOGIN",
			"#PROFILE", "#### GPU", "dipsw(", "dl_get_sdk_version", "SetDeviceIndex", "MSG ", "metadbg_", "mDBG",
			"@ removeSession", "* updateVibration", "ERROR: sceSbl", "W:/", "W:\\", "[PS]", "ClearSlotInfo", "app_param",
			"_sdma_", "copyin:", "Terminating pid", "# process pid", "bsize=", "EnableEval", "InitialSize", "SoftLimit",
			"MaxLimit", "EnableDebugger", "--------", "PPRBUG", "unregistered", "registered.", "+++ num clients",
			"original_user", "is not approved", "Please report", "getPidWithIndex", "appId(", "ly unregistered", "pid_td",
			"data", "}",
		};
		std::string text = without_number(line);

		if (text.size() < 3 || text.compare(0, 5, "EXEC ") == 0)
			return true;
		return std::any_of(std::begin(kNoise), std::end(kNoise), [&](const char* noise) {
			return text.compare(0, strlen(noise), noise) == 0;
		});
	}

	void end_repeats()
	{
		if (g_watch.repeats > 0)
			logf("console: the same %d more time%s", g_watch.repeats, g_watch.repeats == 1 ? "" : "s");
		g_watch.repeats = 0;
	}

	void copy_console_line(const std::string& line)
	{
		bool in_report = g_watch.report.lines_left > 0;
		bool useful = read_crash_line(line);

		if (!useful && ((in_report && is_report_line(line)) || is_console_noise(line)))
			return;
		if (line == g_watch.last_line) {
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

	void copy_console_log(bool discard)
	{
		char buffer[4096];
		ssize_t size;

		while (g_console_log >= 0 && (size = read(g_console_log, buffer, sizeof(buffer))) > 0) {
			for (ssize_t i = 0; i < size && !discard; i++) {
				if (buffer[i] != '\n' && buffer[i] != '\r')
					g_console_line.push_back(buffer[i]);
				else if (!g_console_line.empty()) {
					copy_console_line(g_console_line);
					g_console_line.clear();
				}
			}
		}
	}

	void watch_stop()
	{
		if (g_console_log >= 0)
			close(g_console_log);
		g_console_log = -1;
		g_watch.pid = -1;
	}

	bool is_tracing();
	void trace_tick();
	void explain_fault(bool crashed, GameEnd& end);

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
		if (g_console_log < 0 && errno != EBUSY) {
			Elevated elevated;
			g_console_log = open(kConsoleLogPath, O_RDONLY | O_NONBLOCK);
		}
		if (g_console_log < 0)
			logf("verbose: cannot read %s (errno %d)", kConsoleLogPath, errno);
		copy_console_log(true);
		logf("verbose: watching the game, it has %zu threads", g_watch.threads.size());
	}

	std::string end_text(const GameEnd& end)
	{
		if (end.plugin.empty())
			return end.crash.empty() ? std::string() : "The game crashed: " + end.crash + ".";
		if (!end.uncorrected.empty())
			return format("The game closed %ld s after %s went in: %s.", end.after_s, end.plugin.c_str(),
				end.uncorrected.c_str());
		if (end.fixed_address && end.corrected)
			return format("The game crashed %ld s after %s went in. ploader missed one of the addresses in it, the log says "
				"which.", end.after_s, end.plugin.c_str());
		if (end.fixed_address)
			return format("The game crashed %ld s after %s went in. %s expects the game at the address a PS4 gives it, "
				"but on %s the game gets a new one at every start. A longer wait does not help.", end.after_s,
				end.plugin.c_str(), end.crashed_in.c_str(), firmware_text().c_str());

		std::string crash = end.crash;
		if (!crash.empty() && !end.crashed_in.empty())
			crash += " in " + end.crashed_in;
		return format("The game %s %ld s after %s went in%s.%s", crash.empty() ? "closed" : "crashed", end.after_s,
			end.plugin.c_str(), crash.empty() ? "" : (": " + crash).c_str(),
			end.early && end.wait_may_help ? " Try a longer wait." : "");
	}

	void explain_crash(const CrashReport& crash, GameEnd& end)
	{
		end.crash = crash.reason.empty() ? crash.signal : crash.reason;
		if (end.crash.empty())
			return;

		// This is what the PS5 reports when a game calls exit().
		if (atoi(end.crash.c_str()) == SIGSYS) {
			end.crash = "it was told to exit, or made a system call that games may not make (SIGSYS)";
			end.wait_may_help = false;
			return;
		}

		for (const Module& module : crash.modules) {
			if (crash.code >= module.start && crash.code < module.end)
				end.crashed_in = file_name(module.path.c_str());
			if (strcmp(file_name(module.path.c_str()), "eboot.bin") == 0 && module.start > (uint64_t)kPs4GameBase * 2) {
				uint64_t size = module.end - module.start + kGameDataSize;
				end.fixed_address = crash.address >= (uint64_t)kPs4GameBase && crash.address < kPs4GameBase + size;
			}
		}
		end.fixed_address = end.fixed_address && !end.crashed_in.empty() && end.crashed_in != "eboot.bin";
	}

	void watch_report(long elapsed)
	{
		int added = 0;

		for (const auto& thread : game_threads(g_watch.pid)) {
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

	void watch_tick()
	{
		trace_tick();
		if (g_watch.pid < 0)
			return;
		copy_console_log(false);

		// The crash report can arrive a little after the game is gone.
		if (g_watch.closed_ms != 0 || !process_is_alive(g_watch.pid)) {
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
		if (g_watch.reports < std::size(kWatchReportsMs) && elapsed >= kWatchReportsMs[g_watch.reports]) {
			g_watch.reports++;
			watch_report(elapsed);
		}
	}

	int call_as_debugger(int number, long arg1, long arg2, void* arg3 = nullptr, int arg4 = 0)
	{
		pid_t self = getpid();
		static int warned = 0;

		uint64_t saved = kernel_get_ucred_authid(self);
		if (!saved) {
			if (!warned) {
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
		return call_as_debugger(SYS_kill, pid, signal);
	}

	int wait_for_stop(pid_t pid, int* status, long timeout_ms)
	{
		long started = now_ms();
		useconds_t delay = 100;

		for (;;) {
			pid_t rc = waitpid(pid, status, WNOHANG);
			if (rc == pid)
				return WIFSTOPPED(*status) ? 1 : -1;
			if (rc < 0 && errno != EINTR)
				return -1;
			if (now_ms() - started >= timeout_ms)
				return 0;
			usleep(delay);
			if (delay < 5000)
				delay *= 2;
		}
	}

	struct Session {
		pid_t pid = -1;
		pid_t reporter = -1;
	};

	int signal_to_pass(int status)
	{
		int signal = WSTOPSIG(status);
		return signal == SIGTRAP || signal == SIGSTOP ? 0 : signal;
	}

	// Doesn't give up early: a game that is still attached when ploader leaves stays
	// frozen.
	int remote_detach(Session& session, int signal = 0)
	{
		long started = now_ms();

		while (call_ptrace(PT_DETACH, session.pid, nullptr, signal) != 0) {
			if (errno == ESRCH || !process_is_alive(session.pid))
				return -1;
			if (now_ms() - started > kStopWaitMs) {
				logf("detach: PT_DETACH failed (errno %d): the game may be left paused", errno);
				return -1;
			}

			int status = 0;
			if (waitpid(session.pid, &status, WNOHANG) == session.pid && WIFSTOPPED(status))
				signal = signal_to_pass(status);
			else
				usleep(5000);
		}
		return 0;
	}

	bool remote_attach(pid_t pid, Session& session)
	{
		session = Session();
		session.pid = pid;

		if (call_ptrace(PT_ATTACH, pid, nullptr, 0) != 0) {
			logf("attach: refused (errno %d)", errno);
			return false;
		}

		// Another signal can be reported first. The SIGSTOP of the attach has to be
		// waited for, left behind it would freeze the game later.
		for (;;) {
			int status = 0;
			int stopped = wait_for_stop(pid, &status, kStopWaitMs);

			if (stopped <= 0) {
				logf("attach: the game did not stop (wait=%d status=%#x)", stopped, status);
				if (stopped == 0)
					remote_detach(session);
				return false;
			}
			if (WSTOPSIG(status) == SIGSTOP)
				break;
			call_ptrace(PT_CONTINUE, pid, (caddr_t)1, signal_to_pass(status));
		}

		struct ptrace_lwpinfo info = {};
		if (call_ptrace(PT_LWPINFO, pid, (caddr_t)&info, sizeof(info)) != 0) {
			logf("attach: no thread information (errno %d)", errno);
			remote_detach(session);
			return false;
		}
		session.reporter = info.pl_lwpid;
		return true;
	}

	pid_t main_thread_of(const Session& session)
	{
		lwpid_t first = 0;
		return call_ptrace(PT_GETLWPLIST, session.pid, (caddr_t)&first, 1) == 1 && first > 0
			? first : session.reporter;
	}

	int remote_read_running(pid_t pid, intptr_t src, void* dst, size_t len)
	{
		uint8_t* out = (uint8_t*)dst;
		size_t done = 0;

		memset(dst, 0, len);

		while (done < len) {
			intptr_t paddr = 0;
			size_t chunk = 0;

			if (kernel_proc_getpaddr(pid, src + (intptr_t)done, &paddr, &chunk) != 0)
				break;
			if (chunk > len - done)
				chunk = len - done;
			if (chunk == 0)
				break;
			if (kernel_copyout(KERNEL_ADDRESS_DMAP_BASE + paddr, out + done,
				chunk) != 0)
				break;

			done += chunk;
		}

		return done == len ? 0 : kernel_proc_copyout(pid, src, dst, len);
	}

	// Some menus catch their own crash and then end the game, so the PS5 never reports
	// the real error. That's why ploader stays attached as a debugger for a while when
	// the verbose log is on.
	struct Trace {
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

	Trace g_trace;

	struct Fault {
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

	bool find_place(pid_t pid, uint64_t address, std::string& text, std::string* path_out = nullptr)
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

	void note_file(const std::string& path)
	{
		bool plugin = path.find("/data/") != std::string::npos;

		if (path.empty() || (!g_trace.file.empty() && (!plugin || g_trace.file.find("/data/") != std::string::npos)))
			return;
		g_trace.file = path;
	}

	std::string place_text(pid_t pid, uint64_t address, bool note = false)
	{
		std::string text;
		std::string path;

		if (!find_place(pid, address, text, &path))
			return format("%#lx", (unsigned long)address);
		if (note)
			note_file(path);
		return text;
	}

	std::string fault_text(const Fault& fault)
	{
		switch (fault.trap) {
		case 1:
			return "invalid instruction";
		case 3:
			return "breakpoint";
		case 9:
			return "protection fault, the address makes no sense";
		case 12: {
			bool there = (fault.error & 1) != 0;
			bool writing = (fault.error & 2) != 0;
			bool running = (fault.error & 16) != 0;

			if (fault.address < 0x10000)
				return format("a pointer that was never set (0x%lx)", fault.address);
			return format("page fault, %s %#lx, which %s", running ? "running" : writing ? "writing" : "reading",
				fault.address, !there ? "does not exist" : running ? "is not code" : writing ? "is write-protected"
				: "may not be read");
		}
		case 18:
			return "division by zero";
		}
		if (fault.signal == SIGSYS)
			return "a system call that games may not make, or the game was told to exit";
		return format("signal %d, trap %d, address %#lx", fault.signal, fault.trap, fault.address);
	}

	std::string callers_text(pid_t pid, const struct reg& regs, bool note = false)
	{
		std::string text;
		uint64_t frame = (uint64_t)regs.r_rbp;

		for (int i = 0; i < 10; i++) {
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
	std::vector<uint64_t> read_stack(pid_t pid, uint64_t from, uint64_t to)
	{
		std::vector<uint64_t> stack;

		for (uint64_t at = from & ~7ul; at < to;) {
			uint64_t page[4096 / 8] = {};
			size_t len = std::min<uint64_t>(4096 - (at & 4095), (to - at + 7) & ~7ul);

			remote_read_running(pid, (intptr_t)at, page, len);
			stack.insert(stack.end(), page, page + len / 8);
			at += len;
		}
		return stack;
	}

	// Not every function keeps a frame pointer, so callers_text() misses some.
	std::string stack_text(pid_t pid, const std::vector<uint64_t>& stack, uint64_t top, int most)
	{
		std::map<uint64_t, bool> regions;
		std::set<uint64_t> seen;
		std::string text;

		for (uint64_t value : stack) {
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

	std::string code_text(pid_t pid, intptr_t address, size_t len)
	{
		uint8_t code[32] = {};
		std::string text;

		if (remote_read_running(pid, address, code, std::min(len, sizeof(code))) != 0)
			return "cannot be read ";
		for (size_t i = 0; i < std::min(len, sizeof(code)); i++)
			text += format("%02x ", code[i]);
		return text;
	}

	void log_fault(pid_t pid, const Fault& fault)
	{
		const struct reg& regs = fault.regs;
		const std::pair<const char*, uint64_t> named[] = {
			{ "rax", regs.r_rax }, { "rbx", regs.r_rbx }, { "rcx", regs.r_rcx }, { "rdx", regs.r_rdx },
			{ "rsi", regs.r_rsi }, { "rdi", regs.r_rdi }, { "r8", regs.r_r8 }, { "r9", regs.r_r9 },
			{ "r10", regs.r_r10 }, { "r11", regs.r_r11 }, { "r12", regs.r_r12 }, { "r13", regs.r_r13 },
			{ "r14", regs.r_r14 }, { "r15", regs.r_r15 },
		};
		std::string pointers;

		for (const auto& entry : named) {
			std::string place;
			if (entry.second >= 0x10000 && entry.second < 0x800000000000 && find_place(pid, entry.second, place))
				pointers += format("%s%s = %s", pointers.empty() ? "" : ", ", entry.first, place.c_str());
		}

		logf("trace:   at %s < %s", place_text(pid, (uint64_t)regs.r_rip, true).c_str(),
			callers_text(pid, regs, true).c_str());
		uint64_t top = (uint64_t)regs.r_rsp;
		logf("trace:   on the stack: %s", stack_text(pid, read_stack(pid, top, top + kStackLooks * 8), top,
			kStackShown).c_str());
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
	bool find_caught_fault(const std::vector<uint64_t>& stack, Fault& fault)
	{
		enum { kRdi = 1, kRsi, kRdx, kRcx, kR8, kR9, kRax, kRbx, kRbp, kR10, kR11, kR12, kR13, kR14, kR15, kTrap,
			kAddress, kDataSegments, kError, kRip, kCodeSegment, kFlags, kRsp, kStackSegment, kSize, kStateEnd };
		constexpr uint64_t kPs5Size = 0x480;
		constexpr size_t kJumpFrom = 28;
		bool found = false;

		for (size_t i = 0; i + kStateEnd <= stack.size(); i++) {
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
			if (info.si_signo > 0 && info.si_signo < 32) {
				caught.signal = info.si_signo;
				caught.sent = info.si_code == SI_LWP || info.si_code == SI_USER;
			}
			caught.trap = (int)(uint32_t)state[kTrap];
			caught.address = state[kAddress];
			caught.error = state[kError];
			if (size == kPs5Size && i + kJumpFrom + 1 < stack.size()) {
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

	bool read_caught_fault(pid_t pid, const struct reg& now, Fault& fault, std::vector<uint64_t>& stack)
	{
		uint64_t start = (uint64_t)now.r_rsp & ~7ul;
		uint64_t end = start + kHandlerStack;
		uint64_t frame = (uint64_t)now.r_rbp;
		uint64_t last = 0;

		// What comes long after the outermost frame belongs to other threads.
		for (int i = 0; i < 64 && frame >= start && frame < end && (frame & 7) == 0; i++) {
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

	void count_fault(const Fault& fault)
	{
		g_trace.faults++;
		g_trace.file.clear();
		g_trace.what = fault_text(fault);
		g_trace.address = fault.trap == 12 ? fault.address : 0;
	}

	bool note_fault(int signal)
	{
		struct ptrace_lwpinfo info = {};
		pid_t pid = g_trace.pid;
		Fault fault;

		if (call_ptrace(PT_LWPINFO, pid, (caddr_t)&info, sizeof(info)) != 0 ||
			call_ptrace(PT_GETREGS, info.pl_lwpid, (caddr_t)&fault.regs, 0) != 0) {
			logf("trace: signal %d, but not from where (errno %d)", signal, errno);
			return true;
		}

		std::string thread = format("thread %d \"%.*s\"", (int)info.pl_lwpid, (int)sizeof(info.pl_tdname), info.pl_tdname);
		fault.signal = signal;
		fault.error = fault.regs.r_err;
		if (info.pl_flags & PL_FLAG_SI) {
			const struct __siginfo& cause = info.pl_siginfo;
			fault.trap = cause.si_trapno;
			fault.address = (unsigned long)cause.si_addr;
			fault.sent = cause.si_code == SI_LWP || cause.si_code == SI_USER;
		}

		if (fault.sent) {
			Fault caught;
			std::vector<uint64_t> stack;

			logf("trace: %s was sent signal %d by the program itself, at %s < %s", thread.c_str(), signal,
				place_text(pid, (uint64_t)fault.regs.r_rip).c_str(), callers_text(pid, fault.regs).c_str());
			if (!read_caught_fault(pid, fault.regs, caught, stack)) {
				if (g_trace.faults == 0) {
					log_fault(pid, fault);
					logf("trace: no error that it caught before that, further down the stack: %s",
						stack_text(pid, stack, (uint64_t)fault.regs.r_rsp, kStackShown * 5).c_str());
				}
			}
			else if (!g_trace.places.count((uint64_t)caught.regs.r_rip)) {
				count_fault(caught);
				logf("trace: that is only how it ends the game. The error it caught before: %s", g_trace.what.c_str());
				log_fault(pid, caught);
			}
			g_trace.gave_up = g_trace.faults > 0;
			return false;
		}

		count_fault(fault);

		// Plugins that probe addresses cause the same fault over and over.
		if (g_trace.shown >= kTraceShown || !g_trace.places.insert((uint64_t)fault.regs.r_rip).second) {
			place_text(pid, (uint64_t)fault.regs.r_rip, true);
			return g_trace.faults < kTraceFaults;
		}
		g_trace.shown++;
		logf("trace: fault %d %ld ms after the start, %s: %s", g_trace.faults, now_ms() - g_trace.started_ms,
			thread.c_str(), g_trace.what.c_str());
		log_fault(pid, fault);
		return true;
	}

	int read_signal(int status, bool& more)
	{
		int signal = WSTOPSIG(status);

		switch (signal) {
		case SIGSEGV: case SIGBUS: case SIGILL: case SIGFPE: case SIGSYS: case SIGABRT:
			more = note_fault(signal);
			return signal;
		case SIGTRAP: {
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

	void trace_lost()
	{
		logf("trace: the game is gone, %d fault%s", g_trace.faults, g_trace.faults == 1 ? "" : "s");
		g_trace.pid = -1;
	}

	void leave_stopped_game(const char* why, int signal)
	{
		Session session;
		session.pid = g_trace.pid;
		g_trace.pid = -1;
		if (remote_detach(session, signal) == 0)
			logf("trace: %s, %d fault%s", why, g_trace.faults, g_trace.faults == 1 ? "" : "s");
	}

	// PT_DETACH only works on a stopped game.
	void trace_stop(const char* why, long timeout_ms = 2000)
	{
		if (!is_tracing() || now_ms() < g_trace.retry_at_ms)
			return;

		long until = now_ms() + timeout_ms;
		bool more = true;

		if (!g_trace.stopping && signal_as_debugger(g_trace.pid, SIGSTOP) != 0) {
			if (errno == ESRCH)
				trace_lost();
			else
				logf("trace: cannot stop the game (errno %d)", errno);
			g_trace.retry_at_ms = now_ms() + kTraceRetryMs;
			return;
		}
		g_trace.stopping = true;

		for (long left = timeout_ms; left > 0; left = until - now_ms()) {
			int status = 0;
			int stopped = wait_for_stop(g_trace.pid, &status, left);

			if (stopped < 0)
				return trace_lost();
			if (stopped == 0)
				break;
			if (WSTOPSIG(status) == SIGSTOP)
				return leave_stopped_game(why, 0);
			call_ptrace(PT_CONTINUE, g_trace.pid, (caddr_t)1, read_signal(status, more));
		}
		g_trace.retry_at_ms = now_ms() + kTraceRetryMs;
	}

	void trace_start(Session& session)
	{
		g_trace = Trace();
		g_trace.game = kernel_dynlib_mapbase_addr(session.pid, 0);
		g_trace.started_ms = now_ms();
		if (call_ptrace(PT_CONTINUE, session.pid, (caddr_t)1, 0) != 0) {
			logf("trace: not possible (errno %d)", errno);
			remote_detach(session);
			return;
		}
		g_trace.pid = session.pid;
	}

	void trace_tick()
	{
		// The whole game stands still until a signal is answered, so don't leave after
		// the first one.
		for (int i = 0; is_tracing() && i < 256; i++) {
			int status = 0;
			int stopped = wait_for_stop(g_trace.pid, &status, i == 0 ? 0 : 2);

			if (stopped == 0)
				break;
			if (stopped < 0)
				return trace_lost();

			bool more = true;
			bool asked_for = g_trace.stopping && WSTOPSIG(status) == SIGSTOP;
			int signal = read_signal(status, more);

			if (asked_for)
				return leave_stopped_game("done", 0);
			if (!more) {
				return leave_stopped_game(g_trace.gave_up ? "the plugin gave up by itself, the console only sees that"
					: "leaving the game alone", signal);
			}
			if (call_ptrace(PT_CONTINUE, g_trace.pid, (caddr_t)1, signal) != 0 && errno != ESRCH) {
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

	int remote_write(pid_t pid, const void* src, intptr_t dst, size_t len)
	{
		struct ptrace_io_desc io = {};
		io.piod_op = PIOD_WRITE_D;
		io.piod_offs = (void*)dst;
		io.piod_addr = (void*)src;
		io.piod_len = len;
		return call_ptrace(PT_IO, pid, (caddr_t)&io, 0) == 0 && io.piod_len == len ? 0 : -1;
	}

	intptr_t remote_resolve_nid(pid_t pid, const char* nid)
	{
		intptr_t addr = kernel_dynlib_resolve(pid, 0x1, nid);
		return addr ? addr : kernel_dynlib_resolve(pid, 0x2001, nid);
	}

	intptr_t remote_resolve(pid_t pid, const char* symbol)
	{
		intptr_t addr = kernel_dynlib_dlsym(pid, 0x1, symbol);
		return addr ? addr : kernel_dynlib_dlsym(pid, 0x2001, symbol);
	}

	intptr_t find_syscall_gadget(pid_t pid)
	{
		uint8_t code[24];
		intptr_t addr = remote_resolve_nid(pid, kNidGetpid);

		if (!addr || remote_read_running(pid, addr, code, sizeof(code)) != 0)
			return addr ? addr + 0xa : 0;

		for (size_t i = 0; i + 1 < sizeof(code); i++) {
			if (code[i] == 0x0f && code[i + 1] == 0x05)
				return addr + (intptr_t)i;
		}
		logf("no system call instruction in getpid");
		return 0;
	}

	// pending: the kernel still has to write the result into the registers, so they
	// can't be changed yet.
	int current_syscall(pid_t pid, const struct reg& regs, bool& pending)
	{
		uint8_t code[14];
		int32_t number = -1;

		pending = false;
		if (remote_read_running(pid, (intptr_t)regs.r_rip - 12, code, sizeof(code)) != 0)
			return -1;

		for (size_t at : { 0, 2 }) {
			if (memcmp(code + at, "\x48\xc7\xc0", 3) != 0 ||
				memcmp(code + at + 7, "\x49\x89\xca\x0f\x05", 5) != 0)
				continue;

			memcpy(&number, code + at + 3, sizeof(number));
			pending = at == 0 && (int64_t)regs.r_rax == number;
			return number;
		}
		return -1;
	}

	// Loading a module takes locks inside the system libraries. If the main thread is
	// paused while it holds one of them, the load can hang.
	bool is_quiet_moment(pid_t pid, const struct reg& regs)
	{
		uint32_t handle = 1;
		bool pending = false;
		int number = current_syscall(pid, regs, pending);

		if (number >= 0)
			return number != SYS_mmap && number != SYS_munmap && number != SYS_mprotect &&
				(number < kFirstModuleSyscall || number > kLastModuleSyscall);
		return kernel_dynlib_find_handle(pid, (intptr_t)regs.r_rip, &handle) == 0 && handle == 0;
	}

	long remote_syscall(Session& session, const struct reg& saved, intptr_t gadget, int sysno,
		uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6)
	{
		struct reg live = saved;
		live.r_rip = gadget;
		live.r_rsp = (saved.r_rsp & ~(uint64_t)0xf) - 0x108;
		live.r_rax = (uint64_t)sysno;
		live.r_rdi = arg1;
		live.r_rsi = arg2;
		live.r_rdx = arg3;
		live.r_r10 = arg4;
		live.r_r8 = arg5;
		live.r_r9 = arg6;

		const uint64_t entry_rsp = live.r_rsp;
		const uint64_t back = (uint64_t)gadget;
		int signal = 0;
		long result = -1;

		// The getpid function returns after the system call. If the stack has garbage
		// there, the game crashes on that return once in a while.
		if (remote_write(session.pid, &back, (intptr_t)entry_rsp, sizeof(back)) != 0 ||
			call_ptrace(PT_SETREGS, session.reporter, (caddr_t)&live, 0) != 0)
			return -1;

		for (int stop = 0; stop < 4096; stop++) {
			int status = 0;
			int rc = signal
				? call_ptrace(PT_CONTINUE, session.pid, (caddr_t)1, signal)
				: call_ptrace(PT_STEP, session.reporter, (caddr_t)1, 0);

			if (rc != 0 || wait_for_stop(session.pid, &status, kStopWaitMs) <= 0)
				break;

			// Another signal came first. The step still has to be waited for, left behind
			// it would kill the game.
			signal = signal_to_pass(status);
			if (signal)
				continue;

			if (call_ptrace(PT_GETREGS, session.reporter, (caddr_t)&live, 0) != 0)
				break;
			if ((uint64_t)live.r_rsp > entry_rsp) {
				result = (long)live.r_rax;
				break;
			}
		}

		call_ptrace(PT_SETREGS, session.reporter, (caddr_t)&saved, 0);
		return result;
	}

	// 0: not possible right now, -1: the game refused.
	intptr_t map_region(Session& session, intptr_t gadget)
	{
		struct reg regs;
		bool pending = false;

		if (call_ptrace(PT_GETREGS, session.reporter, (caddr_t)&regs, 0) != 0)
			return 0;
		current_syscall(session.pid, regs, pending);
		if (pending)
			return 0;

		intptr_t region = (intptr_t)remote_syscall(session, regs, gadget, SYS_mmap, 0, kRegionSize,
			PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0);

		if (region >= 0x10000 && (region & 0xfff) == 0)
			return region;
		logf("remote mmap returned %#lx", (unsigned long)region);
		return -1;
	}

	// kernel_mprotect changes the whole mapping, so code and data have to share one.
	// Both pages are written first, otherwise they don't exist yet when it's called.
	bool place_stub(pid_t pid, pid_t thread, struct reg regs, intptr_t region, LoadContext& context)
	{
		context.resume = (uint64_t)regs.r_rip;
		context.magic = kContextMagic;
		regs.r_rip = region + (intptr_t)stub_entry_offset();

		return remote_write(pid, ploader_stub, region, stub_size()) == 0 &&
			remote_write(pid, &context, region + (intptr_t)kContextOffset, sizeof(context)) == 0 &&
			kernel_mprotect(pid, region, kRegionSize, PROT_READ | PROT_WRITE | PROT_EXEC) == 0 &&
			call_ptrace(PT_SETREGS, thread, (caddr_t)&regs, 0) == 0;
	}

	intptr_t arm_stub(pid_t pid, LoadContext context, bool& gone)
	{
		intptr_t gadget = find_syscall_gadget(pid);
		intptr_t region = 0;
		struct reg regs = {};
		pid_t thread = -1;
		bool armed = false;

		g_trace.retry_at_ms = 0;
		trace_stop("making room for the next plugin");
		for (int attempt = 0; gadget && !armed && attempt < kAttachAttempts; attempt++) {
			Session session;

			if (attempt > 0)
				idle(kRetryMs);
			if (!process_is_alive(pid)) {
				gone = true;
				return 0;
			}
			if (!remote_attach(pid, session))
				return 0;

			if (!region)
				region = map_region(session, gadget);
			if (region > 0) {
				// All threads ran during that call, so the main thread has moved since
				// the attach.
				thread = main_thread_of(session);
				if (call_ptrace(PT_GETREGS, thread, (caddr_t)&regs, 0) == 0 &&
					(attempt >= kQuietAttempts || is_quiet_moment(pid, regs)))
					armed = place_stub(pid, thread, regs, region, context);
			}

			if (armed && g_options.verbose && g_options.debug_log)
				trace_start(session);
			else
				remote_detach(session);
			if (region < 0)
				return 0;
		}
		if (!armed) {
			logf("the main thread could not be borrowed (errno %d)", errno);
			return 0;
		}

		logf("main thread %d borrowed at rip=%#lx rsp=%#lx, stub at %#lx", (int)thread,
			(unsigned long)regs.r_rip, (unsigned long)regs.r_rsp, (unsigned long)region);
		return region;
	}

	bool follow_stub(pid_t pid, intptr_t region, LoadContext& context, bool& finished)
	{
		long started = now_ms();
		uint32_t state = kStateArmed;

		finished = false;
		for (;;) {
			LoadContext seen = {};

			if (remote_read_running(pid, region + (intptr_t)kContextOffset, &seen, sizeof(seen)) == 0 &&
				seen.magic == kContextMagic) {
				context = seen;

				if (context.state != state) {
					state = context.state;
					logf("stub: %s after %ld ms",
						state == kStateLoading ? "loading the module" :
						state == kStateEntry ? "in plugin_load" : "done", now_ms() - started);
				}

				bool no_thread = (context.flags & kFlagNewThread) && context.create_result != 0 &&
					context.create_result != INT64_MIN;
				if (state == kStateDone || no_thread) {
					finished = true;
					return true;
				}
			}

			watch_tick();
			if (!process_is_alive(pid))
				return false;

			long elapsed = now_ms() - started;
			if (elapsed > (state == kStateArmed ? kArmWaitMs : kLoadWaitMs) || g_stop)
				return true;
			idle(is_tracing() ? 5 : 25);
		}
	}

	LoadReport load_plugin(pid_t pid, const ResolvedPlugin& plugin)
	{
		LoadReport report;
		LoadContext context = {};
		const char* name = file_name(plugin.path.c_str());

		logf("load %s into pid %d (%s)", plugin.path.c_str(), pid,
			plugin.main_thread ? "main thread" : "new thread");

		context.load_start_module = remote_resolve_nid(pid, kNidLoadStartModule);
		context.pthread_create = remote_resolve_nid(pid, kNidPthreadCreate);
		if (!context.load_start_module || !context.pthread_create) {
			report.result = LoadResult::Again;
			report.note = "the game is not ready";
			return report;
		}

		if (plugin.call_entry)
			context.find_symbol = remote_resolve(pid, "sceKernelDlsym");
		if (!plugin.main_thread) {
			context.flags = kFlagNewThread;
			context.create_result = INT64_MIN;
			context.stack_size = kThreadStackSize;
			context.attr_init = remote_resolve(pid, "pthread_attr_init");
			context.attr_setstacksize = remote_resolve(pid, "pthread_attr_setstacksize");
			if (!context.attr_setstacksize)
				context.attr_init = 0;
		}
		strlcpy(context.symbol, "plugin_load", sizeof(context.symbol));
		strlcpy(context.path, plugin.path.c_str() + strlen(PLOADER_ROOT), sizeof(context.path));

		bool gone = false;
		intptr_t region = arm_stub(pid, context, gone);
		if (!region) {
			report.result = gone ? LoadResult::Failed : LoadResult::Again;
			report.note = gone ? "the game closed" : "the game could not be paused";
			return report;
		}

		bool finished = false;
		if (!follow_stub(pid, region, context, finished)) {
			report.note = "the game closed while the plugin was starting";
			return report;
		}

		if (finished && context.state != kStateDone) {
			logf("pthread_create failed with %lld", (long long)context.create_result);
			report.note = "the game could not start a new thread";
			return report;
		}

		report.handle = context.result;
		if (!finished) {
			report.result = LoadResult::Started;
			report.note = context.state == kStateArmed ? "waiting for the game's main thread" : "still starting";
			report.entry_called = context.state == kStateEntry;
			return report;
		}

		if ((int32_t)context.result <= 0) {
			report.error = (uint32_t)context.result;
			report.result = report.error == kErrorNotReady ? LoadResult::Again : LoadResult::Refused;
			report.note = format("%s (%#x)", explain_load_error(report.error), report.error);
			return report;
		}

		report.result = LoadResult::Loaded;
		report.entry_called = context.entry != 0;
		report.entry_result = context.entry_result;

		// sceKernelDlsym doesn't always find it, the kernel's module table can.
		intptr_t entry = plugin.call_entry && !report.entry_called
			? kernel_dynlib_dlsym(pid, (uint32_t)context.result, "plugin_load") : 0;

		if (entry > 0) {
			logf("plugin_load found by the kernel only, at %#lx", (unsigned long)entry);
			context.load_start_module = 0;
			context.find_symbol = 0;
			context.entry = (uint64_t)entry;
			context.state = kStateArmed;
			if (!plugin.main_thread)
				context.create_result = INT64_MIN;

			region = arm_stub(pid, context, gone);
			if (region && follow_stub(pid, region, context, finished)) {
				report.entry_called = true;
				report.entry_result = context.entry_result;
				if (!finished)
					report.result = LoadResult::Started;
			}
			else
				logf("plugin_load of %s could not be called", name);
		}

		logf("%s: handle %lld at %#lx, plugin_load %s", name, (long long)report.handle,
			(unsigned long)kernel_dynlib_mapbase_addr(pid, (uint32_t)report.handle),
			report.entry_called ? format("returned %lld", (long long)report.entry_result).c_str() : "not exported");
		return report;
	}

	Target* find_target(pid_t pid)
	{
		for (Target& target : g_targets) {
			if (target.pid == pid)
				return &target;
		}
		return nullptr;
	}

	void log_target(const Target& target)
	{
		logf("[%s] pid %d%s, game version %s", target.title.c_str(), target.pid, kLogGameFound,
			target.version.empty() ? "unknown" : target.version.c_str());
		for (const ResolvedPlugin& plugin : collect_plugins(target.title)) {
			auto known = target.progress.find(plugin.path);
			logf("[%s] switched on: %s, waits %g s, %s%s%s", target.title.c_str(), file_name(plugin.path.c_str()),
				plugin.delay_ms / 1000.0, plugin.main_thread ? "main thread" : "new thread",
				plugin.full_data ? ", full access to /data" : "",
				known == target.progress.end() ? "" : format(", %s", known->second.note.c_str()).c_str());
		}
	}

	void add_target(pid_t pid, const std::string& title)
	{
		Target target;
		target.pid = pid;
		target.title = title;
		target.detected_ms = now_ms();
		target.version = game_version(title);
		g_targets.push_back(target);
		g_deps.clear();

		log_target(target);
	}

	GameEnd describe_end(const Target& target)
	{
		GameEnd end;
		long at = 0;

		for (const auto& entry : target.progress) {
			bool went_in = entry.second.state == kLoaded || entry.second.state == kStarted || entry.second.took_game_down;

			if (went_in && entry.second.finished_ms >= at) {
				end.plugin = file_name(entry.first.c_str());
				end.corrected = !entry.second.copy.empty() || entry.second.download_corrected;
				end.uncorrected = entry.second.download_problem;
				at = entry.second.finished_ms;
			}
		}
		end.after_s = (now_ms() - at + 500) / 1000;
		end.early = now_ms() - at < kSoonMs && at - target.ready_ms < kShortWaitMs;
		return end;
	}

	void drop_dead_targets()
	{
		for (size_t i = 0; i < g_targets.size();) {
			if (process_is_alive(g_targets[i].pid)) {
				i++;
				continue;
			}

			g_last_end = describe_end(g_targets[i]);
			logf("[%s] pid %d closed. %s", g_targets[i].title.c_str(), g_targets[i].pid, end_text(g_last_end).c_str());
			release_data(g_targets[i]);
			g_targets.erase(g_targets.begin() + i);
		}

		for (auto it = g_ignored.begin(); it != g_ignored.end();) {
			if (process_is_alive(*it))
				++it;
			else
				it = g_ignored.erase(it);
		}
	}

	void detect_targets()
	{
		for (pid_t pid : find_game_processes()) {
			if (g_ignored.count(pid) || find_target(pid))
				continue;

			std::string title = read_app_title_id(pid);
			if (title.empty())
				continue;

			if (is_game_title(title))
				add_target(pid, title);
			else
				g_ignored.insert(pid);
		}
	}

	bool image_is_ready(Target& target)
	{
		if (target.ready_ms >= 0)
			return true;
		if (!target_is_ready(target.pid) || !remote_resolve_nid(target.pid, kNidLoadStartModule))
			return false;

		target.ready_ms = now_ms();
		intptr_t base = kernel_dynlib_mapbase_addr(target.pid, 0);
		logf("[%s] ready %ld ms after it was found: the delays start now. The game is at %#lx%s", target.title.c_str(),
			target.ready_ms - target.detected_ms, (unsigned long)base,
			base == kPs4GameBase ? "" : ", a PS4 would have it at 0x400000");
		return true;
	}

	bool dependencies_ready(const Target& target, const ResolvedPlugin& plugin, Progress& progress)
	{
		std::vector<std::string> missing = missing_dependencies(target.pid, plugin.path);
		const char* name = file_name(plugin.path.c_str());
		long now = now_ms();

		if (missing.empty()) {
			progress.missing.clear();
			return true;
		}

		if (progress.missing.empty())
			progress.dep_since_ms = now;
		if (progress.missing != missing) {
			progress.missing = missing;
			logf("[%s] %s: waiting for %s", target.title.c_str(), name, join_names(missing).c_str());
		}
		if (now - progress.dep_since_ms < kDepWaitMs)
			return false;

		if (!progress.dep_gave_up) {
			progress.dep_gave_up = true;
			logf("[%s] %s: going ahead without %s", target.title.c_str(), name, join_names(missing).c_str());
		}
		return true;
	}

	bool visible_in_game(const Target& target, const std::string& path)
	{
		std::string root = find_sandbox_root(target.title);
		return !root.empty() && path_exists(root + (path.c_str() + strlen(PLOADER_ROOT)));
	}

	void finish_plugin(const Target& target, const ResolvedPlugin& plugin, Progress& progress,
		PluginState state, const std::string& note)
	{
		progress.state = state;
		progress.note = note;
		progress.finished_ms = now_ms();
		notify("%s: %s", file_name(plugin.path.c_str()), note.c_str());
		logf("[%s] %s -> %s", target.title.c_str(), plugin.path.c_str(), note.c_str());
	}

	void try_plugin(Target& target, const ResolvedPlugin& plugin, Progress& progress)
	{
		if (plugin_is_loaded(target.pid, plugin.path)) {
			finish_plugin(target, plugin, progress, kLoaded, "already loaded");
			return;
		}

		if (!path_exists(plugin.path)) {
			finish_plugin(target, plugin, progress, kFailed, "file not found");
			return;
		}
		if (!dependencies_ready(target, plugin, progress)) {
			progress.next_at_ms = now_ms() + kDepRetryMs;
			return;
		}

		FileCheck check = check_plugin_file(plugin.path, target.title);
		if (progress.attempts == 0 && progress.not_ready == 0) {
			if (!check.problem.empty())
				logf("[%s] %s: %s, trying anyway", target.title.c_str(), plugin.path.c_str(), check.problem.c_str());
			if (check.data_paths.empty())
				logf("[%s] %s names nothing in /data", target.title.c_str(), plugin.path.c_str());
			for (const std::string& path : check.data_paths)
				logf("[%s] %s names %s%s", target.title.c_str(), file_name(plugin.path.c_str()), path.c_str(),
					path_exists(PLOADER_ROOT + path) ? "" : " (not there)");
			progress.absent = absent_folders(check.data_paths);
			progress.parts = named_parts(check.data_paths, plugin.path);
			make_loadable(plugin.path);
		}

		// Has to happen before the load, plugins look for their files right away.
		if (plugin.full_data && !progress.data_opened) {
			open_all_data();
			progress.data_opened = true;
		}
		else if (!plugin.full_data && progress.attempts == 0 && progress.not_ready == 0)
			open_plugin_folders(check.data_paths);

		ResolvedPlugin chosen = plugin;
		if (!choose_file(target, plugin, progress, chosen.path)) {
			finish_plugin(target, plugin, progress, kFailed, "a copy with corrected addresses could not be made");
			return;
		}

		if (progress.attempts == 0 && progress.not_ready == 0)
			expect_download(target, plugin, progress);

		Credentials saved;
		if (!capture_credentials(target.pid, saved)) {
			progress.next_at_ms = now_ms() + kLoadRetryMs;
			if (++progress.attempts >= kLoadAttempts)
				finish_plugin(target, plugin, progress, kFailed, "cannot read the game's credentials");
			return;
		}

		bool visible = visible_in_game(target, chosen.path);
		bool raised = grant_ucred(target.pid);

		if (raised && !visible) {
			logf("[%s] the game cannot see %s, opening its sandbox for this load",
				target.title.c_str(), chosen.path.c_str());
			raised = grant_sandbox(target.pid);
		}

		if (!target.code_checked) {
			target.code_checked = true;
			allow_code_changes(target.pid);
		}
		watch_start(target.pid, file_name(plugin.path.c_str()));

		LoadReport report;
		if (raised)
			report = load_plugin(target.pid, chosen);
		else
			report.note = "cannot raise the game's privileges";

		bool loaded = report.result == LoadResult::Loaded || report.result == LoadResult::Started;

		if (process_is_alive(target.pid) &&
			!restore_credentials(target.pid, saved, loaded && plugin.keep_privileges))
			logf("[%s] could not put every privilege back", target.title.c_str());

		if (report.result == LoadResult::Loaded) {
			std::string note = "loaded";
			if (report.entry_called && report.entry_result != 0)
				note += format(", but its plugin_load returned %lld", (long long)report.entry_result);
			if (!progress.absent.empty())
				note += format(". It also looks for %s, which is not on the PS5", progress.absent.c_str());
			finish_plugin(target, plugin, progress, kLoaded, note);
			return;
		}
		if (report.result == LoadResult::Started) {
			finish_plugin(target, plugin, progress, kStarted, report.note);
			return;
		}

		if (!check.problem.empty() && report.result == LoadResult::Refused)
			report.note = format("%s (%#x)", check.problem.c_str(), report.error);

		progress.note = report.note;
		progress.next_at_ms = now_ms() + kLoadRetryMs;

		bool give_up = !process_is_alive(target.pid) || report.result == LoadResult::Failed ||
			report.error == kErrorBadFormat;
		if (report.result == LoadResult::Again)
			give_up = give_up || ++progress.not_ready >= kNotReadyLimit;
		else
			give_up = give_up || ++progress.attempts >= kLoadAttempts;

		if (give_up) {
			progress.took_game_down = !process_is_alive(target.pid);
			finish_plugin(target, plugin, progress, kFailed, report.note);
		}
		else
			logf("[%s] %s: %s, trying again", target.title.c_str(), plugin.path.c_str(), report.note.c_str());
	}

	void follow_parts(const Target& target, const std::string& plugin, Progress& progress)
	{
		if (progress.parts.empty() || now_ms() < progress.next_at_ms)
			return;
		progress.next_at_ms = now_ms() + kPartCheckMs;

		const char* part = file_name(progress.parts.front().c_str());
		long elapsed = now_ms() - progress.finished_ms;
		uint32_t handle = 0;

		if (find_module_handle(target.pid, part, handle) == 0) {
			logf("[%s] %s has loaded %s, seen after %ld ms at %#lx", target.title.c_str(), file_name(plugin.c_str()),
				part, elapsed, (unsigned long)kernel_dynlib_mapbase_addr(target.pid, handle));
			progress.part_missing.clear();
			progress.parts.erase(progress.parts.begin());
		}
		else if (elapsed >= kPartWaitMs) {
			logf("[%s] %s has not loaded %s in %ld s", target.title.c_str(), file_name(plugin.c_str()), part,
				kPartWaitMs / 1000);
			notify("%s is in the game, but %s did not follow", file_name(plugin.c_str()), part);
			progress.part_missing = part;
			progress.parts.clear();
		}
	}

	// "Loaded" doesn't mean that the menu runs: that only starts with its first hook, and
	// when that one fails there's no message about it.
	void follow_hook(const Target& target, Progress& progress)
	{
		if (!progress.hooking || now_ms() < progress.hook_next_ms)
			return;
		progress.hook_next_ms = now_ms() + kPartCheckMs;

		const KnownDownload& known = *progress.hooking;
		intptr_t at = kernel_dynlib_mapbase_addr(target.pid, 0) - kPs4GameBase + known.hook;
		std::string code(8, '\0');

		if (remote_read_running(target.pid, at, &code[0], code.size()) != 0)
			return;
		if (progress.hook_code.empty())
			progress.hook_code = code;

		long elapsed = now_ms() - progress.hook_since_ms;
		if (code != progress.hook_code) {
			logf("[%s] %s has hooked into the game after %ld ms, open it with %s", target.title.c_str(), known.name,
				elapsed, known.keys);
			notify("%s is ready. Open it with %s", known.name, known.keys);
			progress.hooking = nullptr;
		}
		else if (elapsed >= kHookWaitMs) {
			logf("[%s] %s is loaded, but it hasn't hooked into the game in %ld s", target.title.c_str(), known.name,
				kHookWaitMs / 1000);
			notify("%s is loaded, but it didn't get into the game", known.name);
			progress.hooking = nullptr;
		}
	}

	// A plugin can't be taken out of a running game, so a different one waits for the
	// next start instead of going in on top.
	bool has_leftovers(const Target& target, const std::vector<ResolvedPlugin>& plugins)
	{
		for (const auto& entry : target.progress) {
			bool wanted = std::any_of(plugins.begin(), plugins.end(),
				[&](const ResolvedPlugin& plugin) { return iequals(plugin.path, entry.first); });

			if (!wanted && (entry.second.state == kLoaded || entry.second.state == kStarted))
				return true;
		}
		return false;
	}

	bool service_target(Target& target)
	{
		std::vector<ResolvedPlugin> plugins = collect_plugins(target.title);
		if (plugins.empty())
			return false;

		if (!image_is_ready(target)) {
			if (now_ms() - target.detected_ms < kImageWaitMs)
				return true;
			target.ready_ms = now_ms();
			logf("[%s] still not ready after %ld ms, trying anyway", target.title.c_str(), kImageWaitMs);
		}

		bool wants_data = g_options.expose_data || std::any_of(plugins.begin(), plugins.end(),
			[](const ResolvedPlugin& plugin) { return plugin.full_data; });

		if (wants_data && !target.data_ready && target.bind_passes < kBindPasses &&
			now_ms() >= target.mount_retry_at_ms) {
			target.data_ready = expose_data(target);
			target.bind_passes++;
			target.mount_retry_at_ms = now_ms() + kBindRetryMs;
		}
		if (wants_data && !target.data_ready && target.bind_passes < kBindPasses)
			return true;

		bool busy = false;
		bool leftovers = has_leftovers(target, plugins);

		for (auto& entry : target.progress) {
			if (entry.second.state != kLoaded && entry.second.state != kStarted)
				continue;
			busy = follow_download(target, entry.second) || busy;
			follow_parts(target, entry.first, entry.second);
			follow_hook(target, entry.second);
		}

		for (const ResolvedPlugin& plugin : plugins) {
			Progress& progress = target.progress[plugin.path];

			if (plugin.full_data && !progress.data_opened && (progress.state == kLoaded || progress.state == kStarted)) {
				open_all_data();
				progress.data_opened = true;
			}

			if (progress.state != kPending || (leftovers && !progress.right_away))
				continue;
			busy = true;

			long now = now_ms();
			if ((!progress.right_away && now < target.ready_ms + plugin.delay_ms) || now < progress.next_at_ms)
				continue;

			try_plugin(target, plugin, progress);
			break;
		}
		return busy;
	}

	pid_t read_lock_owner()
	{
		FILE* file = fopen(kLockPath, "r");
		if (!file)
			return 0;

		char text[32] = {};
		pid_t owner = 0;
		if (fgets(text, sizeof(text), file))
			owner = (pid_t)atoi(text);
		fclose(file);

		return owner;
	}

	// flock instead of only a file: the system releases it even after a crash.
	bool grab_lock()
	{
		if (g_lock >= 0)
			close(g_lock);
		g_lock = open(kLockPath, O_RDWR | O_CREAT, 0666);
		return g_lock < 0 || flock(g_lock, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK;
	}

	// Versions up to 2.0 only leave a pid in the file. After a reboot another program
	// can have that pid, but then it started later than the file was written.
	bool looks_like_an_old_copy(pid_t owner)
	{
		struct stat st;

		if (owner <= 1 || owner == getpid() || stat(kLockPath, &st) != 0 || !process_is_alive(owner))
			return false;

		time_t started = process_start_time(owner);
		return started != 0 && started <= st.st_mtime + 2;
	}

	bool wait_until_gone(pid_t pid, long ms)
	{
		for (long until = now_ms() + ms; process_is_alive(pid) && now_ms() < until;)
			usleep(100000);
		return !process_is_alive(pid);
	}

	bool take_over()
	{
		pid_t owner = read_lock_owner();
		bool old_copy = looks_like_an_old_copy(owner);
		bool held = !grab_lock();

		if (held || old_copy) {
			logf("asking the running copy (pid %d) to stop", owner);
			if (owner > 1)
				kill(owner, SIGTERM);
			if (!wait_until_gone(owner, 10000)) {
				// It can be busy with a game for up to 30 s, and killing it then closes the game.
				notify("Waiting for the running copy to stop");
				if (!wait_until_gone(owner, kStopWaitMs - 5000) && read_lock_owner() == owner) {
					logf("it does not react, closing it by force");
					kill(owner, SIGKILL);
					wait_until_gone(owner, 3000);
				}
			}
			if (process_is_alive(owner) || !grab_lock()) {
				logf("the running copy does not stop");
				return false;
			}
		}

		std::string text = format("%d\n", (int)getpid());
		if (g_lock < 0 || ftruncate(g_lock, 0) != 0 || write(g_lock, text.data(), text.size()) < 0)
			logf("cannot write %s (errno %d)", kLockPath, errno);
		return true;
	}

	void release_lock()
	{
		if (read_lock_owner() == getpid())
			unlink(kLockPath);
		if (g_lock >= 0)
			close(g_lock);
	}

	void announce(const char* prefix)
	{
		int enabled = 0;
		std::set<std::string> titles;

		for (const PluginConfig& plugin : g_plugins) {
			if (!plugin_enabled(plugin) || plugin.title.empty())
				continue;
			enabled++;
			titles.insert(plugin.title == "*" ? "any game" : plugin.title);
		}

		std::string text = prefix;
		if (enabled == 0)
			text += ": no plugin is switched on";
		else
			text += format(": %d plugin%s on for %s", enabled, enabled == 1 ? "" : "s",
				join_names({ titles.begin(), titles.end() }).c_str());

		std::string address = web_address();
		if (!address.empty())
			text += "\nSettings: " + address;
		notify("%s", text.c_str());

		if (!g_warning.empty())
			notify("Config: %s", g_warning.c_str());
	}

	void log_config()
	{
		logf("options: timeout_s=%d delay_ms=%d main_thread=%d expose_data=%d full_data_access=%d keep_privileges=%d "
			"unlock_code=%d fix_addresses=%d verbose=%d", g_options.timeout_s, g_options.delay_ms, g_options.main_thread,
			g_options.expose_data, g_options.full_data, g_options.keep_privileges, g_options.unlock_code,
			g_options.fix_addresses, g_options.verbose);
		for (const PluginConfig& plugin : g_plugins)
			logf("plugin: title=%s path=%s on=%d delay_ms=%d main_thread=%d full_data_access=%d fix_addresses=%d",
				plugin.title.c_str(), plugin.path.c_str(), plugin_enabled(plugin), plugin.delay_ms, plugin.main_thread,
				plugin.full_data, plugin.fix_addresses);
	}

	void log_header()
	{
		time_t clock = time(nullptr);
		char stamp[32] = {};

		strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", gmtime(&clock));
		logf("%s", kLogSeparator);
		logf("ploader %s (sdk %s), firmware %s, pid %d, %s UTC", PLOADER_VERSION, PLOADER_SDK,
			firmware_text().c_str(), (int)getpid(), stamp);
	}

	void log_clear()
	{
		if (!g_log)
			return;
		fclose(g_log);
		g_log = fopen(kLogPath, "w");
		log_header();
		log_config();
		for (const Target& target : g_targets)
			log_target(target);
	}

	void web_start();
	void web_stop();
	void tile_tick();

	void look_for_new_plugins()
	{
		struct stat st;

		if (stat(kPluginDir, &st) != 0 || st.st_mtime == g_folder_mtime)
			return;
		g_folder_mtime = st.st_mtime;

		int added = add_new_plugins();
		if (added > 0)
			notify("%d new plugin%s added to the config, switched off", added, added == 1 ? "" : "s");
	}

	void config_changed(bool from_page)
	{
		for (Target& target : g_targets) {
			for (auto& entry : target.progress) {
				if (entry.second.state == kFailed)
					entry.second = Progress();
			}
		}
		log_open();
		if (!from_page)
			log_config();
	}

	void reload_if_changed()
	{
		struct stat st;

		if (stat(kConfigPath, &st) != 0 || (st.st_mtime == g_config_mtime && st.st_size == g_config_size))
			return;
		if (!config_load())
			return;

		logf("config: the file changed");
		config_changed(false);
		web_start();
		announce("Config updated");
	}

	void run()
	{
		long alone_since = now_ms();
		long next_scan = 0;
		long next_config = now_ms() + kConfigCheckMs;

		if (!g_options.scan_existing) {
			for (pid_t pid : find_game_processes())
				g_ignored.insert(pid);
		}

		while (!g_stop) {
			bool busy = false;

			// No timeout while a game runs, /data still has to be unmounted after it.
			if (!g_targets.empty())
				alone_since = now_ms();
			else if (g_options.timeout_s > 0 && now_ms() - alone_since >= g_options.timeout_s * 1000L) {
				logf("no game for %d s", g_options.timeout_s);
				break;
			}

			if (now_ms() >= next_config) {
				reload_if_changed();
				look_for_new_plugins();
				tile_tick();
				next_config = now_ms() + kConfigCheckMs;
			}

			watch_tick();
			drop_dead_targets();
			if (g_targets.empty() || now_ms() >= next_scan) {
				detect_targets();
				next_scan = now_ms() + kPlayScanMs;
			}

			for (Target& target : g_targets)
				busy = service_target(target) || busy;

			idle(is_tracing() ? kTraceTickMs : busy ? kBusyTickMs : g_targets.empty() ? kSearchTickMs : kPlayTickMs);
		}

		// The game is killed if its debugger ends without detaching.
		for (int i = 0; is_tracing() && i < 5; i++) {
			g_trace.retry_at_ms = 0;
			trace_stop("ploader stops");
		}

		// Only for closed games: a plugin may still be using /data in a running one.
		drop_dead_targets();
	}

	void on_stop(int)
	{
		g_stop = 1;
	}

}

#include "web.hpp"

#ifndef PLOADER_NO_MAIN
int main()
{
	g_log_start_ms = now_ms();

	signal(SIGSEGV, SIG_DFL);
	signal(SIGBUS, SIG_DFL);
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_stop);

	mkdir(kPluginDir, 0777);

	bool config_ok = config_load();
	log_open();

	log_header();

	if (!take_over()) {
		notify("Could not start: the copy that is running is frozen. Restart the PS5");
		return 0;
	}

	if (!config_ok)
		config_ok = write_first_config();
	log_config();

	web_start();
	announce(format("%s ready on %s", PLOADER_VERSION, firmware_text().c_str()).c_str());
	look_for_new_plugins();

	run();

	web_stop();
	notify("Stopped");
	release_lock();
	if (g_log)
		fclose(g_log);
	return 0;
}
#endif
