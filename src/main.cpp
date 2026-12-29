#include "config.hpp"
#include "deps.hpp"
#include "padhook.hpp"
#include "process.hpp"
#include "service.hpp"
#include "settings.hpp"
#include "util.hpp"
#include "web.hpp"

static void on_stop(int)
{
    g_stop = 1;
}

int main()
{
    g_log_start_ms = now_ms();
    signal(SIGSEGV, SIG_DFL);
    signal(SIGBUS, SIG_DFL);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_stop);

    mkdir(kPluginDir, 0777);
    bool config_ok = load_config();
    log_open(kLogPath);
    padhook::set_logger(padhook_log);

    log_header();
    logf("own authid %#llx", (unsigned long long)kernel_get_ucred_authid(getpid()));

    if (!acquire_lock())
    {
        pid_t owner = read_lock_owner(kLockPath);
        logf_sev(LogSeverity::Error, "another ploader holds %s (pid %d); exiting", kLockPath, (int)owner);
        notify("[PLOADER] Could not start: the copy that is running is frozen. Restart the PS5");
        console_out("another ploader is running, or the lock is held: %s", kLockPath);
        return 0;
    }

    if (!config_ok)
    {
        logf("config not found: %s", kConfigPath);
        console_out("config not found at %s, writing one", kConfigPath);
        write_first_config();
    }

    log_config();
    for (const PluginConfig& plugin : g_plugins)
    {
        const char* format_error = plugin_format_error(plugin.title, plugin.path);
        if (format_error && plugin_enabled(plugin) && !plugin.title.empty())
        {
            logf_sev(LogSeverity::Error, "plugin: %s (%s): %s", plugin.title.c_str(), plugin.path.c_str(), format_error);
            notify("[PLOADER] %s %s: %s", plugin.title.c_str(), file_name(plugin.path.c_str()), format_error);
            continue;
        }

        struct stat file = {};
        if (stat(plugin.path.c_str(), &file) != 0)
        {
            logf_sev(LogSeverity::Warn, "plugin: %s does not exist (errno %d)", plugin.path.c_str(), errno);
        }
        else
        {
            logf("plugin: %s is present (%ld bytes)", plugin.path.c_str(), (long)file.st_size);
            if (file.st_size == 0)
                logf_sev(LogSeverity::Warn,
                         "plugin: %s is empty (0 bytes); "
                         "copy it to the console again",
                         plugin.path.c_str());
        }
        log_plugin_deps(plugin.path);
    }

    web_start();
    announce(format("%s ready on %s", PLOADER_VERSION, firmware_text().c_str()));

    console_out("pid %d, %d plugin(s) configured, watching %s", (int)getpid(), (int)g_plugins.size(), g_options.timeout_s > 0 ? format("%d s", g_options.timeout_s).c_str() : "forever");
    logf("watching for %s", g_options.timeout_s > 0 ? format("%d s", g_options.timeout_s).c_str() : "ever");
    run();

    web_stop();
    console_out("exiting");
    logf("exiting");
    notify("[PLOADER] Exiting...");

    if (g_log)
        fclose(g_log);
    release_lock();
    return 0;
}
