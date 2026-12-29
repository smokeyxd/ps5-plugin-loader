#include "settings.hpp"
#include "util.hpp"

constexpr const char* kOldConfigPath = "/data/plugins/ploader.ini";

static time_t g_config_mtime = 0;
static off_t g_config_size = -1;
static time_t g_folder_mtime = 0;

// ploader.ini from 1.0 and 1.1: [TITLE], then "path = true", "= 1" or "= 2".
static bool load_old_config()
{
    std::ifstream file(kOldConfigPath);
    std::string line;
    std::string title;

    if (!file)
        return false;
    while (std::getline(file, line))
    {
        strip_comment(line);
        line = trim(line);
        if (!line.empty() && line.front() == '[' && line.back() == ']')
        {
            title = trim(line.substr(1, line.size() - 2));
            continue;
        }

        size_t equals = line.find('=');
        if (title.empty() || equals == std::string::npos)
            continue;

        std::string value = trim(line.substr(equals + 1));
        PluginConfig plugin;
        plugin.title = title;
        plugin.path = normalize_path(trim(line.substr(0, equals)));
        plugin.inject = !iequals(value, "0") && !iequals(value, "false");
        if (value == "2")
            plugin.delay_ms = 15000;
        if (!plugin.path.empty())
            g_plugins.push_back(plugin);
    }
    return true;
}

bool load_config()
{
    struct stat st;

    if (!config_load(kConfigPath))
        return load_old_config();
    if (stat(kConfigPath, &st) == 0)
    {
        g_config_mtime = st.st_mtime;
        g_config_size = st.st_size;
    }
    return true;
}

bool config_file_changed()
{
    struct stat st;

    return stat(kConfigPath, &st) == 0 && (st.st_mtime != g_config_mtime || st.st_size != g_config_size);
}

bool save_config()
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

    if (!written || rename(temporary.c_str(), kConfigPath) != 0)
    {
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

    for (char c : text)
    {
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
    if (known != table.key_lines.end() && known->second < (int)g_lines.size())
    {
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
        for (auto& entry : other.key_lines)
        {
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

std::string only_title()
{
    if (!g_options.title.empty())
        return g_options.title;

    std::string title;
    for (const PluginConfig& plugin : g_plugins)
    {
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

    for (const std::string& name : list_dir(kPluginDir))
    {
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
    struct stat st;

    if (stat(kPluginDir, &st) != 0 || st.st_mtime == g_folder_mtime)
        return 0;
    g_folder_mtime = st.st_mtime;

    if (!g_options.add_new || title.empty() || g_lines.empty())
        return 0;

    std::vector<std::string> names = unlisted_plugins();
    if (names.empty())
        return 0;

    for (const std::string& name : names)
    {
        append_plugin_lines(title, name, 0);
        logf("config: added %s, switched off", name.c_str());
    }
    if (!save_config())
        return 0;

    load_config();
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
    for (const std::string& name : list_dir(kPluginDir))
    {
        if (is_plugin_file(name))
            append_plugin_lines("", name, 0);
    }
    return save_config() && load_config();
}

void log_config()
{
    logf("options: timeout_s=%d delay_ms=%d debug_log=%d console_log=%d "
         "expose_data=%d blocking=%d main_thread=%d full_data_access=%d keep_privileges=%d "
         "unlock_code=%d fix_addresses=%d verbose=%d",
         g_options.timeout_s, g_options.delay_ms, g_options.debug_log, g_options.console_log, g_options.expose_data, g_options.blocking, g_options.main_thread, g_options.full_data, g_options.keep_privileges, g_options.unlock_code, g_options.fix_addresses, g_options.verbose);

    for (const PluginConfig& plugin : g_plugins)
        logf("plugin: title=%s path=%s on=%d delay_ms=%d blocking=%d main_thread=%d full_data_access=%d fix_addresses=%d", plugin.title.c_str(), plugin.path.c_str(), plugin_enabled(plugin), plugin.delay_ms, plugin.blocking, plugin.main_thread, plugin.full_data, plugin.fix_addresses);
}
