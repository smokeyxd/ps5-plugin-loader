#include "web.hpp"
#include "asset.hpp"
#include "menus.hpp"
#include "report.hpp"
#include "service.hpp"
#include "settings.hpp"
#include "tile.hpp"
#include "util.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

// No thread of its own: this runs in the main loop and must not block it.

PLOADER_ASSET(page, "web/page.html");
PLOADER_ASSET(font_500, "web/barlow-500.woff2");
PLOADER_ASSET(font_600, "web/barlow-600.woff2");

constexpr size_t kMaxClients = 16;
constexpr size_t kMaxRequest = 8192;
constexpr long kClientWaitMs = 10000;
constexpr long kLogTail = 256 * 1024;
constexpr size_t kLogPiece = 32 * 1024;
constexpr long kLogWaitMs = 120000; // a phone can ask first whether to save it
constexpr const char* kTitleHelp = "A title ID is four letters and five digits, like CUSA00411.";

struct WebClient
{
    int fd = -1;
    long since_ms = 0;
    std::string in;
    // Only while the full log goes out, see web_send().
    int file = -1;
    off_t left = 0;
    std::string out;
};

struct WebAsset
{
    const char* path;
    const char* type;
    const char* cache;
    const char* begin;
    const char* end;
};

static const WebAsset kWebAssets[] = {
    {"/", "text/html; charset=utf-8", "no-store", ploader_page, ploader_page_end},
    {"/barlow-500.woff2", "font/woff2", "max-age=604800", ploader_font_500, ploader_font_500_end},
    {"/barlow-600.woff2", "font/woff2", "max-age=604800", ploader_font_600, ploader_font_600_end},
};

static int g_web_socket = -1;
static int g_web_port = 0;
static std::vector<WebClient> g_web_clients;

static void close_client(const WebClient& client)
{
    if (client.file >= 0)
        close(client.file);
    close(client.fd);
}

std::string web_address()
{
    struct ifaddrs* list = nullptr;
    std::string found;

    if (g_web_socket < 0 || getifaddrs(&list) != 0)
        return {};

    for (struct ifaddrs* entry = list; entry && found.empty(); entry = entry->ifa_next)
    {
        if (!entry->ifa_addr || entry->ifa_addr->sa_family != AF_INET || (entry->ifa_flags & IFF_LOOPBACK))
            continue;

        char text[INET_ADDRSTRLEN] = {};
        const struct sockaddr_in* address = (const struct sockaddr_in*)entry->ifa_addr;
        if (address->sin_addr.s_addr != 0 && inet_ntop(AF_INET, &address->sin_addr, text, sizeof(text)))
            found = format("http://%s:%d", text, g_web_port);
    }
    freeifaddrs(list);
    return found;
}

void web_stop()
{
    for (const WebClient& client : g_web_clients)
        close_client(client);
    g_web_clients.clear();
    if (g_web_socket >= 0)
        close(g_web_socket);
    g_web_socket = -1;
}

void web_start()
{
    if (g_web_socket >= 0 && g_options.web && g_web_port == g_options.web_port)
        return;
    web_stop();
    if (!g_options.web)
        return;

    int one = 1;
    struct sockaddr_in address = {};
    address.sin_len = sizeof(address);
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)g_options.web_port);
    address.sin_addr.s_addr = htonl(INADDR_ANY);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
        bind(fd, (struct sockaddr*)&address, sizeof(address)) != 0 || listen(fd, 8) != 0 ||
        fcntl(fd, F_SETFL, O_NONBLOCK) != 0)
    {
        logf("web: port %d is not available (errno %d)", g_options.web_port, errno);
        if (fd >= 0)
            close(fd);
        return;
    }

    g_web_socket = fd;
    g_web_port = g_options.web_port;
    logf("web: listening on port %d", g_web_port);
}

static std::string json_text(const std::string& text)
{
    std::string out = "\"";

    for (char c : text)
    {
        if (c == '"' || c == '\\')
        {
            out.push_back('\\');
            out.push_back(c);
        }
        else if ((unsigned char)c < 0x20)
            out += format("\\u%04x", c);
        else
            out.push_back(c);
    }
    return out + "\"";
}

static Target* running_game()
{
    return g_targets.empty() ? nullptr : &g_targets.back();
}

static std::string plugin_json(const PluginConfig& plugin, size_t index, const Target* game, bool leftovers)
{
    bool on = plugin_enabled(plugin);
    bool here = game && (plugin.title == "*" || iequals(plugin.title, game->title));
    int delay = plugin.delay_ms < 0 ? g_options.delay_ms : plugin.delay_ms;
    int main_thread = plugin.main_thread < 0 ? g_options.main_thread : plugin.main_thread;
    int full_data = plugin.full_data < 0 ? g_options.full_data : plugin.full_data;
    int fix = plugin.fix_addresses < 0 ? g_options.fix_addresses : plugin.fix_addresses;
    long left = 0;
    std::string note;
    std::string absent;
    std::string part;
    const char* state = on ? "on" : "off";
    PluginState reached = kStatePending;
    const char* wrong = plugin_format_error(plugin.title, plugin.path);

    if (here)
    {
        auto known = game->progress.find(plugin.path);
        if (known != game->progress.end())
        {
            reached = known->second.state;
            note = known->second.note;
            absent = known->second.absent;
            part = known->second.part_missing;
        }
    }

    if (reached == kLoaded || reached == kStarted)
        state = "in";
    else if (!path_exists(plugin.path))
        state = "missing";
    else if (on && wrong)
    {
        state = "failed";
        note = wrong;
    }
    else if (on && reached == kFailed)
        state = "failed";
    else if (on && here && leftovers)
        state = "next";
    else if (on && here)
    {
        left = game->ready_ms < 0 ? delay : game->ready_ms + delay - now_ms();
        state = left > 0 ? "wait" : "busy";
    }

    return format("{\"i\":%zu,\"on\":%s,\"here\":%s,\"delay\":%d,\"main\":%s,\"data\":%s,\"left\":%ld,"
                  "\"state\":\"%s\"",
                  index, on ? "true" : "false", here ? "true" : "false", delay / 1000,
                  main_thread ? "true" : "false", full_data ? "true" : "false", std::max(left, 0L), state) +
           ",\"name\":" + json_text(short_path(plugin.path)) + ",\"title\":" + json_text(plugin.title) +
           ",\"note\":" + json_text(note) + ",\"absent\":" + json_text(absent) +
           ",\"part\":" + json_text(part) + ",\"known\":" + json_text(known_menu_name(plugin.path)) +
           ",\"fix\":" + (fix ? "true" : "false") + "}";
}

static std::string state_json()
{
    const Target* game = running_game();
    bool leftovers = game && has_leftovers(*game, collect_plugins(game->title));
    std::string out = "{\"version\":" + json_text(PLOADER_VERSION) + ",\"firmware\":" +
                      json_text(firmware_text()) + ",\"game\":" + (game ? json_text(game->title) : "null") +
                      ",\"gameVersion\":" + json_text(game ? game->version : "") +
                      ",\"last\":" + json_text(game ? "" : end_text(g_last_end)) +
                      ",\"verbose\":" + (g_options.verbose ? "true" : "false") +
                      ",\"unlock\":" + (g_options.unlock_code ? "true" : "false") +
                      ",\"tile\":" + (g_options.tile ? "true" : "false") + ",\"tileNote\":" + json_text(tile_note()) +
                      ",\"title\":" + json_text(only_title()) +
                      ",\"warning\":" + json_text(g_warning) + ",\"plugins\":[";

    for (size_t i = 0; i < g_plugins.size(); i++)
        out += (i ? "," : "") + plugin_json(g_plugins[i], i, game, leftovers);

    out += "],\"new\":[";
    std::vector<std::string> names = unlisted_plugins();
    for (size_t i = 0; i < names.size(); i++)
        out += (i ? "," : "") + json_text(names[i]);
    return out + "]}";
}

static void send_all(int fd, const char* data, size_t size)
{
    long started = now_ms();

    while (size > 0 && now_ms() - started < 3000)
    {
        ssize_t sent = send(fd, data, size, 0);
        if (sent > 0)
        {
            data += sent;
            size -= (size_t)sent;
        }
        else if (sent < 0 && errno != EAGAIN && errno != EINTR)
            return;
        else
            usleep(2000);
    }
}

static std::string answer_head(const char* status, const char* type, const char* cache, size_t size, const char* more = "")
{
    return format("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                  "Cache-Control: %s\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
                  "%sConnection: close\r\n\r\n",
                  status, type, size, cache, more);
}

static void respond(int fd, const char* status, const char* type, const char* cache, const char* body, size_t size)
{
    std::string head = answer_head(status, type, cache, size);

    send_all(fd, head.data(), head.size());
    send_all(fd, body, size);
}

static void respond(int fd, const char* status, const std::string& body, const char* type = "text/plain; charset=utf-8")
{
    respond(fd, status, type, "no-store", body.data(), body.size());
}

static std::string url_decode(const std::string& text)
{
    std::string out;

    for (size_t i = 0; i < text.size(); i++)
    {
        if (text[i] == '+')
            out.push_back(' ');
        else if (text[i] == '%' && i + 2 < text.size() && isxdigit((unsigned char)text[i + 1]) &&
                 isxdigit((unsigned char)text[i + 2]))
        {
            out.push_back((char)strtol(text.substr(i + 1, 2).c_str(), nullptr, 16));
            i += 2;
        }
        else
            out.push_back(text[i]);
    }
    return out;
}

static std::map<std::string, std::string> parse_query(const std::string& query)
{
    std::map<std::string, std::string> out;

    for (size_t at = 0; at <= query.size();)
    {
        size_t end = std::min(query.find('&', at), query.size());
        std::string part = query.substr(at, end - at);
        size_t equals = part.find('=');

        if (equals != std::string::npos)
            out[url_decode(part.substr(0, equals))] = url_decode(part.substr(equals + 1));
        at = end + 1;
    }
    return out;
}

static std::string header_value(const std::string& request, const char* name)
{
    std::string needle = "\r\n" + lower(name) + ":";
    size_t at = lower(request).find(needle);

    if (at == std::string::npos)
        return {};
    at += needle.size();
    return trim(request.substr(at, request.find("\r\n", at) - at));
}

// Against DNS rebinding: a website that points its own name at the console arrives
// with that name in the Host header.
static bool host_is_address(const std::string& host)
{
    return !host.empty() && host.find_first_not_of("0123456789.:") == std::string::npos;
}

static std::string save_changes()
{
    if (!save_config())
        return "The config file could not be saved.";
    load_config();
    config_changed(true);
    return {};
}

static std::string change_plugin(size_t index, const std::string& key, const std::string& value)
{
    int parsed = 0;

    if (key == "inject" || key == "main_thread" || key == "plugin_load" || key == "keep_privileges" ||
        key == "full_data_access" || key == "fix_addresses")
    {
        if (!parse_bool(value, parsed))
            return "That value does not work here.";
        set_plugin_value(index, key, parsed ? "true" : "false");
    }
    else if (key == "delay_s")
    {
        if (!parse_int(value, parsed) || parsed < 0 || parsed > kMaxDelayMs / 1000)
            return "That value does not work here.";
        if (g_plugins[index].key_lines.count("delay_ms"))
            set_plugin_value(index, "delay_ms", format("%d", parsed * 1000));
        else
            set_plugin_value(index, "delay_s", format("%d", parsed));
    }
    else if (key == "title")
    {
        if (!is_game_title(value))
            return kTitleHelp;
        set_plugin_value(index, key, quoted(value));
    }
    else
        return "Unknown setting.";
    return save_changes();
}

// Entries from an old ploader.ini have no lines in a .toml yet.
static void adopt_old_config()
{
    if (!g_lines.empty() || g_plugins.empty())
        return;

    g_lines = {"[loader]"};
    for (const PluginConfig& plugin : std::vector<PluginConfig>(g_plugins))
    {
        append_plugin_lines(plugin.title, plugin.path, plugin_enabled(plugin));
        if (plugin.delay_ms >= 0)
            g_lines.push_back(format("delay_ms = %d", plugin.delay_ms));
    }
    save_changes();
}

static std::string handle_action(const std::string& path, std::map<std::string, std::string>& args)
{
    if (path == "/stop")
    {
        g_stop = 1;
        return {};
    }
    if (path == "/clear")
    {
        log_clear();
        return {};
    }
    adopt_old_config();

    if (path == "/add")
    {
        std::vector<std::string> names = unlisted_plugins();

        if (std::find(names.begin(), names.end(), args["name"]) == names.end())
            return "That file is not there any more.";
        if (!is_game_title(args["title"]))
            return kTitleHelp;
        if (g_lines.empty())
            g_lines.push_back("[loader]");
        append_plugin_lines(args["title"], args["name"], 0);
        return save_changes();
    }

    if (path == "/option" && (args["key"] == "verbose" || args["key"] == "unlock_code" || args["key"] == "tile"))
    {
        if (g_loader_table.header_line < 0)
        {
            g_lines.insert(g_lines.begin(), "[loader]");
            if (!save_changes().empty())
                return "The config file could not be saved.";
        }
        set_table_value(g_loader_table, args["key"], args["value"] == "true" ? "true" : "false");
        return save_changes();
    }

    int index = -1;
    if (!parse_int(args["i"], index) || index < 0 || index >= (int)g_plugins.size() ||
        short_path(g_plugins[index].path) != args["name"])
        return "The list has changed. Try again.";

    if (path == "/set")
        return change_plugin((size_t)index, args["key"], args["value"]);

    if (path == "/only")
    {
        for (size_t i = 0; i < g_plugins.size(); i++)
        {
            bool on = (int)i == index;
            if (iequals(g_plugins[i].title, g_plugins[index].title) && plugin_enabled(g_plugins[i]) != on)
                set_plugin_value(i, "inject", on ? "true" : "false");
        }
        return save_changes();
    }

    if (path == "/load")
    {
        Target* game = running_game();
        if (!game)
            return "No game is running.";

        Progress& progress = game->progress[g_plugins[index].path];
        if (progress.state == kLoaded || progress.state == kStarted)
            return "It is in the game already.";
        progress = Progress();
        progress.right_away = true;
        return {};
    }
    return "Unknown request.";
}

static std::string log_tail()
{
    std::ifstream file(kLogPath, std::ios::binary | std::ios::ate);
    if (!file)
        return "The log is empty.";

    long size = (long)file.tellg();
    file.seekg(std::max(0L, size - kLogTail));
    return std::string(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

static std::string last_run()
{
    std::string text = log_tail();
    auto line_start = [&](size_t at) {
        size_t end_of_previous = at == 0 ? std::string::npos : text.rfind('\n', at - 1);
        return end_of_previous == std::string::npos ? 0 : end_of_previous + 1;
    };

    size_t game = text.rfind(kLogGameFound);
    size_t session = text.rfind(kLogSeparator, game);
    if (session == std::string::npos)
        return game == std::string::npos ? text : text.substr(line_start(game));
    session = line_start(session);
    if (game == std::string::npos)
        return text.substr(session);

    game = line_start(game);
    size_t next_session = text.find(kLogSeparator, game);
    size_t end = next_session == std::string::npos ? text.size() : line_start(next_session);

    size_t setup_end = text.find(" web: ", session);
    setup_end = setup_end == std::string::npos ? game : std::min(game, line_start(setup_end));
    return text.substr(session, setup_end - session) + text.substr(game, end - game);
}

// It can be several megabytes, so it goes out in pieces between everything else.
static void send_full_log(WebClient& client)
{
    struct stat info = {};
    int file = open(kLogPath, O_RDONLY);

    if (file < 0 || fstat(file, &info) != 0 || info.st_size == 0)
    {
        if (file >= 0)
            close(file);
        respond(client.fd, "200 OK", "The log is empty.");
        return;
    }
    client.file = file;
    client.left = info.st_size;
    client.out = answer_head("200 OK", "text/plain; charset=utf-8", "no-store", (size_t)info.st_size,
                             "Content-Disposition: attachment; filename=\"ploader.log\"\r\n");
}

static bool serve(WebClient& client)
{
    int fd = client.fd;
    const std::string& request = client.in;
    std::string line = request.substr(0, request.find("\r\n"));
    size_t first = line.find(' ');
    size_t second = line.find(' ', first + 1);

    if (first == std::string::npos || second == std::string::npos)
    {
        respond(fd, "400 Bad Request", "Bad request");
        return false;
    }

    std::string method = line.substr(0, first);
    std::string target = line.substr(first + 1, second - first - 1);
    size_t mark = std::min(target.find('?'), target.size());
    std::string path = target.substr(0, mark);
    std::string query = mark < target.size() ? target.substr(mark + 1) : "";

    if (!host_is_address(header_value(request, "Host")))
    {
        respond(fd, "403 Forbidden", "Open this page by the IP address of the console.");
        return false;
    }

    if (method == "GET")
    {
        for (const WebAsset& asset : kWebAssets)
        {
            if (path == asset.path)
            {
                respond(fd, "200 OK", asset.type, asset.cache, asset.begin, (size_t)(asset.end - asset.begin));
                return false;
            }
        }
        if (path == "/state")
            respond(fd, "200 OK", state_json(), "application/json");
        else if (path == "/log" && query == "full")
            send_full_log(client);
        else if (path == "/log")
            respond(fd, "200 OK", query == "last" ? last_run() : log_tail());
        else
            respond(fd, "404 Not Found", "Not found");
        return false;
    }

    // Another website can't send this header without a CORS preflight, and that
    // never gets a yes.
    if (method != "POST" || header_value(request, "X-Ploader") != "1")
    {
        respond(fd, "403 Forbidden", "Not allowed");
        return false;
    }

    std::map<std::string, std::string> args = parse_query(query);
    std::string problem = handle_action(path, args);

    logf("web: %s %s%s%s", path.c_str(), query.c_str(), problem.empty() ? "" : ": ", problem.c_str());
    respond(fd, problem.empty() ? "200 OK" : "400 Bad Request", problem.empty() ? "ok" : problem);
    return problem.empty();
}

static bool web_read(WebClient& client, bool& changed)
{
    char buffer[2048];
    ssize_t size = recv(client.fd, buffer, sizeof(buffer), 0);

    if (size < 0)
        return (errno == EAGAIN || errno == EINTR) && now_ms() - client.since_ms < kClientWaitMs;
    if (size == 0)
        return false;

    client.in.append(buffer, (size_t)size);
    if (client.in.find("\r\n\r\n") == std::string::npos)
        return client.in.size() < kMaxRequest;

    changed = serve(client) || changed;
    return client.file >= 0;
}

static bool web_send(WebClient& client)
{
    if (client.out.empty())
    {
        client.out.resize(std::min((size_t)client.left, kLogPiece));
        ssize_t size = read(client.file, &client.out[0], client.out.size());

        // Somebody can clear the log in the meantime.
        if (size <= 0)
            return false;
        client.out.resize((size_t)size);
        client.left -= size;
    }

    ssize_t sent = send(client.fd, client.out.data(), client.out.size(), 0);
    if (sent < 0)
        return (errno == EAGAIN || errno == EINTR) && now_ms() - client.since_ms < kLogWaitMs;

    client.since_ms = now_ms();
    client.out.erase(0, (size_t)sent);
    return client.left > 0 || !client.out.empty();
}

bool web_wait(long ms)
{
    std::vector<struct pollfd> waiting;

    if (g_web_socket >= 0)
        waiting.push_back({g_web_socket, POLLIN, 0});
    for (const WebClient& client : g_web_clients)
        waiting.push_back({client.fd, (short)(client.file < 0 ? POLLIN : POLLOUT), 0});

    int events = poll(waiting.data(), (nfds_t)waiting.size(), (int)ms);
    if (g_web_socket < 0 || (events <= 0 && g_web_clients.empty()))
        return false;

    int fd;
    while ((fd = accept(g_web_socket, nullptr, nullptr)) >= 0)
    {
        if (g_web_clients.size() >= kMaxClients || fcntl(fd, F_SETFL, O_NONBLOCK) != 0)
        {
            close(fd);
            continue;
        }
        WebClient client;
        client.fd = fd;
        client.since_ms = now_ms();
        g_web_clients.push_back(client);
    }

    bool changed = false;
    for (size_t i = 0; i < g_web_clients.size();)
    {
        WebClient& client = g_web_clients[i];
        if (client.file < 0 ? web_read(client, changed) : web_send(client))
        {
            i++;
            continue;
        }
        close_client(client);
        g_web_clients.erase(g_web_clients.begin() + (long)i);
    }
    return changed;
}
