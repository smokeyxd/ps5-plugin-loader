#include "tile.hpp"
#include "asset.hpp"
#include "config.hpp"
#include "target.hpp"
#include "util.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

// The tile in the PS5's Media tab that opens the settings page. The work is done by
// tile/main.cpp in a process of its own, ploader only starts it and reads the answer.

PLOADER_ASSET(tile, "tile.elf");

constexpr const char* kTileFolder = "/user/app/PLDR00001";
constexpr const char* kTileInstalled = "/user/appmeta/PLDR00001";
constexpr const char* kTileMark = "/data/plugins/.ploader/tile";
constexpr const char* kTileJob = "/data/plugins/.ploader/tile.job";
constexpr const char* kTileAnswer = "/data/plugins/.ploader/tile.answer";
constexpr const char* kTileSteps = "/data/plugins/.ploader/tile.steps";
constexpr int kLoaderPort = 9021;
constexpr long kLoaderWaitMs = 30000;
constexpr long kTileWaitMs = 60000;
constexpr long kBootWaitMs = 120000;
constexpr int kLoaderTries = 8;

enum TileState
{
    kTileIdle,
    kTileSending,
    kTileWaiting
};

struct TileWork
{
    TileState state = kTileIdle;
    std::string wanted;
    std::string old_mark;
    std::string id;
    int fd = -1;
    size_t sent = 0;
    int tries = 0;
    long until_ms = 0;
};

static TileWork g_tile;
static std::string g_tile_seen = "?";
static std::string g_tile_note;

static std::string wanted_tile()
{
    return g_options.web && g_options.tile ? format("http://127.0.0.1:%d/", g_options.web_port) : std::string();
}

static std::string read_small(const char* path)
{
    std::ifstream file(path, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    return trim(text);
}

static bool write_small(const char* path, const std::string& text)
{
    if (text.empty())
        return unlink(path) == 0 || errno == ENOENT;

    mkdir((std::string(kPluginDir) + ".ploader").c_str(), 0777);
    FILE* file = fopen(path, "wb");
    if (!file)
        return false;
    bool written = fwrite(text.data(), 1, text.size(), file) == text.size();
    return fclose(file) == 0 && written;
}

static int connect_to_loader()
{
    struct sockaddr_in address = {};
    struct linger cut = {1, 0};

    address.sin_len = sizeof(address);
    address.sin_family = AF_INET;
    address.sin_port = htons(kLoaderPort);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    g_tile.sent = 0;
    g_tile.until_ms = now_ms() + kLoaderWaitMs;
    g_tile.fd = socket(AF_INET, SOCK_STREAM, 0);

    // Half a file must never look like a whole one, so the connection breaks off unless
    // tile_send() says otherwise, also if ploader ends in the middle.
    if (g_tile.fd < 0 || setsockopt(g_tile.fd, SOL_SOCKET, SO_LINGER, &cut, sizeof(cut)) != 0 ||
        fcntl(g_tile.fd, F_SETFL, O_NONBLOCK) != 0)
        return errno;
    return connect(g_tile.fd, (struct sockaddr*)&address, sizeof(address)) == 0 || errno == EINPROGRESS ? 0 : errno;
}

// Sends what the loader takes right now, it can be busy with another payload for a while.
// EINPROGRESS means there is more to send.
static int send_to_loader()
{
    const size_t size = (size_t)(ploader_tile_end - ploader_tile);
    int error = g_tile.fd < 0 ? connect_to_loader() : 0;

    for (long pause = now_ms() + 100; error == 0 && g_tile.sent < size;)
    {
        struct pollfd ready = {g_tile.fd, POLLOUT, 0};
        socklen_t length = sizeof(error);

        if (now_ms() >= g_tile.until_ms)
            return ETIMEDOUT;
        if (now_ms() >= pause || poll(&ready, 1, 50) <= 0)
            return EINPROGRESS;
        if (getsockopt(g_tile.fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0)
            error = errno;
        if (error != 0)
            break;

        ssize_t part = send(g_tile.fd, ploader_tile + g_tile.sent, size - g_tile.sent, 0);
        if (part > 0)
            g_tile.sent += (size_t)part;
        else if (errno != EAGAIN && errno != EINTR)
            error = errno;
    }
    return error;
}

static void tile_done(const std::string& problem, bool tell)
{
    std::string steps = read_small(kTileSteps);

    for (size_t at = 0; (at = steps.find('\n', at)) != std::string::npos; at += 2)
        steps.replace(at, 1, ", ");
    if (!steps.empty())
        logf("tile: %s", steps.c_str());
    unlink(kTileJob);
    unlink(kTileAnswer);
    unlink(kTileSteps);
    g_tile.state = kTileIdle;
    g_tile_note = problem;

    if (problem.empty())
    {
        write_small(kTileMark, g_tile.wanted);
        logf("tile: %s", g_tile.wanted.empty() ? "removed" : "added");
        if (!g_tile.wanted.empty())
            notify("[PLOADER] The settings page has a tile in the Media tab now");
        return;
    }
    logf("tile: %s", problem.c_str());
    if (tell && !g_tile.wanted.empty())
        notify("[PLOADER] No tile in the Media tab: %s", problem.c_str());
}

static void tile_send()
{
    int error = send_to_loader();
    if (error == EINPROGRESS)
        return;

    if (error == 0)
    {
        struct linger normal = {};
        setsockopt(g_tile.fd, SOL_SOCKET, SO_LINGER, &normal, sizeof(normal));
    }
    if (g_tile.fd >= 0)
        close(g_tile.fd);
    g_tile.fd = -1;

    if (error == 0)
    {
        g_tile.state = kTileWaiting;
        g_tile.until_ms = now_ms() + kTileWaitMs;
        return;
    }
    // The loader closes its port for a moment now and then.
    if (error != ETIMEDOUT && ++g_tile.tries < kLoaderTries)
        return;

    // Nothing was started, so there is nothing to be careful about next time.
    write_small(kTileMark, g_tile.old_mark);
    tile_done(format("It needs the ELF loader on port %d (%s).", kLoaderPort, strerror(error)), false);
}

static void tile_check_answer()
{
    std::string text = read_small(kTileAnswer);

    if (text.compare(0, g_tile.id.size() + 1, g_tile.id + " ") == 0)
    {
        text = text.substr(g_tile.id.size() + 1);
        tile_done(text == "ok" ? "" : text, true);
    }
    else if (now_ms() >= g_tile.until_ms)
    {
        std::string steps = read_small(kTileSteps);
        std::string last = steps.substr(steps.rfind('\n') + 1);
        tile_done(steps.empty() ? "The part that adds it didn't start."
                                : "It got stuck while " + last + ". Restart the PS5 before you try again.",
                  true);
    }
}

static bool tile_is_right(const std::string& link)
{
    return !link.empty() && path_exists(kTileInstalled) &&
           read_small((std::string(kTileFolder) + "/sce_sys/param.json").c_str()).find("\"" + link + "\"") != std::string::npos;
}

static void tile_start(const std::string& wanted, const std::string& mark)
{
    g_tile = TileWork();
    g_tile.wanted = wanted;
    g_tile.old_mark = mark;
    g_tile.id = format("%d-%ld", (int)getpid(), now_ms());
    unlink(kTileAnswer);
    unlink(kTileSteps);

    if (!write_small(kTileMark, "-" + wanted) ||
        !write_small(kTileJob, g_tile.id + (wanted.empty() ? " remove" : " add " + wanted)))
    {
        std::string reason = strerror(errno);
        write_small(kTileMark, mark);
        tile_done(format("Can't write to %s.ploader (%s).", kPluginDir, reason.c_str()), false);
        return;
    }
    g_tile.state = kTileSending;
    tile_send();
}

// The mark holds the link of the tile that was added, so one that somebody deletes on
// the PS5 stays deleted. While it's being changed there is a "-" in front, and that
// only goes away if it worked: whatever happens, it's never tried again by itself.
void tile_tick()
{
    if (g_tile.state == kTileSending)
    {
        if (g_targets.empty() || g_tile.fd >= 0)
            tile_send();
        return;
    }
    if (g_tile.state == kTileWaiting)
        return tile_check_answer();

    // After a problem it can still turn up, if the PS5 only took longer.
    std::string wanted = wanted_tile();
    if (wanted == g_tile_seen && (g_tile_note.empty() || !tile_is_right(wanted)))
        return;

    std::string mark = read_small(kTileMark);
    g_tile_seen = wanted;
    g_tile_note.clear();

    if (mark == wanted)
        return;
    if (tile_is_right(wanted))
    {
        logf("tile: it's there");
        write_small(kTileMark, wanted);
    }
    else if (mark == "-" + wanted)
        g_tile_note = "It didn't work last time. Switch it off and on to try again.";
    else if (!g_targets.empty() || now_ms() < kBootWaitMs)
    {
        g_tile_seen = "?";
        g_tile_note = !g_targets.empty() ? "Changes as soon as the game is closed."
                                         : "Changes once the PS5 has been on for 2 minutes.";
    }
    else
        tile_start(wanted, mark);
}

std::string tile_note()
{
    if (g_tile.state != kTileIdle)
        return g_tile.wanted.empty() ? "Removing it." : "Adding it.";
    return g_tile_note;
}
