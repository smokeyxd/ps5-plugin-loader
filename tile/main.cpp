// Adds or removes the tile in the PS5's Media tab that opens the settings page.
//
// ploader carries this as a payload of its own and hands it to the ELF loader, because
// the PS5's installer can freeze the program that uses it, so badly that only a restart
// helps. The job comes in a file and the answer goes into another one.

#include <ps5/kernel.h>

#include <atomic>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TILE_ID "PLDR00001"
#define TILE_PARENT "/user/app/"
#define TILE_FOLDER TILE_PARENT TILE_ID
#define TILE_INFO TILE_FOLDER "/sce_sys/param.json"
#define TILE_ICON TILE_FOLDER "/sce_sys/icon0.png"
#define TILE_INSTALLED "/user/appmeta/" TILE_ID
#define JOB_FILE "/data/plugins/.ploader/tile.job"
#define ANSWER_FILE "/data/plugins/.ploader/tile.answer"
#define STEPS_FILE "/data/plugins/.ploader/tile.steps"

__asm__(".pushsection .rodata\n"
        ".globl tile_icon, tile_icon_end\n"
        "tile_icon: .incbin \"tile/icon0.png\"\n"
        "tile_icon_end: .byte 0\n"
        ".popsection\n");

extern "C" {
extern const char tile_icon[], tile_icon_end[];
int sceUserServiceInitialize(void*);
int sceAppInstUtilInitialize(void);
int sceAppInstUtilAppInstallAll(void*);
}

constexpr uint64_t kAuthidSystem = 0x4801000000000013ULL;
constexpr const char* kLibrary = "libSceAppInstUtil.sprx";
constexpr const char* kNidInstallTitleDir = "Wudg3Xe3heE";
constexpr uint32_t kAlreadyThere = 0x80990002;
constexpr int kWaitSeconds = 45;

static char g_id[64];
static const char* volatile g_step = "starting";
static std::atomic<bool> g_answered{false};

// Written down before every call, so ploader can say where it got stuck.
static void step(const char* name)
{
    if (g_step == name)
        return;
    g_step = name;
    if (FILE* file = fopen(STEPS_FILE, "a"))
    {
        fprintf(file, "%s\n", name);
        fclose(file);
    }
}

__attribute__((format(printf, 1, 2))) static int answer(const char* fmt, ...)
{
    if (g_answered.exchange(true))
        return 1;

    FILE* file = fopen(ANSWER_FILE ".tmp", "w");
    if (!file)
        return 1;

    va_list args;
    va_start(args, fmt);
    fprintf(file, "%s ", g_id);
    vfprintf(file, fmt, args);
    va_end(args);
    fputc('\n', file);
    return fclose(file) == 0 && rename(ANSWER_FILE ".tmp", ANSWER_FILE) == 0 ? 0 : 1;
}

static void* watch(void*)
{
    for (int i = 0; i < kWaitSeconds * 2; i++)
        usleep(500000);
    answer("The PS5 stopped answering while %s.", g_step);
    _exit(1);
}

static void on_crash(int number)
{
    answer("It crashed while %s (signal %d).", g_step, number);
    _exit(1);
}

static bool file_is(const char* path, const char* data, size_t size)
{
    FILE* file = fopen(path, "rb");
    bool same = file != nullptr;

    for (size_t i = 0; same && i < size; i++)
        same = fgetc(file) == (unsigned char)data[i];
    same = same && fgetc(file) == EOF;
    if (file)
        fclose(file);
    return same;
}

static bool put_file(const char* path, const char* data, size_t size)
{
    FILE* file = fopen(path, "wb");
    if (!file)
        return false;

    bool written = fwrite(data, 1, size, file) == size;
    return fclose(file) == 0 && written;
}

// Left behind, they would come back with the next app that gets added.
static void delete_files()
{
    unlink(TILE_INFO);
    unlink(TILE_ICON);
    rmdir(TILE_FOLDER "/sce_sys");
    rmdir(TILE_FOLDER);
}

static struct
{
    int (*exists)(const char* title, unsigned char* there) = nullptr;
    int (*remove)(const char* title, int*, int*) = nullptr;
    int (*add)(const char* title, const char* parent, void*) = nullptr;
} g_installer;

static int start_installer()
{
    uint32_t library = 0;

    step("starting the user service");
    sceUserServiceInitialize(nullptr);
    kernel_set_ucred_authid(-1, kAuthidSystem);

    step("starting the installer");
    int error = sceAppInstUtilInitialize();
    if (error != 0 || kernel_dynlib_handle(-1, kLibrary, &library) != 0)
        return error;

    g_installer.exists = (int (*)(const char*, unsigned char*))kernel_dynlib_dlsym(-1, library, "sceAppInstUtilAppExists");
    g_installer.remove = (int (*)(const char*, int*, int*))kernel_dynlib_dlsym(-1, library, "sceAppInstUtilAppUnInstall");
    g_installer.add = (int (*)(const char*, const char*, void*))kernel_dynlib_resolve(-1, library, kNidInstallTitleDir);
    return 0;
}

// 1 or 0, or -1 if the PS5 doesn't say.
static int is_listed()
{
    unsigned char there[8] = {0xff};

    step("looking for the tile");
    return g_installer.exists && g_installer.exists(TILE_ID, there) == 0 && there[0] <= 1 ? there[0] : -1;
}

static bool tile_is_there()
{
    struct stat st;
    int listed = is_listed();

    return listed < 0 ? stat(TILE_INSTALLED, &st) == 0 : listed == 1;
}

static int remove_tile()
{
    step("removing the tile");
    int error = g_installer.remove ? g_installer.remove(TILE_ID, nullptr, nullptr) : -1;

    // Newer firmwares can have two records of it. Every call takes one, and the PS5 says it's
    // gone after the first, but the other one would stay as a grey tile.
    for (int i = 0; error == 0 && i < 2; i++)
    {
        usleep(1000000);
        if (g_installer.remove(TILE_ID, nullptr, nullptr) != 0)
            break;
    }
    return error != 0 && tile_is_there() ? error : 0;
}

// Newer firmwares don't have the call for one app any more, only the one that adds
// every app waiting in /user/app.
static int add_tile()
{
    step(g_installer.add ? "adding the tile" : "adding the tile and everything else in /user/app");
    int error = g_installer.add ? g_installer.add(TILE_ID, TILE_PARENT, nullptr) : sceAppInstUtilAppInstallAll(nullptr);
    return (uint32_t)error == kAlreadyThere ? 0 : error;
}

static int do_job(const char* what, const char* link)
{
    const size_t icon_size = (size_t)(tile_icon_end - tile_icon);
    bool adding = strcmp(what, "add") == 0;
    char info[1024];
    int error;

    if (!adding && strcmp(what, "remove") != 0)
        return answer("ploader asked for something unknown.");

    int size = snprintf(info, sizeof(info), "{\"titleId\":\"" TILE_ID "\",\"applicationCategoryType\":65536,"
                                            "\"deeplinkUri\":\"%s\",\"localizedParameters\":{\"defaultLanguage\":\"en-US\","
                                            "\"en-US\":{\"titleName\":\"Plugin Loader\"}}}",
                        link);

    bool same = file_is(TILE_INFO, info, (size_t)size) && file_is(TILE_ICON, tile_icon, icon_size);

    if ((error = start_installer()) != 0)
        return answer("The PS5's installer didn't start (%#x).", (unsigned)error);
    bool there = tile_is_there();
    if (adding && there && same)
        return answer("ok");

    // The home screen keeps the first link of a tile, so a changed one has to go first.
    if ((there || !adding) && (error = remove_tile()) != 0)
        return answer("The PS5 didn't remove it (%#x). You can still delete it on the PS5.", (unsigned)error);
    delete_files();
    if (!adding)
        return answer("ok");

    step("writing the files");
    mkdir(TILE_FOLDER, 0755);
    mkdir(TILE_FOLDER "/sce_sys", 0755);
    if (!put_file(TILE_INFO, info, (size_t)size) || !put_file(TILE_ICON, tile_icon, icon_size))
    {
        error = errno;
        delete_files();
        return answer("Its files could not be written (%s).", strerror(error));
    }

    error = add_tile();
    // The PS5 goes on working for a moment after the call.
    usleep(3000000);

    // The call for every app also fails if a different one is broken.
    if (error != 0 && !tile_is_there())
    {
        delete_files();
        return answer("The PS5 didn't accept it (%#x).", (unsigned)error);
    }
    for (int i = 0; i < 10 && is_listed() == 0; i++)
        usleep(1000000);
    if (is_listed() == 0)
        return answer("The PS5 accepted it but doesn't list it. Restart the PS5 and look in the Media tab.");
    return answer("ok");
}

int main()
{
    char line[512] = {};
    char what[16] = {};
    char link[256] = {};
    FILE* file = fopen(JOB_FILE, "r");

    if (!file)
        return 1;
    int parts = fgets(line, sizeof(line), file) ? sscanf(line, "%63s %15s %255s", g_id, what, link) : 0;
    fclose(file);
    unlink(JOB_FILE);
    unlink(STEPS_FILE);
    if (parts < 2)
        return 1;

    signal(SIGPIPE, SIG_IGN);
    const int crashes[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGSYS};
    for (int number : crashes)
        signal(number, on_crash);

    pthread_t watcher;
    pthread_create(&watcher, nullptr, watch, nullptr);
    return do_job(what, link);
}
