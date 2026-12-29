#include "unlock.hpp"
#include "config.hpp"
#include "util.hpp"

extern "C" intptr_t kernel_get_vmem_entry(pid_t pid, intptr_t addr);

// Kernel offsets, the same on 12.00 and newer.
constexpr intptr_t kProcCalls = 0xa08;
constexpr intptr_t kCallSize = 0x30;
constexpr intptr_t kEntryNext = 0x08;
constexpr intptr_t kEntryStart = 0x20;
constexpr intptr_t kEntryEnd = 0x28;
constexpr intptr_t kEntryMaxProtection = 0x66;
constexpr uint32_t kFirmware14 = 0x14000000;

// Mod menus change the game's code, and sceKernelMprotect only allows that because
// kstuff watches the call. Some kstuff builds for 14.xx watch it for PS5 programs
// only. PS4 games have a call table of their own, so it can be fixed there.
struct CallTable
{
    intptr_t address = 0;
    int32_t count = -1;
    int32_t getppid_args = -1;
    int32_t mprotect_args = -1;
    uint64_t getppid = 0; // kstuff always watches this one
    uint64_t mprotect = 0;
};

static bool read_call_table(pid_t pid, CallTable& out)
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

static int lift_limit(pid_t pid, intptr_t base)
{
    intptr_t entry = base > 0 ? kernel_get_vmem_entry(pid, base) : 0;
    uint64_t previous_end = 0;
    int lifted = 0;

    for (int i = 0; entry && i < 16; i++)
    {
        uint64_t start = 0;
        uint64_t end = 0;
        uint16_t limit = 0;

        if (kernel_copyout(entry + kEntryStart, &start, sizeof(start)) != 0 ||
            kernel_copyout(entry + kEntryEnd, &end, sizeof(end)) != 0 ||
            kernel_copyout(entry + kEntryMaxProtection, &limit, sizeof(limit)) != 0 || start >= end ||
            (previous_end != 0 && start != previous_end))
            break;

        if ((limit & 7) != 0 && (limit & 7) != 7)
        {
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

    if (!read_call_table(pid, game) || !read_call_table(getpid(), own))
    {
        logf("code: the call tables look different here (%d/%d/%d and %d/%d/%d), nothing is changed in them",
             game.count, game.getppid_args, game.mprotect_args, own.count, own.getppid_args, own.mprotect_args);
    }
    else if (game.mprotect == game.getppid)
    {
        logf("code: kstuff lets this game change its own code");
        return;
    }
    else if (own.mprotect == own.getppid && own.getppid == game.getppid)
    {
        // Same value kstuff wrote for PS5 programs, its handler takes both kinds.
        intptr_t entry = game.address + SYS_mprotect * kCallSize + 8;
        if (kernel_copyin(&game.getppid, entry, sizeof(game.getppid)) == 0)
        {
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
