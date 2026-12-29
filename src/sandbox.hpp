#pragma once

#include "common.hpp"

struct Credentials
{
    intptr_t ucred = 0;
    uid_t uid = 0;
    uid_t ruid = 0;
    uid_t svuid = 0;
    gid_t rgid = 0;
    gid_t svgid = 0;
    uint32_t ngroups = 0;
    uint64_t authid = 0;
    uint8_t caps[16] = {};
    uint8_t attrs[32] = {};
    intptr_t rootdir = 0;
    intptr_t jaildir = 0;
};

bool capture_credentials(pid_t pid, Credentials& out, bool quiet = false);
bool credentials_intact(pid_t pid, const Credentials& creds);
bool grant_ucred(pid_t pid);
bool grant_sandbox(pid_t pid);
bool restore_credentials(pid_t pid, const Credentials& creds, bool keep_privileges = false);
bool mount_system_data(pid_t pid, const std::string& title, std::vector<std::string>& mounts);
void unmount_data_mounts(const std::string& title, std::vector<std::string>& mounts, bool& data_mounted);
void repair_target_data(pid_t pid);
void open_plugin_folders(const std::vector<std::string>& data_paths);
void open_all_data();
bool visible_in_game(const std::string& title, pid_t pid, const std::string& path);

struct SystemCreds
{
    Credentials saved;
    bool captured = false;
    bool elevated = false;
    int authid_rc = -1;
    uint64_t authid = 0;
    pid_t pid;

    explicit SystemCreds(pid_t target) : pid(target)
    {
        captured = capture_credentials(pid, saved, true);
        authid = captured ? saved.authid : kernel_get_ucred_authid(pid);
        authid_rc = kernel_set_ucred_authid(pid, kAuthidSystem);
        elevated = authid_rc == 0 && grant_ucred(pid);
    }

    void restore()
    {
        int saved_errno = errno;

        if (captured)
        {
            restore_credentials(pid, saved);
            captured = false;
        }
        else if (authid)
        {
            kernel_set_ucred_authid(pid, authid);
            authid = 0;
        }
        errno = saved_errno;
    }

    ~SystemCreds()
    {
        if (captured || authid)
            restore();
    }
};
