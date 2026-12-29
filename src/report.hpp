#pragma once

#include "target.hpp"

struct GameEnd
{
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

extern GameEnd g_last_end;

GameEnd describe_end(const Target& target);
std::string end_text(const GameEnd& end);
