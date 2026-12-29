#include "report.hpp"
#include "util.hpp"

constexpr long kShortWaitMs = 30000;
constexpr long kSoonMs = 60000;

GameEnd g_last_end;

GameEnd describe_end(const Target& target)
{
    GameEnd end;
    long at = 0;

    for (const auto& entry : target.progress)
    {
        bool went_in = entry.second.state == kLoaded || entry.second.state == kStarted || entry.second.took_game_down;

        if (went_in && entry.second.finished_ms >= at)
        {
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

std::string end_text(const GameEnd& end)
{
    if (end.plugin.empty())
        return end.crash.empty() ? std::string() : "The game crashed: " + end.crash + ".";
    if (!end.uncorrected.empty())
        return format("The game closed %ld s after %s went in: %s.", end.after_s, end.plugin.c_str(),
                      end.uncorrected.c_str());
    if (end.fixed_address && end.corrected)
        return format("The game crashed %ld s after %s went in. ploader missed one of the addresses in it, the log says "
                      "which.",
                      end.after_s, end.plugin.c_str());
    if (end.fixed_address)
        return format("The game crashed %ld s after %s went in. %s expects the game at the address a PS4 gives it, "
                      "but on %s the game gets a new one at every start. A longer wait does not help.",
                      end.after_s,
                      end.plugin.c_str(), end.crashed_in.c_str(), firmware_text().c_str());

    std::string crash = end.crash;
    if (!crash.empty() && !end.crashed_in.empty())
        crash += " in " + end.crashed_in;
    return format("The game %s %ld s after %s went in%s.%s", crash.empty() ? "closed" : "crashed", end.after_s,
                  end.plugin.c_str(), crash.empty() ? "" : (": " + crash).c_str(),
                  end.early && end.wait_may_help ? " Try a longer wait." : "");
}
