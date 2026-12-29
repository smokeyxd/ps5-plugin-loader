# Plugin Loader Enhanced

Fork of [ploader by Entity6](https://github.com/entity6/ps5-plugin-loader), a PRX/SPRX
injector for PS5, with some fixes and extras I wanted. Since 3.0 it's built on the
original's 2.1.1, so PS5 games are in as well. Runs on 14.40 and 14.42.

**Status:** works on **`CUSAxxxxx`** titles. Tested on my PS5 on 14.42 with GTA V 1.57
(`CUSA00411`) in single player with Zyrow, Synapse 1.9 and Cyprus. **`PPSAxxxxx`** titles
use the original's code as it is, I haven't tried one on 14.42 yet. If that doesn't work for
you, there's [nexHEN](https://github.com/ItsJokerZz/nexHEN).

---

## What's different

- Settings page for your phone on port 9411, and a tile in the PS5's Media tab that opens
  it on the TV.
- Changes in `ploader.toml` count as soon as you save it, and new files in
  `/data/plugins/` get added to it (switched off).
- Lets PS4 games change their own code on 14.xx if your kstuff only allows that for
  PS5 games. Mod menus need this.
- Patches Synapse 1.9 and Cyprus while they load, so they don't crash on 14.xx
  ([more](#menus-that-crash-on-14xx)).
- Unmounts `/data` when the game closes.
- The log says why a plugin didn't load, and with the verbose log on also why the game
  crashed.
- `blocking = true` also works with plugins that have their own crash handler, like Synapse.

## Usage

1. Put your plugins in `/data/plugins/`.
2. Get `ploader.elf` from the
   [releases](https://github.com/smokeyxd/ps5-plugin-loader/releases) and send it to port
   9021. The notification shows the address of the settings page, like
   `http://192.168.1.20:9411`. The first time, it also adds the tile.
3. Open that address on your phone or **Plugin Loader** in the PS5's Media tab, and switch
   your plugin on. You can also edit `/data/plugins/ploader.toml`.
4. Start the game.

Sending `ploader.elf` again replaces the one that is running.

PS4 games (`CUSAxxxxx`) take `.sprx` and `.prx` files, PS5 games (`PPSAxxxxx`) only raw
`.prx` files.

> The settings page has no password, anyone on your network can open it. `web = false`
> turns it off.

## Configuration (`ploader.toml`)

```toml
[loader]
title = "CUSA00411"
delay_s = 50

[[plugin]]
path = "mymenu.prx"
inject = true

[[plugin]]
path = "othermenu.sprx"
inject = false
```

### `[loader]` options

| Option | Default | Description |
| --- | --- | --- |
| `title` | (none) | Title ID for plugins that don't have their own. |
| `expose_data` | `true` | Mount `/data` into the game's sandbox. |
| `timeout_s` | `0` | Stop after this many seconds without a game, `0` = never. |
| `scan_existing` | `true` | Also load into a game that is already running. |
| `add_new` | `true` | Add new files in `/data/plugins/` to the config, switched off. |
| `web`, `web_port` | `true`, `9411` | The settings page. |
| `tile` | `true` | The tile in the Media tab, `false` removes it. |
| `debug_log` | `true` | Write `/data/plugins/ploader.log`. |
| `verbose` | `false` | Also log what the PS5 reports, and trace crashes for two minutes after the load. |
| `unlock_code` | `true` | On 14.00 and up, let PS4 games change their code if kstuff doesn't. Restart the PS5 after turning it off. |
| `console_log` | `false` | Print log lines to the terminal. |

### `[[plugin]]` options

| Option | Default | Description |
| --- | --- | --- |
| `path` | (none) | `.prx`/`.sprx` path (relative names go to `/data/plugins/`). |
| `title` | loader | Title ID (`CUSAxxxxx`) or `*` for all titles. |
| `inject` | `true` | `false` skips the plugin. |
| `delay_s` or `delay_ms` | 1 second | Delay after the game starts, up to an hour. |
| `main_thread` | `true` | Load on the game's main thread, `false` uses a new one. |
| `blocking` | `false` | Hold the game until the plugin has loaded, for plugins that have to hook something right at the start. With this on, `delay_ms` can be under a second. |
| `plugin_load` | `true` | Call the plugin's `plugin_load`. |
| `full_data_access` | `false` | Let the game read and write all of `/data`, not only the folders the plugin mentions. |
| `keep_privileges` | `false` | Keep the game's raised capabilities after the load. |
| `fix_addresses` | `true` | Patch Synapse and Cyprus on 14.xx, `false` leaves them as they are. |

All of these except `path` also work under `[loader]`, for every plugin at once. PS5 games
only use `path`, `title`, `inject`, the delay and `full_data_access`. Configs from the
original and from my older versions still work, `ploader.ini` too.

---

## Troubleshooting

| Problem | Fix |
| --- | --- |
| No notification after sending it | Your firmware is newer than the SDK it was built with, [build it again](#building). |
| The tile opens an error page | ploader isn't running, send `ploader.elf` again. |
| The tile is missing | The settings page says why. ploader doesn't try again by itself: switch **Tile on the PS5** off and on. The same brings it back if you deleted it on the PS5. |
| "The copy that is running is frozen" | Restart the PS5, then send `ploader.elf` again. |
| Game freezes or closes | Try a longer delay, then `main_thread = false`. If it still does, turn on the verbose log, start the game again and use **Copy last run** on the settings page. **Download full log** has all runs, if you want to compare them. |
| Loads but nothing happens | Check that the menu's folder is in `/data` and that the menu is made for your game version. Then try a longer delay, then `full_data_access`. |
| "The game cannot see the file" | Leave `expose_data` on and check the file name. |
| "Not a plugin this game can use" | The file is for another console or isn't signed. |
| "Waiting for the game to read the controller" | That's how plugins get into PS5 games. It should only take a moment once the game is up. |
| "... did not follow" | The plugin is only a starter that loads the real menu from `/data`, and that file didn't get loaded. |

## Menus that crash on 14.xx

A lot of menus expect the game at `0x400000`, because that's where a PS4 always puts it.
The PS5 puts it somewhere else at every start. kstuff turns that off up to 13.60, but not
on 14.xx (as of kstuff-ng 1.06), so those menus crash there no matter how long the delay
is. With the verbose log on, ploader tells you if that's the reason.

Two menus for GTA V 1.57 have a patch. These are compatibility patches: they correct the
game addresses in the menu, plus one swapped instruction in Synapse and a small change to
how Cyprus asks for memory. No login or licence is touched, so you still need your own copy
and key. They only work with these exact versions, any other one gets loaded without them:

| Menu | What ploader does |
| --- | --- |
| Synapse 1.9 (`synapse.sprx`, 881200 bytes) | Loads a copy from `/data/plugins/.ploader` with the addresses corrected for this start. Your own file stays as it is. |
| Cyprus (`CyprusMenu.prx`, 1809119 bytes) | Corrects the addresses in the file that Cyprus downloads at every start, right before it gets loaded, and makes it ask for memory in a way the PS5 allows. You still need your own key, the login isn't touched. A notification tells you when it's ready: open it with R1 + D-Pad Left. |

---

## Technical details

1. **Detect** the running title and wait until the game is up, then for the delay.
2. **Expose `/data`:** mount it into the game's sandbox with `nullfs`.
3. **Inject:** pause the game, point the main thread at a small stub and let go. The stub
   saves every register, calls `sceKernelLoadStartModule` and `plugin_load`, and goes back
   to where the game was. With `main_thread = false` it starts a new thread for that. With
   `blocking = true` ploader stays attached until the load is done.
4. Read the result and give the game its normal privileges back.

PS5 games refuse to be paused. There the original hooks the game's controller calls and maps
the plugin into the game by hand, the next time the game reads the controller.

The tile is added by a second payload inside `ploader.elf`, which ploader hands to the ELF
loader on port 9021. The PS5's installer can freeze the program that uses it, so it never
runs in ploader itself: if something goes wrong there you only miss the tile, plugins still
load. It waits until no game is running and the PS5 has been on for two minutes. Newer
firmwares can only add everything in `/user/app` at once, so an app that is still waiting
there turns up as well.

The code is the original's `src/`, with my fixes in it. What the original doesn't have is in
files of its own: `stub` (loading on the main thread), `settings` (changing the config),
`web` and `tile`, `unlock` (code changes on 14.xx), `menus` and `addresses` (the patches),
and `plugin`, `report`, `watch` and `trace` for the checks and the log.

Files created at runtime:

```text
/data/plugins/ploader.toml  (config, if there is none yet)
/data/plugins/ploader.log   (debug log)
/data/plugins/ploader.lock  (single-instance lock)
/data/plugins/.ploader/     (copies with corrected addresses, and what happened to the tile)
/user/app/PLDR00001/        (the tile)
```

### Building

`make`, requires the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk).

Without a PC: fork this on GitHub, open the Actions tab, pick "build" and "Run workflow".
It uses the newest commit of the SDK, `ploader.elf` is at the bottom of the finished run.

---

## References

* [ploader](https://github.com/entity6/ps5-plugin-loader) by Entity6, the original
* [etaHEN](https://github.com/LightningMods/etaHEN)
* [elfldr](https://github.com/ps5-payload-dev/elfldr)
* [PS5Upload](https://github.com/phantomptr/ps5upload) by phantomptr, where the idea for the
  tile comes from
* [Barlow](https://github.com/jpt/barlow), the font of the settings page (`web/OFL.txt`)

Use at your own risk. For educational and homebrew purposes only.
