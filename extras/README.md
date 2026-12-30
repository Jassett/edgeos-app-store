# Terminal extras

The installed ARM64 store supports an optional session over SSH or UniFi Debug.
Use the [README hint](../README.md) at **App >**. The store asks before any
download. Play runs locally, without a browser, a listening port or a boot hook.
Press **Q** to return to the store.

| Keys | Action |
| --- | --- |
| ↑ ↓ or W S | Walk |
| ← → | Turn |
| A D | Strafe |
| Space or Z | Fire |
| E | Use a door or switch |
| Tab | Map |
| Esc / Enter | Game menu / Select |
| 1–7 | Select weapon |
| Q | Return to the app list |

Use a UTF-8 terminal with 256 colors and Unicode block characters. Try
120 × 40 cells or larger for detail. The display follows the terminal size,
up to 160 × 60 cells. Key releases are estimated from repeats, so simultaneous
keys may behave differently from a desktop game. No sound. Progress is temporary.

The menu exits before a restricted transient service starts. A single dynamic
user runs the engine in a private network namespace with a 64 MiB memory limit
and 35% of one core. The launcher checks for 384 MiB of available memory.
Sessions end after two minutes without input or 15 minutes in total.

The first session fetches the ARM64 executable from the matching GitHub tag
and the free data archive from the upstream release. The store checks SHA-256
before extraction and again before launch. The two verified files use about
28 MiB under `/data/ucg-fiber/terminal`. They are reused offline, never used
by the DNS or routing services and removed when you delete all store data.
No commercial game data is included or required.

## Reproduce the build

Use Python 3.12+ and Zig 0.14.1 from the checkout root. The first command works
offline. The last two build and exercise the native port using your host C
compiler and the upstream data archive.

```sh
out="$(mktemp -d)"
python3 -B extras/build.py --cache "$out/cache" --out "$out/arm"
cmp "$out/arm/engine" extras/terminal-arm64
python3 -B extras/build.py --cache "$out/cache" --out "$out/host" --host --data
TERMINAL_BUILD_DIR="$out/host" python3 -B -m unittest extras.test_terminal
```

## Source and notices

The standalone engine is distributed under [GNU GPL v2](LICENSE), without
warranty. The store ZIP and source tree include its matching source in
`upstream.tar.xz` (upstream revision below, excluding screenshots), the
[adapter](engine/display.c), the [build script](build.py) and the [launcher](../gateway/open).
The adapter and build script modify display and input handling as of 2026-12-30.
Copyright © id Software, Simon Howard and the contributors identified in the source files.
See also the [musl](LICENSE-musl) and [Zig](LICENSE-Zig) notices.

- [ludocode/doom-cli](https://github.com/ludocode/doom-cli/tree/018e1edf67a093f8ac48e57591eb934e9bc01b26) — terminal port based on doomgeneric. The local adapter adds resizing, incremental updates, key handling, a 20 FPS cap and a return path to the store.
- [Freedoom contributors](https://github.com/freedoom/freedoom/releases/tag/v0.13.0) — Phase 1 game data, levels and artwork. The original `freedoom1.wad` is cached unchanged as `terminal/phase1.wad`. See [license](COPYING.txt), [credits](CREDITS.txt) and [music credits](CREDITS-MUSIC.txt).
