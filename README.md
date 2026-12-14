# kart-wpa

WPA/WPA2 Wi-Fi for **Mario Kart DS** running in **DSi mode** on a DSi or
3DS, for example through TWiLight Menu++ with nds-bootstrap's "DSi mode"
option.

> **Status: work in progress, no patch yet.** The ARM7 payload, patch builder,
> host tests and emulator harness come from
> [gen4-wpa](https://github.com/adlerjohn/gen4-wpa), where they pass
> end-to-end tests for six Pokémon games. The Mario Kart DS-specific part
> still has to be done against a dump of the game: locating the hook points in
> its ARM7 binary, checking its older SDK's structures, test scripts and the
> BPS patches. See [docs/research/mkds.md](docs/research/mkds.md) for what has
> been checked and what's left.

## What it will do

The same as gen4-wpa:

- In DSi mode, Mario Kart DS's Nintendo WFC connections go through the
  DSi/3DS Atheros Wi-Fi module and support open, WEP, WPA and WPA2-PSK
  (TKIP/AES).
- The game uses the connections set up in the DSi **System Settings**
  (connections 4-6, shown in the game as connections 1-3), including their
  DNS settings, so a custom DNS for a replacement WFC server keeps working.
- In DS mode (DS/DS Lite, flashcarts, or DSi with "DS mode") the game is
  unchanged.
- Local wireless (multi-card play, DS Download Play) is left to the original
  DS wireless code. That this split holds for Mario Kart DS is item 6 in the
  [checklist](docs/research/mkds.md#must-be-checked-against-the-dump).

Only the ARM7 binary and the ROM header change: a boot stub checks for DSi
mode at start-up and, only then, installs the payload in memory that
nds-bootstrap leaves free (0x027C0000-0x027D7FFF; checked for Mario Kart DS in
the nds-bootstrap sources). How it works in detail:
[gen4-wpa's design notes](https://github.com/adlerjohn/gen4-wpa/blob/main/docs/DESIGN.md).

## Building and testing

Requirements: `arm-none-eabi-gcc`, `python3`, `make`, and a C compiler for
the host tests.

```sh
make -C tests run                                      # host unit tests
```

Once a Mario Kart DS dump is supported (`patch/games.json`, empty for now):

```sh
python3 patch/build.py game.nds --bps-out game.bps     # locate hooks, build, make the patch
python3 patch/check_bps.py game.bps game.nds           # verify a patch
```

The patch is applied to **your own** legally dumped ROM. This repository
contains no game data and no patched ROMs.

## Credits

- ARM7 payload, tools and test harness from
  [gen4-wpa](https://github.com/adlerjohn/gen4-wpa).
- DSi Atheros driver derived from BlocksDS DSWiFi (MIT): Stephen Stair,
  Dave Murphy, Max Thomas, Antonio Niño Díaz. See
  [THIRD_PARTY.md](THIRD_PARTY.md).

## License

Apache-2.0 (see [LICENSE](LICENSE)); the DSWiFi-derived files remain under
MIT as noted in their headers. The melonDS test harness in
[tests/melonds/](tests/melonds/) is GPL-3.0-or-later.
