# Third-party code and credits

## BlocksDS DSWiFi (MIT)

Parts of the ARM7 payload are derived from DSWiFi
(<https://github.com/blocksds/dswifi>), in particular its DSi (Atheros)
driver:

| File in this repository | Derived from |
| --- | --- |
| `arm7/src/sdio.c`, `arm7/src/sdio.h` | `source/arm7/twl/sdio.twl.c`, `sdio.h` |
| `arm7/src/ath.c`, `arm7/src/ath.h` | `source/arm7/twl/card.twl.c`, `ath/htc.twl.c` |
| `arm7/src/wifi.c` (WMI command layouts and sequences) | `source/arm7/twl/ath/wmi.twl.c` |

```
DSWifi is licenced under the MIT open source license.

Copyright (c) 2005-2006 Stephen Stair - sgstair@akkit.org - http://www.akkit.org
Copyright (c) 2006-2018 Dave Murphy (WinterMute)
Copyright (c) 2021 Max Thomas (ShinyQuagsire)
Copyright (c) 2023-2025 Antonio Niño Díaz

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## gen4-wpa (Apache-2.0)

The ARM7 payload, boot stub, patch tools, host tests and melonDS harness are
taken from [gen4-wpa](https://github.com/adlerjohn/gen4-wpa) (commit
`8858243`), the same project's Gen IV Pokémon version, under the same
license.

## Reference material (not copied)

- NitroSDK / NitroWiFi / NitroDWC decompilations (ntrtwl): used to understand
  the WM ARM7 request/callback protocol, structure layouts, how they changed
  between SDK versions, and how DS Download Play sends the running game
  (`libraries/mb/src/mb_fileinfo.c`).
- nds-bootstrap (DS-Homebrew): runtime environment of DS games in DSi mode,
  including its Mario Kart DS special cases.
- TWiLight Menu++ (DS-Homebrew): which games it runs in DSi mode.
- The BPS format specification (`bps_spec.md` in
  [Flips](https://github.com/Alcaro/Flips)): `patch/bps.py` is written from
  it.
- melonDS: DSi Atheros emulation details. A modified copy is used for
  testing only; see `tests/melonds/` (GPL-3.0-or-later).
