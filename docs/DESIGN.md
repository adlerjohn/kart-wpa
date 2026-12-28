# Design: DSi-mode WPA/WPA2 for Mario Kart DS

kart-wpa is gen4-wpa's design applied to Mario Kart DS. The parts that are
the same are summarised here; gen4-wpa's
[DESIGN.md](https://github.com/adlerjohn/gen4-wpa/blob/main/docs/DESIGN.md)
has the full description. What had to change for this game, and why, is in
[research/mkds.md](research/mkds.md).

## Problem

Mario Kart DS is a DS (NTR) title. Its ARM7 binary is the NitroSDK
"ichneumon" component, whose wireless manager (WM/WL) drives only the
original DS Wi-Fi hardware: open and WEP networks only. Nintendo WFC (DWC) on
the ARM9 uses the three DS connection slots in the firmware flash.

DSi and 3DS consoles also have an Atheros module on SDIO, used by DSi
software for WPA/WPA2, with its own connection slots (4-6). When TWiLight
Menu++ / nds-bootstrap runs a DS game in DSi mode, SCFG stays unlocked and
main RAM is 16 MB, so the game's ARM7 can drive that module.

## Approach

Everything happens on the ARM7; the ARM9 networking stack (WCM/DWC) is
unchanged and keeps talking WM.

```
ARM9: DWC -> WCM -> WM API --PXI--> ARM7: WMSP_RequestThread
                                           | request table (patched in DSi mode)
                                           |-- local wireless APIs ---> original WM/WL (DS radio)
                                           `-- infrastructure APIs ---> wm_twl.c -> wifi.c -> ath.c -> sdio.c
                                                                         (worker thread)    (Atheros)
ARM9: DWC reads AP slots --PXI--> ARM7 SPI thread: NVRAM_ExecuteProcess
                                           `-- read/page-write call sites (patched) -> apcfg.c
```

- **WM request hooks** (`arm7/src/wm_twl.c`): `StartScanEx`, `EndScan`,
  `StartConnect`, `Disconnect`, `SetDCFData`, `EndDCF` are served by the
  Atheros backend during a Nintendo WFC session; `Initialize`/`Enable`
  capture the WM buffers; `Reset`/`End`/`PowerOff` end the session. Only
  Nintendo WFC code calls `StartScanEx` (checked in the ARM9, see the
  research notes), so local wireless (multi-card play, DS Download Play)
  keeps the original code.
- **Atheros driver** (`sdio.c`, `ath.c`, `wifi.c`), derived from BlocksDS
  DSWiFi, and a **WPA supplicant** (`eapol.c`, `crypto/`) for WPA/WPA2-PSK
  with TKIP or CCMP.
  See [below](#atheros-driver-on-real-hardware) for what it must not assume
  about the hardware.
- **Access point virtualization** (`apcfg.c`): in DSi mode, DWC's reads of
  slots 1-3 return the configured DSi slots 4-6 first (WPA entries shown as
  open), then configured DS slots; writes only ever reach the WFC user-ID
  bytes of the real flash.

## ROM layout and boot stub

```
0x0000000  header            ARM7 offset/size, used size and CRC changed; entry unchanged
0x0004000  ARM9, overlays, files ...
0x0141600  original ARM7     unchanged (download play sends this one)
           ...
0x1860B9E  cloneboot signature (0x88 bytes), unchanged
0x1860E00  grown ARM7 copy   original ARM7, first word = branch to the stub
           + boot stub + descriptor + payload image
           signature copy    the header's used size points here
           0xFF padding to 32 MB
```

The boot stub (`arm7/stub/stub.S`) runs first, in every mode:

1. It applies the **restore list**: each entry is {address, patched value,
   original value}, written only if the address still holds the patched
   value. This puts back the entry instruction it was branched from and the
   ARM7 fields, used size and CRC in the loader's RAM copy of the header.
   DS Download Play reads that copy (`MB_ReadSegment`), so it sends the
   original, signed program.
2. Only in DSi mode (SCFG_EXT7 bit 31 set and 0x027C0000 not mirroring
   0x023C0000) does it copy the payload to 0x027C0000, clear its `.bss` and
   apply the **patch list** (WM request-table entries and NVRAM call sites in
   the not yet relocated ARM7 image).
3. It jumps to the original entry. In DS mode the game runs unmodified.

Keeping the header's entry point means nds-bootstrap's soft reset (which
reloads the saved ARM7 image and jumps to the header's entry) runs the stub
again.

0x027C0000-0x027D7FFF is free in nds-bootstrap's DSi-mode layout for DS
games; the payload uses about 40 KB of it.

## Atheros driver on real hardware

melonDS completes every SDIO command at once, never reports the controller as
busy and always raises "data end". A perfectly healthy console need not. The
first version of the driver relied on that behaviour: otherwise it waited up to
several seconds for each command, repeated failing ones thousands of times, and
did all of that with ARM7 interrupts masked.

This is the likely cause of the freeze reported on consoles ([issue 4](https://github.com/adlerjohn/kart-wpa/issues/4):
the loading animation keeps moving, the sound hangs). melonDS shows the same
freeze once its SDIO controller is changed to behave less ideally. What exactly
a console does differently has not been measured. The driver now follows these
rules:

- **Interrupts stay enabled.** The game's sound thread and PXI handlers and
  nds-bootstrap's card engine need them. They are masked only around registers
  shared with other code (SCFG, GPIO, RTC, I2C) and for the two writes that
  disable and re-enable the card function. Only the worker thread touches the
  SDIO controller, so it needs no other lock.
- **Callbacks to the ARM9 are never made with interrupts masked.**
  `WMSP_GetBuffer4Callback2Wm9` waits until the ARM9 has released the buffer.
  If the ARM9 is itself waiting for an ARM7 interrupt handler, both stop.
- **Registers are read byte by byte** (CMD52), as DSWiFi does, not with 4-byte
  CMD53 transfers.
- **Block transfers** write `SDIO_STOP` first, and once all data has moved they
  wait only briefly for a missing "data end" or a lingering "busy".
- **Every wait is bounded** (about 0.1 s per command), a stuck controller is
  reset, and after 8 failures in a row the driver gives up. If that happens
  while starting, the game's own DS wireless code takes over for the rest of
  the session; if it happens while connected, the game is told that the
  connection was lost.
- **The DS radio gets 5 ms to restart** when the module is switched back. On
  DWM-W024 modules it has no clock in DSi mode, and the game's wireless
  library has wait loops without a timeout.

`tests/test_sdio.c` runs the driver against a simulated controller and module
that differ from melonDS in one way at a time. Some cases are plausible on a
healthy console (no "data end", a lingering "busy", short CMD53 reads that do
not complete); others are stress tests, such as a controller that hangs at each
command of the start sequence in turn.

### Diagnosing a failure on a console

The payload starts with a small status block at 0x027C0000. After a failed
connection attempt, open nds-bootstrap's in-game menu, choose the RAM viewer,
press SELECT until the top right corner says ARM7, press Y and go to
`027C0000`. Values are little-endian.

| Offset | Meaning |
| --- | --- |
| +00 | `KWPA`. Anything else: the payload was not loaded (DS mode?) |
| +04 | Layout version, 1 |
| +05 | Stage reached: 0 not used yet, 1 SDIO card, 2 boot loader, 3 firmware start, 4 handshake, 5 ready |
| +06 | Result of the last start: 0 success, FF (-1) no SDIO card, FE (-2) no boot loader, FC (-4) firmware did not start, FB (-5) no handshake |
| +07 | Number of starts |
| +08 | Chip ID |
| +0C | 1 if the firmware was running before the driver restarted it |
| +10 | Failed SDIO commands (one or two are normal: the first ones probe the card) |
| +14 | Of those, how many the controller never finished |
| +18 | Last failed command: command word, IRQ_STAT0, IRQ_STAT1 (16 bits each) |
| +20 | Its argument |

## Per-SDK structures

The WM request table size and the `WMStatus` field offsets differ between
NitroSDK 3.0 (Mario Kart DS) and 4.x (the Pokémon games). `patch/locate_arm7.py`
reads the table size from `WMSP_RequestThread`'s bounds check and identifies
the `WMStatus` layout from `WMSP_StartScanEx`'s own accesses; `game.h` has
both offset sets, and the build refuses a binary that matches neither.

## Building the patch

`patch/build.py` identifies the dump by SHA-1, locates the hooks, builds the
payload for those addresses, lays out the ROM as above, checks that the
download-play image equals the clean ROM's, and writes the patched ROM and/or
a BPS patch. The BPS writer (`patch/bps.py`) is built in: the builder tells it
which ranges are copies of the original ARM7 and signature, so the patch
carries only the kart-wpa code and header fields.

## Verification status

| What | How |
| --- | --- |
| Crypto primitives | Known-answer tests (FIPS, RFC 2202, IEEE 802.11i, RFC 3394, RFC 6229), plus SHA-1 padding boundaries and PBKDF2 key lengths 63, 64 and 100 against Python's `hashlib` |
| EAPOL supplicant | Simulated authenticator: 5 cipher/protocol combinations, forged/replayed frames, rekey |
| Atheros driver, hardware unlike melonDS | Simulated SDIO controller and module (`tests/test_sdio.c`): missing "data end", controller stuck busy, hanging commands, no card, no firmware. Checks that the driver copes or gives up, and how long interrupts are masked |
| AP virtualization | Simulated 128 KB DSi flash, including DWC-style read-modify-write/verify |
| ARM7 payload | Builds with `-Werror` for the USA dump; `apcfg.c` also with `-Wstack-usage=256` (SPI thread stack) |
| ARM7 structures | Every `WMStatus` offset, request and callback layout the payload uses, read from the game's own handlers |
| Download play | Build-time check that the patched ROM sends the same program as the clean ROM; RAM header checked after boot in the emulator (DS and DSi mode). A two-console download has not been run |
| End to end (emulator) | Modified melonDS, USA dump: Test Connection succeeds against an open AP, a WPA2-PSK AP (PMK stored, and passphrase only) and an open DS connection 1; a wrong passphrase fails with error 51300 and sends no data; Nintendo WFC Match (the game's online code) reaches DHCP/DNS/TCP through a WPA2-PSK AP; DS mode uses the original NTR wireless code for both |
| BPS patch | `patch/check_bps.py`: reproduces the tested ROM; no literal 32-byte window of the patch occurs in the clean ROM |
| Real hardware | Not confirmed yet. The first version froze ([issue 4](https://github.com/adlerjohn/kart-wpa/issues/4)); the reworked driver has not been run on a console |
| Game with an SDIO controller that behaves less ideally (emulator) | melonDS with its SDIO controller changed (local change, not in `tests/melonds/`), running Test Connection. 4-byte CMD53 never completing, missing "data end" and lingering "busy": connects. Controller hanging from the first or 60th command: falls back to the DS wireless code. The ARM7 never went more than 4 ms without an interrupt; with the first version of the driver it went 8 seconds and more, with the screen still moving |

The emulator boots the game directly in DSi mode with nds-bootstrap's memory
layout rather than running nds-bootstrap itself, and its access point checks
WPA key management but does not encrypt frames.
