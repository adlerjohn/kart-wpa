# Mario Kart DS: what carries over from gen4-wpa, and what has to be checked

The approach, payload and tools come from
[gen4-wpa](https://github.com/adlerjohn/gen4-wpa) (commit `8858243`), which
patches six Gen IV Pokémon games and passes end-to-end tests for all of them
in a modified melonDS. Its design and research notes
([DESIGN.md](https://github.com/adlerjohn/gen4-wpa/blob/main/docs/DESIGN.md),
[research/](https://github.com/adlerjohn/gen4-wpa/tree/main/docs/research))
apply here unless this page says otherwise.

Everything below was checked in source code only. No Mario Kart DS binary has
been examined yet.

## Carries over unchanged

### Memory: the payload window is the same

nds-bootstrap (commit `754e9dc`) treats Mario Kart DS like the Pokémon
games in DSi mode:

- For DS games (unit code 0) with SDK 2.8 or later, `patchHiHeapPointer`
  (`retail/bootloaderi/source/arm7/patch_arm9.c`) raises the ARM9 hi heap end
  to **0x027C0000**. Mario Kart DS (November 2005) is newer than SDK 2.8.
- Its only Mario Kart DS special case is that it doesn't install its
  exception handler (`main.arm7.c`, `strncmp(romTid, "AMC", 3)`), because ROM
  hacks may bring their own. That doesn't affect the payload.
- `CACHE_ADDRESS_TABLE_LOCATION` is 0x027D8000, so 0x027C0000-0x027D7FFF
  (96 KB) is still free.
- Two boot-time staging buffers lie inside that window:
  `CARDENGINEI_ARM9_CLUT_BUFFERED_LOCATION` (0x027CE800) and
  `COLOR_LUT_BUFFERED_LOCATION` (0x027D0000). The loader's ARM7 copies them
  to their final places and clears them before it jumps to the game's ARM7
  entry (`main.arm7.c`, both launch paths). The loader's ARM9 reads the first
  one only during its early memory clear (`main.arm9.c`, `ARM9_MEMCLR`
  state). The payload is copied in later, by the boot stub at the game's
  ARM7 entry, so the two don't collide. The current payload ends at about
  0x027C8EDC (36.6 KB including `.bss`) in any case.

### Console-side pieces

- The firmware Wi-Fi slots (DS 1-3, DSi 4-6), the Atheros bring-up, WMI, the
  WPA supplicant and the access point virtualization don't depend on the
  game. The host tests (`make -C tests run`) pass here unchanged.
- **DNS passes through.** The virtual DS pages copy bytes 0x00-0xE5 of the
  source slot, which include the static IP, gateway and both DNS servers
  (`build_vpage` in `arm7/src/apcfg.c`). Nintendo's WFC servers closed in
  2014. A DSi connection 4-6 with a custom primary DNS, the usual way to
  reach a replacement server, keeps that DNS in the game's view.

### WCM still uses `WM_StartScanEx`

NitroWiFi's WCM (`libraries/wcm/src/system.c`, ntrtwl commit `9b762d8`)
supports SDK 3.0 RC2 and later (see its `SDK_VERSION_*` conditional) and
calls `WM_StartScanEx` unconditionally. So the hook point gen4-wpa uses to
recognise a Nintendo WFC session almost certainly exists in Mario Kart DS's
WCM too.

## Must be checked against the dump

Mario Kart DS is built with an SDK roughly two years older than the
NitroSDK 4.2 headers that gen4-wpa's structure offsets come from. Each item
below is a place where that could matter.

| # | Item | gen4-wpa assumption | Why it may differ | How to check |
| --- | --- | --- | --- | --- |
| 1 | SDK and WL versions | 4.x, WL ≥ 1.71 | 2005 release | SDK version in the ARM9 module params; WL version string in the ARM7 |
| 2 | WM request table | 46 entries; entries 21-23 (StartKS, EndKS, GetKeySet) are one shared "not supported" stub | Ids 39-45 (SetWEPKeyEx, SetPSMode, test RX, KickMP*) were added to the enum later; older SDKs may still implement key sharing | Read the table size from `WMSP_RequestThread`'s bounds check (`cmp r0, #N`) rather than the 21-23 pattern; confirm ids 0-38 map to the expected handlers |
| 3 | `WMStatus` offsets (`arm7/src/game.h`) | NitroSDK 4.2 layout | Fields were added over time | Compare with the original `StartConnect`, `StartScanEx`, `Disconnect` and DCF handlers' loads and stores |
| 4 | `WMBssDesc` | WL ≥ 1.71: `otherElementCount` at 0x3E, `gameInfo` at 0x40 | WL < 1.71: `gameInfo` at 0x3E, no `otherElementCount` | WL version (item 1); the payload writes `gameInfoLength` = 0 either way |
| 5 | `WMStartScanExReq`, `WMStartConnectReq` layouts | 4.2 | As above | Original handlers' request loads |
| 6 | **Who calls `WM_StartScanEx`** | Only WCM | Mario Kart DS has multi-card play and DS Download Play. If its own lobby scans with `WM_StartScanEx`, the hook would hijack local scans in DSi mode | Find every ARM9 and overlay caller. If a non-WCM one exists, tell them apart by request contents or patch the WCM call site |
| 7 | `OS_SetAlarm` ABI | Metrowerks passes the 64-bit tick in r1:r2 | Older compiler | Disassemble a call to it |
| 8 | Locator signatures | `WM_sp_init` queue counts 2/4/4/32, alarm pairs, `NVRAM_ExecuteProcess` jump table | Older SDK code shapes | Run `patch/locate_arm7.py`; adjust whichever signature fails, keeping gen4-wpa's six dumps passing too |
| 9 | Free space at the end of the ROM | `patch_rom` writes a full copy of the grown ARM7 (original size plus about 22 KB of stub and payload) into the 0xFF padding after the used area | 32 MB game; the tail may be too short | Header 0x80 vs file size. If short, grow the image and update the capacity byte |
| 10 | WCM reconnect behaviour | `WM_Reset` then `StartConnect` without a new scan | Older NitroWiFi | End-to-end tests |
| 11 | Releases | n/a | AMCE (USA/Australia), AMCP (Europe), AMCJ (Japan), AMCK (Korea), and any revisions | SHA-1 of each dump; group the ones with identical ARM7 binaries |

## Playing online with a server patch

Mario Kart DS online play now goes through community servers. They're reached
either with a custom DNS (this works with DSi connections 4-6, see above) or
with a ROM patch that changes the ARM9's DWC code. This patch changes only the
ARM7 binary, the header and the ROM tail, so the two don't overlap. However, a BPS
patch made against the clean ROM refuses an ARM9-patched ROM, because the
checksum differs. Planned: let `patch/build.py` also accept a ROM whose
**ARM7 binary** matches a known one, so it can be run on an already
server-patched ROM.

## End-to-end tests

The melonDS patch series in `tests/melonds/patches/` is gen4-wpa's,
unchanged. Mario Kart DS needs its own input scripts: boot to the main menu
(creating a save on first boot), then Nintendo WFC, Nintendo WFC Settings,
Connection 1, Test Connection. It also needs a runner that uses them. Both
need the game running to get timings and touch points.
