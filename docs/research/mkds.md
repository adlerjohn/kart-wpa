# Mario Kart DS: findings

What was learned porting [gen4-wpa](https://github.com/adlerjohn/gen4-wpa)
(commit `8858243`) to Mario Kart DS. Everything here was checked against the
USA dump (`AMCE`, rev 0, SHA-1 `691e00d9a5dd80b04f80cc7559503e8b06848785`),
in the game binaries and, where noted, in the modified melonDS. gen4-wpa's
[research notes](https://github.com/adlerjohn/gen4-wpa/tree/main/docs/research)
cover the parts that did not change (firmware Wi-Fi slots, Atheros bring-up,
WMI, EAPOL framing, emulator setup).

## Identity

| | |
| --- | --- |
| ARM9 SDK (module params) | `0x030028A0`: NitroSDK 3.0, relstep 10400 |
| Wi-Fi libraries (ARM9 strings) | NitroWiFi 1.0 (2005-10-06), DWC 2005-10-07 |
| ARM7 binary | ROM 0x141600, 0x289A4 bytes, SHA-1 `b3e6fb69546d9d3b3b5cb13c3b0b66f982aba42b`, loads and starts at 0x02380000 |
| ARM7 autoload | MAIN 0x027E0000 (0xDC), WRAM 0x037F8000 (0xF66C + 0x4044 bss), EXT 0x06000000 (0x19088 + 0x157C bss): the same "ichneumon" layout as the Pokémon games |
| ROM | 32 MB, used 0x1860B9E, followed by a 0x88-byte **cloneboot signature** |
| ARM9 | static image BLZ-compressed; four overlays, all compressed: 0 = Nintendo WFC online mode, 1 = menus, 2 = tiny, 3 = DWC's Nintendo WFC Settings utility |

## What differs from the Pokémon games, and what the port does about it

### 1. Cloneboot (DS Download Play sends the game itself)

Mario Kart DS's single-card multiplayer sends its own header, ARM9 and ARM7
to the other consoles, signed by the 0x88-byte block after the used ROM area
(magic `ac 01 00`, i.e. 0x00016361). Its `MB_ReadSegment` (Thumb, at
0x02008570 in the ARM9) takes the header from the loader's copy in RAM
(`HW_ROM_HEADER_BUF`, 0x027FFE00, 0x160 bytes), reads the signature at the
header's used-size field (0x80) and the ARM7 at the header's ARM7 offset and
size (0x30, 0x3C). The children check the signature.

gen4-wpa's layout (header points at a grown ARM7 copy in the ROM tail, used
size moved to its end) would have sent a modified ARM7 and no signature,
breaking single-card play in every mode, and would have overwritten the
signature itself. The port instead:

- leaves the original ARM7 and the signature where they are, puts the grown
  ARM7 copy after the signature and a copy of the signature after that; the
  header's used size points at that copy, so nds-bootstrap (which looks for
  the signature at 0x80) still treats the game as cloneboot and ROM trimmers
  keep everything;
- keeps the header's ARM7 entry point. The copy's first instruction branches
  to the boot stub, which restores it. A same-SRL soft reset in nds-bootstrap
  reloads the saved ARM7 and jumps to the header's entry, so the stub runs
  again and the payload survives resets;
- has the stub, in every mode, put the original ARM7 offset, size, used size
  and header CRC back into the RAM header copy (each only if it still holds
  the patched value). Download play then sends exactly the clean program.

`patch/build.py` emulates `MB_ReadSegment` on the clean and on the patched ROM
(with the stub's restores applied) and refuses to build if the two images
differ. The emulator tests read the RAM header after boot, in DS and DSi
mode, and compare it with the clean ROM. A two-console download has not been
run (the test runner drives one console).

### 2. NitroSDK 3.0 WM

| | Pokémon (SDK 4.x) | Mario Kart DS (SDK 3.0) |
| --- | --- | --- |
| WM request table | 46 entries | **44** (`cmp r9, #44` in `WMSP_RequestThread`); ids 0-38 unchanged, entries 21-23 are still one "not supported" stub |
| `WMStatus` | 4.2 layout | **4 bytes shorter** between `mp_readyBitmap` (0x86) and the DCF fields |
| `WMSP_GetSystemWork` | inlined | called out of line (`ldr r0, =work; bx lr` at 0x06000680) |
| WM alarm objects | static variables | inside the system work area (`add r0, rN, #K` before the call) |
| `WMBssDesc` | WL ≥ 1.71 | same (StartConnect reads `gameInfo` at 0x40) |
| Request and callback layouts | | same (StartScanEx, StartConnect, Disconnect, SetDCFData, StartDCF, DCF indication) |

`WMStatus` offsets the payload uses, read from the original handlers
(StartScanEx, StartConnect, Disconnect, StartDCF, SetDCFData, EndDCF,
SetWEPKey(Ex), Reset and the DCF receive indication):

| Field | 4.x | 3.0 |
| --- | --- | --- |
| `state`, `mp_flag`, `dcf_flag`, `ks_flag`, `VSyncFlag` | 0x00, 0x0C, 0x10, 0x14, 0x1C | same |
| `mp_readyBitmap` | 0x86 | 0x86 |
| `dcf_destAdr` | 0xA2 | 0x9E |
| `dcf_recvBufSel`, `dcf_recvBuf`, `dcf_recvBufSize` | 0xAE, 0xB0, 0xB8 | 0xAA, 0xAC, 0xB4 |
| `curr_tgid`, `linkLevel`, `beaconIndicateFlag`, `wepKeyId` | 0xBA, 0xBC, 0xC2, 0xC4 | 0xB6, 0xB8, 0xBE, 0xC0 |
| `MacAddress`, `mode` | 0xE0, 0xE6 | 0xDC, 0xE2 |
| `child_bitmap`, `pInfoBuf`, `aid`, `parentMacAddress` | 0x182, 0x184, 0x188, 0x18A | 0x17E, 0x180, 0x184, 0x186 |
| `scan_channel`, `wepMode`, `wep_flag`, `wepKey` | 0x190, 0x196, 0x198, 0x19C | 0x18C, 0x192, 0x194, 0x198 |
| `enableChannel` | 0x1F4 | 0x1F0 |

`mp_parentSize`/`mp_childSize` (0x30/0x32) only feed callback fields that the
SDK 3.0 `CONNECTED` callback does not have (it carries apiid, errcode, state
and aid only); writing them is harmless.

The locator now reads the table size from the request thread, tells the two
`WMStatus` layouts apart by where `WMSP_StartScanEx` stores `pInfoBuf` and
reads `enableChannel` (0x180/0x1F0 vs 0x184/0x1F4), skips getter calls when it
takes "the first call" of a function, and finds the alarm API by the object
passed to it when the gen4 pattern is absent. The payload selects its
offsets from `G_WMSTATUS_LAYOUT`.

### 3. The SPI thread's stack is 512 bytes

The NVRAM hooks run on the game's SPI thread (created at 0x038016F4 with a
512-byte stack). gen4-wpa's `apcfg_load`, which runs on the first read, kept
about 2.2 KB of slot buffers on the stack. In Mario Kart DS this overflow
killed the ARM7 at boot in DSi mode (a white screen). The buffers are now
static (`apcfg_load` uses 56 bytes of stack), and `arm7/Makefile` builds
`apcfg.c` with `-Wstack-usage=256`, so the build fails if large buffers come
back (the old version reports "stack usage is 2256 bytes"). NitroSDK 4.2 also
gives the SPI thread 512 bytes (`SPI_THREAD_STACK_SIZE`), so gen4-wpa had the
same overflow without a visible crash; it is fixed there too
([adlerjohn/gen4-wpa#3](https://github.com/adlerjohn/gen4-wpa/pull/3)).

### 4. Who calls `WM_StartScanEx`

As in the Pokémon games, only Nintendo WFC code does. `WM_StartScanEx`
(0x021438F0, recognised by `WMi_CheckStateEx(3, IDLE, CLASS1, SCAN)` and
apiid 38) is called from two Thumb sites in overlay 0 (online mode, which also
holds WCM's hotspot list `Wayport`/`FREESPOT`/`NINTENDOWFC`) and two in
overlay 3 (the settings utility). Multi-card play and download play use
`WM_StartScan` (0x02143A78, apiid 10), called only from the static ARM9. So
hooking `StartScanEx` still separates Nintendo WFC from local wireless.

### 5. PBKDF2 was slow

When System Settings saved only the passphrase, the payload derives the PMK
(PBKDF2-HMAC-SHA1, 4096 iterations). With gen4-wpa's HMAC-SHA1, Test
Connection associated 57-62 s after the tap (measured at 300-frame
resolution). The port computes the HMAC pad states once (two SHA-1
compressions per iteration instead of four), uses a straighter SHA-1 round
loop and builds the hash code with `-O2`, and keeps the derived PMK for the
session so WCM's retries do not pay again.

Measured in melonDS (Test Connection, WPA2-PSK, 10-frame resolution, a
repeat run identical to the frame):

| Saved in System Settings | Associated | Connection test request |
| --- | --- | --- |
| Passphrase and PMK | 210 frames, 3.5 s | 310 frames, 5.2 s |
| Passphrase only | 960 frames, 16.0 s | 1060 frames, 17.7 s |

So the derivation costs about 12.5 s (750 frames), once per session.
gen4-wpa measured 12.7 s for the same code in Pokémon Platinum. Real
hardware may differ somewhat: the emulator approximates the ARM7's
main-RAM wait states.

## Located symbols (USA)

| Symbol | Address |
| --- | --- |
| WM request table | `0x060189A0` (44 entries) |
| NVRAM_ExecuteProcess | `0x0380405C` |
| NVRAM_PageErase | `0x03804764` |
| NVRAM_PageProgram | `0x03804828` |
| NVRAM_PageWrite | `0x03804954` |
| NVRAM_ReadDataBytes | `0x03804BBC` |
| NVRAM call sites READ, FAST_READ, PAGE_WRITE, PAGE_PROGRAM, PAGE_ERASE | `0x03804150`, `0x03804190`, `0x038041D8`, `0x03804220`, `0x03804258` |
| OS_CancelAlarm | `0x037FA564` |
| OS_CreateAlarm | `0x037FA814` |
| OS_CreateThread | `0x037F92D0` |
| OS_GetTick | `0x037FA278` |
| OS_InitMessageQueue | `0x037F98E8` |
| OS_InitMutex | `0x037F9A98` |
| OS_ReceiveMessage | `0x037F97B4` |
| OS_SendMessage | `0x037F9854` |
| OS_SetAlarm (tick in r1:r2, as in the Pokémon builds) | `0x037FA670` |
| OS_WakeupThreadDirect | `0x037F9054` |
| WMSP_GetBuffer4Callback2Wm9 | `0x03807424` |
| WMSP_ReturnResult2Wm9 | `0x038074CC` |

## Running in DSi mode

- nds-bootstrap (commit `754e9dc`) treats Mario Kart DS like the Pokémon
  games: the ARM9 hi heap end goes to 0x027C0000 (`patchHiHeapPointer`, SDK
  ≥ 2.8), its cache tables start at 0x027D8000, and its only Mario Kart DS
  special case skips its exception handler. Two boot-time staging buffers in
  the window (0x027CE800, 0x027D0000) are consumed and cleared before the
  game's ARM7 starts. The payload ends at about 0x027C9D24.
- TWiLight Menu++ (commit `f40a056d`) does not force the game into DS mode.
  It uses Mario Kart DS as an SDK 3 "donor" ROM for other games on DS/DS Lite
  flashcarts; point that setting at a clean dump, not the patched one.

## Emulator tests

`tests/melonds/run_wfc_tests.sh` boots the patched ROM with no save. The game
asks three first-run questions (nickname, show it in races, custom emblem),
then the scripts go to NINTENDO WFC and either NINTENDO WFC SETTINGS →
Nintendo Wi-Fi Connection Settings → Connection 1 → Test Connection, or
NINTENDO WFC MATCH → NEXT → YES (save the configuration and connect). The
settings utility is an early DWC: its touch points match the Pokémon games'.
WFC Match cannot log in (Nintendo's servers are gone and the fake network
does not speak their HTTPS); the test checks that DHCP, DNS and TCP happen
over the expected radio.
