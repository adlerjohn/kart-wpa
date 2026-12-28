# kart-wpa

WPA/WPA2 Wi-Fi for **Mario Kart DS** running in **DSi mode** on a DSi or
3DS, for example through TWiLight Menu++ with nds-bootstrap's "DSi mode"
option. Built on [gen4-wpa](https://github.com/adlerjohn/gen4-wpa), the same
patch for the Gen IV Pokémon games.

> Status: the USA release passes end-to-end tests in a modified melonDS (open
> and WPA2-PSK connections, wrong passphrase, Nintendo WFC Match, DS mode).
> **Not yet confirmed on real hardware.** The first version froze on
> consoles ([issue 4](https://github.com/adlerjohn/kart-wpa/issues/4)); the
> driver has since been reworked, but not yet tried on one.

## What it does

- In DSi mode, Mario Kart DS's Nintendo WFC connections go through the
  DSi/3DS Atheros Wi-Fi module and support open, WEP, WPA and WPA2-PSK
  (TKIP/AES).
- The game uses the connections set up in the DSi **System Settings**
  (connections 4-6, plus 1-3), including their DNS settings.
- In DS mode (DS/DS Lite, flashcarts, or DSi with "DS mode") the game is
  unchanged.
- Local wireless (multi-card play and single-card DS Download Play) is left
  to the original DS wireless code, and download play still sends the
  original, signed game to the other consoles.

How it works: [docs/DESIGN.md](docs/DESIGN.md). What was different about
Mario Kart DS compared with the Pokémon games (older SDK, download play,
a stack overflow, slow key derivation) and all addresses:
[docs/research/mkds.md](docs/research/mkds.md).

## Targets

| Game | Code | Patch | Emulator tests |
| --- | --- | --- | --- |
| Mario Kart DS (USA) | AMCE | [AMCE.bps](patches/AMCE.bps) | pass |

Checksums are in [patches/README.md](patches/README.md). Other releases
(Europe AMCP, Japan AMCJ, Korea AMCK) need their dump's entry in
`patch/games.json` and a test run.

## Quick guide

1. **Patch your own dump.** Apply [AMCE.bps](patches/AMCE.bps) with any BPS
   patcher, for example [Rom Patcher JS](https://www.marcrobledo.com/RomPatcher.js/)
   in a browser or Flips:

   ```sh
   flips --apply AMCE.bps "Mario Kart DS (USA).nds" "Mario Kart DS (WPA).nds"
   ```

   The patcher checks the checksum and refuses a different dump.
2. **Set up the network on the DSi.** System Settings, Internet, Connection
   Settings, Advanced Setup, then one of **Connection 4, 5 or 6**: choose
   the access point, set the security (WPA/WPA2, AES or TKIP) and the
   passphrase, save, and let the console run its connection test. To play
   online on a replacement server, also set its **primary DNS** here.
3. **Run the game in DSi mode.** Put the patched ROM on the SD card, and in
   TWiLight Menu++ set the game's per-game setting "Run in" to **DSi mode**.
4. **Connect in the game.** NINTENDO WFC, then NINTENDO WFC SETTINGS, then
   Nintendo Wi-Fi Connection Settings. Your DSi connection is listed as
   Connection 1 (or 2, 3) with status Ready. Test Connection should succeed;
   NINTENDO WFC MATCH uses the same connection.

## Screenshots

From the end-to-end tests in melonDS (emulated WPA2-PSK access point named
"melonAP", set up as DSi connection 4):

<table>
<tr>
<td align="center" width="33%"><img src="docs/images/wfc-connection-list.png" alt="Connection list" width="240"><br>DSi connection 4 listed as Connection 1</td>
<td align="center" width="33%"><img src="docs/images/wfc-connection-1.png" alt="Connection 1 settings" width="240"><br>Its settings as the game sees them</td>
<td align="center" width="33%"><img src="docs/images/wfc-testing.png" alt="Testing connection" width="240"><br>Test Connection running</td>
</tr>
<tr>
<td align="center"><img src="docs/images/wfc-wpa2-success.png" alt="Connection successful" width="240"><br>WPA2 handshake done, test passed</td>
<td align="center"><img src="docs/images/wfc-wrong-passphrase.png" alt="Error 51300" width="240"><br>Wrong passphrase: error 51300, nothing sent</td>
<td align="center"><img src="docs/images/wfc-match-connecting.png" alt="Connecting to Nintendo WFC" width="240"><br>Nintendo WFC Match connecting over WPA2</td>
</tr>
</table>

## Limitations

**DSi connections 4-6**

- They can only be set up and changed in the DSi **System Settings**. The
  game cannot show more than three connections, so in DSi mode its Nintendo
  WFC Settings lists the configured DSi connections 4-6 first and then fills
  any remaining places with configured connections 1-3. With all three of
  4-6 set up, connections 1-3 cannot be used in DSi mode.
- That list is a view. Changes made in the game's Nintendo WFC Settings
  (editing, "Erase Settings", new connections) apply until the game is
  restarted and are never written to the console's settings. Only the WFC
  user ID (friend codes) is saved, as usual.
- A WPA/WPA2 connection appears in the game as an open network (empty WEP
  key); the real security settings are used when connecting.
- If no DSi connection 4-6 is set up, the game's connections 1-3 behave as in
  the original game.

**Online play**

- Nintendo's servers closed in 2014. Mario Kart DS online play needs a
  replacement server, reached through the DNS setting above (this patch
  passes DNS through) or through a server patch of the ROM. A server patch
  changes the ARM9, so `AMCE.bps` (made for the clean dump) refuses a ROM
  that already has one. Either apply `AMCE.bps` first, if the server patcher
  accepts an already-modified ROM, or run `patch/build.py` on the
  server-patched ROM: it accepts any ROM whose ARM7 binary is the known one,
  with a warning (see [Building](#building)).
- In the tests, Nintendo WFC Match gets as far as DHCP, DNS and opening TCP
  connections; logging in to a real server has not been tested.

**Other**

- **Not yet confirmed on real hardware.** The project's own testing so far is
  in a modified melonDS and on simulated hardware; see
  [Verification](docs/DESIGN.md#verification-status). If it fails on your
  console, please report the
  [driver status bytes](docs/DESIGN.md#diagnosing-a-failure-on-a-console).
- Single-card download play to another console has been checked by
  comparing what would be sent with the clean ROM, not by a two-console run.
- WPA/WPA2 **Personal** (PSK) only, as on the DSi itself. WPA2-AES is tested
  end to end in the emulator; WPA/TKIP is covered by host tests only.
- If System Settings stored the passphrase without the precomputed key, the
  first connection takes about 12.5 extra seconds while the game derives it
  (once per session; measured in melonDS).
- USA release only so far.
- TWiLight Menu++ can use Mario Kart DS as a "donor" ROM for other games on
  DS/DS Lite flashcarts. Use a clean dump for that, not the patched one.
- On a 3DS, whether DSi-mode software sees the network as a connection 4-6
  has not been checked.

## Building

Requirements: `arm-none-eabi-gcc`, `python3`, `make`, and a C compiler for
the host tests.

```sh
make -C tests run                                      # host unit tests
python3 patch/build.py game.nds --bps-out game.bps     # locate hooks, build, make the patch
python3 patch/check_bps.py game.bps game.nds           # verify a patch
```

`patch/build.py` identifies the dump by SHA-1 (`patch/games.json`), locates
the hook points in its ARM7 binary, builds the payload, lays out the ROM so
download play keeps working, and writes a BPS delta patch (no external tools
needed). End-to-end emulator tests are in [tests/melonds/](tests/melonds/).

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
