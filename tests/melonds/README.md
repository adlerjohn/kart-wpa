# melonDS test harness (GPL-3.0-or-later)

Everything in this directory is licensed under the **GNU General Public
License, version 3 or (at your option) any later version**, the same license as
melonDS. The full text is in [COPYING](COPYING). This differs from the rest of
the repository (Apache-2.0).

It contains modifications to [melonDS](https://github.com/melonDS-emu/melonDS),
used only to test the patch locally. Nothing here is submitted upstream. The
melonDS patch series is taken unchanged from
[gen4-wpa](https://github.com/adlerjohn/gen4-wpa) (commit `8858243`), which is
why the patches name gen4-wpa as their author.

## Contents

| Path | What |
| --- | --- |
| `upstream.txt` | melonDS repository and the commit the patches apply to |
| `patches/` | `git format-patch` series against that commit |
| `setup.sh` | clones melonDS at the pinned commit and applies the patches |
| `run_wfc_tests.sh` | end-to-end connection tests (see below) |
| `make_test_firmware.py` | derives a firmware image holding only the test network |
| `contact.py` | stitches screenshots into a contact sheet |
| `scripts/wfc_test_mkds.txt` | input script: Nintendo WFC Settings → Connection 1 → Test Connection |
| `scripts/wfc_match_mkds.txt` | input script: Nintendo WFC Match (the game's own online code) |
| `scripts/check_run.py` | checks a run log: which radio carried the data, WPA handshake results |
| `scripts/check_header.py` | checks that the ROM header copy in RAM is the clean ROM's (download play) |

## The patches

1. **NTR game in DSi mode** (`MELONDS_NTR_DSI_MODE`, or `--ntr-dsi` in the
   headless runner): direct boot with SCFG unlocked and 16 MB of linear main
   RAM, as nds-bootstrap sets up for DS games in DSi mode.
2. **Headless runner** (`BUILD_HEADLESS`): `melonds-headless` runs a
   frame-stamped script (input, pixel conditions, screenshots, savestates,
   memory peek/poke, OS thread lists) and serves a fake network (ARP, DHCP,
   DNS, ICMP, HTTP) so the Nintendo WFC connection test completes offline.
3. **Debug traces**: `MELONDS_TRACE_PXI=<tag>` and `MELONDS_TRACE_AUXSPI=1`.
4. **WPA2-PSK access point** (`MELONDS_AP_WPA2=<passphrase>`): melonAP
   advertises WPA2-PSK/CCMP and the emulated Atheros firmware acts as the
   4-way handshake authenticator. It checks the message 2/4 MICs, that
   message 2 carries the RSN IE of the association request, and that the keys
   the guest installs are the derived TK and the GTK it sent; data is dropped
   until both are installed. Frames are not encrypted on the emulated air. It
   also logs which radio (DSi Atheros or NTR) carried the first data frame.

## Running the tests

```sh
./setup.sh                                   # melonDS-src/ with the patches
cmake -S melonDS-src -B melonDS-src/build -DBUILD_QT_SDL=OFF -DBUILD_HEADLESS=ON \
      -DENABLE_OGLRENDERER=OFF -DENABLE_GDBSTUB=OFF -DENABLE_JIT=OFF \
      -DCMAKE_BUILD_TYPE=Release
cmake --build melonDS-src/build -j
./run_wfc_tests.sh game.nds bios9i.bin bios7i.bin dsi_firmware.bin
```

Inputs are your own dumps: a clean Mario Kart DS (USA) ROM
(`patch/games.json`) and the DSi ARM9i/ARM7i BIOS and firmware. The patched
ROM, the saves and the derived firmware images are created in a temporary
directory that is removed when the script exits. `make_test_firmware.py`
rewrites all six Wi-Fi slots, so your own network names and passwords are
never used.

Every case boots the patched ROM with no save: the game creates one and asks
three first-run questions (nickname, show it in races, custom emblem), which
the scripts answer. All eight run in parallel and take well under a minute
in total:

| Case | Script | Access point | Expected |
| --- | --- | --- | --- |
| `open` | Test Connection | open | success over the DSi Atheros path |
| `wpa2` | Test Connection | WPA2-PSK, PMK stored | handshake and keys verified, success |
| `wpa2_nopmk` | Test Connection | WPA2-PSK, passphrase only | the payload derives the PMK, success |
| `badpsk` | Test Connection | WPA2-PSK, other passphrase | MIC failure, error 51300, no data on either radio |
| `ds_slot_dsi` | Test Connection | open, in DS connection 1 (no DSi connections) | success over the DSi Atheros path |
| `ds_mode` | Test Connection | open, in DS connection 1, game in DS mode | success over the original NTR wireless code |
| `match_wpa2` | WFC Match | WPA2-PSK | handshake verified; DHCP, DNS and TCP over the DSi Atheros path |
| `match_ds` | WFC Match | open, in DS connection 1, game in DS mode | network traffic over the original NTR wireless code |

Each case also reads the loader's ROM header copy at frame 300 and checks it
against the clean ROM (`check_header.py`), in DS and DSi mode.

WFC Match cannot log in: Nintendo's servers are gone and the fake network
only answers plain HTTP. The case checks that the game's own online code
reaches the network through the expected radio.

Copyright for the original melonDS code remains with the melonDS team.
