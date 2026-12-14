# melonDS test harness (GPL-3.0-or-later)

Everything in this directory is licensed under the **GNU General Public
License, version 3 or (at your option) any later version**, the same license as
melonDS. The full text is in [COPYING](COPYING). This differs from the rest of
the repository (Apache-2.0).

It contains modifications to [melonDS](https://github.com/melonDS-emu/melonDS),
used only to test the patch locally. Nothing here is submitted upstream. The
patch series and helpers are taken unchanged from
[gen4-wpa](https://github.com/adlerjohn/gen4-wpa) (commit `8858243`), which is
why the patches name gen4-wpa as their author.

## Contents

| Path | What |
| --- | --- |
| `upstream.txt` | melonDS repository and the commit the patches apply to |
| `patches/` | `git format-patch` series against that commit |
| `setup.sh` | clones melonDS at the pinned commit and applies the patches |
| `make_test_firmware.py` | derives a firmware image holding only the test network |
| `contact.py` | stitches screenshots into a contact sheet |
| `scripts/check_run.py` | checks a run log: which radio carried the data, WPA handshake results |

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

## Building

```sh
./setup.sh                                   # melonDS-src/ with the patches
cmake -S melonDS-src -B melonDS-src/build -DBUILD_QT_SDL=OFF -DBUILD_HEADLESS=ON \
      -DENABLE_OGLRENDERER=OFF -DENABLE_GDBSTUB=OFF -DENABLE_JIT=OFF \
      -DCMAKE_BUILD_TYPE=Release
cmake --build melonDS-src/build -j
```

## Still to do for Mario Kart DS

The connection-test runner and its input scripts are game-specific and are not
written yet. They need the game running to work out timings and touch points
(see [docs/research/mkds.md](../../docs/research/mkds.md#end-to-end-tests)).
The planned cases are the same as gen4-wpa's: open AP, WPA2-PSK with and without a
stored PMK, wrong passphrase (must fail and send nothing), an open DS
connection 1 in DSi mode, and DS mode (original NTR wireless, patch dormant).

Copyright for the original melonDS code remains with the melonDS team.
