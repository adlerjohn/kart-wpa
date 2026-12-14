#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# End-to-end test of the kart-wpa patch in the modified melonDS:
#
#   run_wfc_tests.sh ROM BIOS9I BIOS7I DSI_FIRMWARE
#
# ROM is a clean, legally dumped supported game (Mario Kart DS, USA; see
# patch/games.json). The patched ROM, the saves and the derived firmware
# images live in a temporary directory that is deleted on exit; nothing
# derived from the inputs is kept.
#
# Every case boots the patched ROM with no save (the game creates one and asks
# its first-run questions), checks that the loader's ROM header copy in RAM
# holds the clean ROM's values (DS Download Play sends the original program),
# and then either runs Nintendo WFC Settings -> Connection 1 -> Test
# Connection, or Nintendo WFC Match (the game's own online code), against an
# open AP, a WPA2-PSK AP (with and without a stored PMK) and a WPA2-PSK AP
# whose passphrase differs; plus an open DS connection 1 in DSi mode (Atheros
# path) and in DS mode (original NTR wireless, patch dormant).
#
# Environment: MELONDS_HEADLESS (default: ./melonDS-src/build/melonds-headless),
# KEEP_TMP=1 to keep the work dir.
set -euo pipefail

if [ $# -ne 4 ]; then
    sed -n '4,6p' "$0" >&2
    exit 2
fi
rom=$(realpath "$1"); bios9=$(realpath "$2"); bios7=$(realpath "$3"); fw=$(realpath "$4")
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
emu=$(realpath "${MELONDS_HEADLESS:-$here/melonDS-src/build/melonds-headless}")
pass=kart-wpa-test-passphrase

work=$(mktemp -d)
cleanup() {
    if [ "${KEEP_TMP:-0}" = 1 ]; then echo "work dir kept: $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

echo "== building patched ROM"
python3 -I "$repo/patch/build.py" "$rom" --build-dir "$work/build" \
    --rom-out "$work/patched.nds" > "$work/build.log"
tail -1 "$work/build.log"

echo "== deriving test firmware"
python3 -I "$here/make_test_firmware.py" "$fw" "$work/fw_open.bin" --ssid melonAP
python3 -I "$here/make_test_firmware.py" "$fw" "$work/fw_wpa2.bin" --ssid melonAP --wpa2 "$pass"
python3 -I "$here/make_test_firmware.py" "$fw" "$work/fw_wpa2_nopmk.bin" --ssid melonAP \
    --wpa2 "$pass" --no-pmk
python3 -I "$here/make_test_firmware.py" "$fw" "$work/fw_ds.bin" --ssid melonAP --ds-slot

case_run() { # case_run NAME CHECK FIRMWARE SCRIPT FRAMES [AP passphrase] [mode]
    local name=$1 check=$2 f=$3 script=$4 frames=$5 appass=${6:-} mode=${7:-dsi}
    local dir="$work/$name" dsmode=() status=0
    mkdir -p "$dir"
    cp "$f" "$dir/fw.bin"
    [ "$mode" = dsi ] && dsmode=(--ntr-dsi)
    (
        cd "$dir"
        if [ -n "$appass" ]; then export MELONDS_AP_WPA2="$appass"; else unset MELONDS_AP_WPA2; fi
        "$emu" --rom "$work/patched.nds" --bios9i "$bios9" --bios7i "$bios7" \
            --firmware fw.bin --script "$here/scripts/$script" --frames "$frames" \
            --shots . --save save.sav "${dsmode[@]}" > run.log 2>&1
    ) || true
    python3 -I "$here/scripts/check_header.py" "$dir/run.log" "$rom" "$name/header" || status=1
    python3 -I "$here/scripts/check_run.py" "$check" "$dir/run.log" "$name" || status=1
    return $status
}

echo "== connection tests"
status=0
t=wfc_test_mkds.txt; m=wfc_match_mkds.txt
case_run open        open        "$work/fw_open.bin"       $t 5000 &
case_run wpa2        wpa2        "$work/fw_wpa2.bin"       $t 5000 "$pass" &
case_run wpa2_nopmk  wpa2        "$work/fw_wpa2_nopmk.bin" $t 5000 "$pass" &
case_run badpsk      badpsk      "$work/fw_wpa2.bin"       $t 5000 "not-the-$pass" &
case_run ds_slot_dsi open        "$work/fw_ds.bin"         $t 5000 &
case_run ds_mode     ntr         "$work/fw_ds.bin"         $t 5000 "" ds &
case_run match_wpa2  online_wpa2 "$work/fw_wpa2.bin"       $m 6000 "$pass" &
case_run match_ds    ntr         "$work/fw_ds.bin"         $m 6000 "" ds &
for j in $(jobs -p); do wait "$j" || status=1; done

exit $status
