# MediaTek gen4m WLAN driver — fixed-issue reproductions

This repository contains sanitized writeups, lab-only proof-of-concept tools, and synthetic trigger pcaps for two publicly fixed MediaTek gen4m WLAN driver issues:

1. **RNR IE infinite loop -> remote WLAN DoS** (`scanParsingRnrElement`)
2. **BAR TID ≥ 8 bounds trap -> kernel panic** (`qmProcessBarFrame` -> `qmHandleRxReorderWinShift`)

Both issues have public upstream fixes in newer MediaTek gen4m source and are tracked by assigned MediaTek ALPS change-request IDs. This repository is an **independent reproduction and root-cause analysis against an older vendor driver build**.

## Safety and authorization

- All testing described here was performed on a personally owned, disposable test device in an isolated local RF lab.
- The PoC tools require `--lab-only` before modifying interfaces or transmitting.
- **Do not** run these tools against public, neighbor, or third-party networks or devices.
- The tools are provided for defensive research, regression testing, and driver-audit education only.

## Findings

### RNR infinite-loop DoS

- Function: `scanParsingRnrElement` (`0x14381c` in the tested build)
- Trigger: Reduced Neighbor Report IE `C9 04 B0 15 00 00`
- Impact: unauthenticated adjacent DoS while the victim performs a normal `cfg80211` scan; WLAN `main_thread` spins at ~100% CPU and Wi-Fi cannot be disabled without reboot.
- Writeup: [`writeups/RNR_DOS_WRITEUP.md`](writeups/RNR_DOS_WRITEUP.md)
- Public fixes: `ALPS08130807`, `ALPS07425732`, `ALPS08131970`

### BAR TID ≥ 8 bounds trap

- Functions: `qmProcessBarFrame` (`0x64ac0`) -> `qmHandleRxReorderWinShift` (`0x64bd4`)
- Trigger: 802.11 Block Ack Request with TID 8–15
- Impact: UBSAN bounds trap (`brk #0x5512`) -> kernel panic/reboot on a vulnerable associated client.
- Caveat: firmware on tested WMM/802.11n associations filtered invalid-TID BARs before the host driver; the confirmed crash was on a non-WMM 11g association.
- Writeup: [`writeups/BAR_TID_WRITEUP.md`](writeups/BAR_TID_WRITEUP.md)
- Public fix: `ALPS09812521` (`d1208209`)

## Target build

The analyzed vendor module was:

- Device: Redmi tanzanite (MT6789), Android 14
- Kernel: `5.10.209-android12-9-00019-g4ea09a298bb4-ab12292661`
- Module: `wlan_drv_gen4m_6789.ko`
- Build ID: `8c1d8558cae9ec3e9be24c102cdcefd9f3a9d116`
- SHA-256: `984c1683c811b66b7a5b9c78af18a03d28c230875196609c4dd1134f77cdcd69`

These are firmware/build-level identifiers retained for reproducibility; no per-device identifiers are published.

## Repository layout

```text
writeups/   Sanitized technical writeups
tools/      Offline and lab-only PoC scripts
configs/    Isolated hostapd AP configurations for BAR/WMM testing
pcaps/      Synthetic trigger and control pcaps (fake MACs/SSIDs)
docs/       Upstream fix references and sanitization notes
```

## Quick start — offline pcap generation

No interfaces are modified in these modes.

```bash
# Malformed RNR Beacon trigger
python3 tools/rnr_dos_poc.py \
  --out pcaps/rnr_beacon_mal.pcap \
  --mode beacon --repeat 16 \
  --bssid 02:11:22:33:44:55 --ssid LAB-RNR-TRIGGER

# Valid RNR control
python3 tools/rnr_dos_poc.py \
  --out pcaps/rnr_beacon_valid.pcap \
  --mode beacon --valid-rnr --repeat 16 \
  --bssid 02:11:22:33:44:77 --ssid LAB-RNR-CONTROL

# BAR TID 8 trigger pcap
python3 tools/bar_poc.py --generate-only \
  --out pcaps/bar_tid8_trigger.pcap \
  --channel 6 --ra 02:00:00:00:00:11 --ta 02:00:00:00:00:22 \
  --tid 8 --ssn 0 --repeat 100
```

## Live lab use

Live injection requires root, an AP-capable adapter, a monitor/injection adapter, and a disposable victim in an isolated RF environment. Example hostapd configs are provided under `configs/`.

The BAR WMM/11n gating matrix is not fully completed. See the caveats in [`writeups/BAR_TID_WRITEUP.md`](writeups/BAR_TID_WRITEUP.md).

## Upstream fixes

See [`docs/upstream-fixes.md`](docs/upstream-fixes.md) for commit links and ALPS IDs.

The analyzed vendor module predates the fixes shown there.

## Sanitization

All MAC addresses, SSIDs, lab subnet values, and other local identifiers in this repository are synthetic or omitted. Raw victim logs, pstore dumps, and vendor binaries are withheld. See [`docs/sanitization-notes.md`](docs/sanitization-notes.md).

## License

[`MIT`](LICENCE.md)
