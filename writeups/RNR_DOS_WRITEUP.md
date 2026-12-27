# Remote WLAN DoS via Reduced Neighbor Report (RNR) Infinite Loop in MediaTek gen4m

> **Public sanitized copy:** MAC addresses, SSIDs, and lab-device identifiers have been replaced with synthetic values or omitted. Raw victim logs and evidence dumps are withheld. Target firmware build identifiers are retained for reproducibility.

**Target:** Redmi tanzanite (MT6789), Android 14, kernel `5.10.209-android12-9-00019-g4ea09a298bb4-ab12292661`  
**Module:** `wlan_drv_gen4m_6789.ko`  
**Build ID:** `8c1d8558cae9ec3e9be24c102cdcefd9f3a9d116`  
**SHA-256:** `984c1683c811b66b7a5b9c78af18a03d28c230875196609c4dd1134f77cdcd69`  
**Vulnerable function:** `scanParsingRnrElement` @ `0x14381c`  
**Bug class:** Infinite loop / uncontrolled resource consumption (CWE-835)  
**Trigger:** Malformed 802.11 Reduced Neighbor Report IE, `C9 04 B0 15 00 00`  
**Authentication:** None  
**Association required:** No  
**Prerequisite:** Victim must be in an active scan (`SCAN_STATE_SCANNING`) with `fgOobRnrParseEn != 0`  
**Observed impact:** Persistent WLAN-subsystem hang; one CPU core at ~100%; wake lock held; Wi-Fi cannot be disabled without reboot. No kernel panic/reboot or memory corruption observed.

---

## 1. Summary

An unauthenticated attacker within RF range can send a crafted Beacon or Probe Response containing a four-byte Reduced Neighbor Report (RNR) IE. When a vulnerable device processes that frame during a `cfg80211` scan, `scanParsingRnrElement()` enters an infinite loop over the same four IE bytes.

The infinite loop executes in the WLAN driver's `main_thread` kthread. It never returns, permanently wedging WLAN RX/TX and scan processing for that boot. Because the loop runs in a preemptible kernel thread with no lock held, the rest of Android remains responsive, watchdog kicks continue, and no kernel panic or automatic reboot was observed on the test device. Recovery requires a reboot.

This is a remote-over-the-air availability-only bug. It does not provide memory corruption, information leakage, or code execution.

---

## 2. Target and Binary Facts

| Item | Value |
|---|---|
| Device | Redmi tanzanite (MT6789) |
| Android / kernel | Android 14 / `5.10.209-android12-9-00019-g4ea09a298bb4-ab12292661` |
| WLAN module | `wlan_drv_gen4m_6789.ko` |
| Build ID | `8c1d8558cae9ec3e9be24c102cdcefd9f3a9d116` |
| Module SHA-256 | `984c1683c811b66b7a5b9c78af18a03d28c230875196609c4dd1134f77cdcd69` |
| Chip info | `mt66xx_chip_info_soc2_1x1` @ `.data+0xb5c0` |
| Firmware manifest | `t-neptune-sp-soc2_2-2225-tc8sp2-MOET_SOC2_2_E1_MT6631_ASIC_MINIROM-20240311183251` |
| Disassembler | `/usr/lib/llvm-16/bin/llvm-objdump` |

The module is ARM64 relocatable and not stripped, so symbols and function boundaries are available.

---

## 3. Reachability Path

```text
802.11 Beacon (mgmt subtype 8) or Probe Response (subtype 5)
  -> nicRxProcessMgmtPacket              0x5b4f4
  -> scanProcessBeaconAndProbeResp       0x1463d8
  -> scanAddToBssDesc                    0x143a68
  -> IE ID 0xC9 dispatch                 0x1444e0
  -> scanParsingRnrElement               0x14381c
```

### 3.1 Management RX and scan parser

`nicRxProcessMgmtPacket` dispatches management subtypes through the table at `.rodata+0x67320`. Subtypes 5 (Probe Response) and 8 (Beacon) reach `scanProcessBeaconAndProbeResp`.

`scanProcessBeaconAndProbeResp` checks:

- `u2PacketLen - u2HeaderLen > 0xb` (enough room for the 12-byte beacon fixed fields),
- `u2HeaderLen == sizeof(struct WLAN_MAC_HEADER)` (24 bytes),
- the frame is not multicast-probe-response (`fgIsMC == 0`).

It then calls `scanAddToBssDesc`. `scanAddToBssDesc` iterates the IE chain. IDs `0xbf..0xdd` are handled through the jump table at `.rodata+0x6652c`; ID `0xC9` (index 10) jumps to `0x1444e0`, which calls `scanParsingRnrElement(prAdapter, prBssDesc, pucIE)`.

Notably, `scanProcessBeaconAndProbeResp` releases its logging spinlock before calling `scanAddToBssDesc`, and `scanAddToBssDesc` holds no spinlock when calling the RNR parser.

### 3.2 Entry conditions inside `scanParsingRnrElement`

The target checks three conditions before entering the parse loop:

```text
143840  x8 = adapter + 0x741f0
14384c  w9 = *(u32 *)(adapter + 0x741f0)      ; scan state
143850  cmp w9, #1
143854  b.ne exit                            ; require SCAN_STATE_SCANNING
143858  w8 = *(u8 *)(adapter + 0x74894)      ; rScanParam.fgOobRnrParseEn
14385c  cbz w8, exit
143860  w8 = *(u8 *)(pucIE + 1)              ; IE length
143868  cbz w8, exit
```

The cfg80211 scan path sets `fgOobRnrParseEn`:

```text
mtk_cfg80211_scan 0xcc560
  stores [prScanRequest+0x6b0] = 1 at 0xccd10
aisFsmScanRequestAdv 0x1059a8
  copies 0x6b8 bytes from scan request at 0x105b54
aisFsmSteps 0xfda70
  copies flag to MSG_SCN_SCAN_REQ_V2+0x570 at 0xfeb08
scnFsmHandleScanMsgV2 0x148958
  writes [adapter+0x74894] at 0x1489f8
```

Normal Android/Wi-Fi framework scans (`cfg80211`/`nl80211`) take this path. Internal AIS scans that do not propagate this flag will cause the RNR parser to return early.

### 3.3 The vulnerable arithmetic

The RNR IE body is laid out as:

```text
offset 0..1  u16 TBTT Information Header (little-endian)
               bits 4..7  = TBTT Information Count (stored count - 1)
               bits 8..15 = TBTT Information Length
offset 2     ucOpClass
offset 3     ucChannelNum
offset 4..   TBTT information set
```

The target uses an 8-bit current-length variable (`w24`), initialized to 0, and an allowed-length mask `0x1be6` for TBTT lengths <= 12. For lengths > 12, the compare sequence at `0x143904` accepts lengths through 255.

The parse loop is effectively:

```c
uint8_t current = 0;              // w24, truncated to 8 bits
while (current < IE_LEN(pucIE)) {
    uint16_t hdr = *(uint16_t *)(pucIE + 2 + current);
    uint8_t  tbtt_len = hdr >> 8;
    uint8_t  count = ((hdr >> 4) & 0xf) + 1;

    if (tbtt_len <= 12 && !(0x1be6 & (1 << tbtt_len)))
        break;

    current = (uint8_t)(current + 4 + count * tbtt_len);  // 8-bit wrap
    // loop exits only if current >= IE len (u8 compare)
}
```

Target instructions at `0x143890`:

```text
143890  ubfx  w9, w20, #4, #4          ; count field
143894  add   w9, w9, #1               ; count + 1
143898  madd  w9, w9, w22, w24         ; (count+1)*tbtt_len + current
14389c  add   w9, w9, #4               ; + 4-byte RNR entry header
1438a0  and   w24, w9, #0xff           ; <-- 8-bit truncation
1438a4  cmp   w24, w8, uxtb            ; current >= IE length?
1438a8  b.hs  exit
```

No check verifies that the computed entry size fits inside the declared IE length before adding it, and the 8-bit truncation allows the offset to wrap to a previously processed value.

---

## 4. Trigger Frame

Minimal malicious RNR IE:

```text
C9 04 B0 15 00 00
```

| Bytes | Meaning |
|---|---|
| `C9` | Element ID 201 = Reduced Neighbor Report |
| `04` | Declared IE body length = 4 bytes |
| `B0 15` | `u2TbttInfoHdr = 0x15B0` (little-endian) |
| `00 00` | `ucOpClass = 0`, `ucChannelNum = 0` |

Decode of `0x15B0`:

```text
TBTT Information Count  = ((0x15B0 >> 4) & 0xF) + 1 = 0xB + 1 = 12
TBTT Information Length =  (0x15B0 >> 8) & 0xFF    = 0x15     = 21
```

Next-offset calculation:

```text
next = (current + 4 + count * tbtt_len) & 0xFF
     = (0 + 4 + 12 * 21) & 0xFF
     = 256 & 0xFF
     = 0
```

Since `IE_LEN == 4`, the termination test is:

```text
if (0 >= 4) exit;    // false
```

The parser repeatedly reads the same four bytes at offset 0 forever. The loop has no side effect that can change the bytes or the offset, so nontermination is deterministic.

The frame can be a Beacon (broadcast, no target MAC required) or a Probe Response. Because Android commonly randomizes the scan MAC per scan, a broadcast Beacon is the more reliable delivery mechanism.

---

## 5. Lab Validation

Validation was performed only on a disposable Redmi tanzanite device in a local RF test setup. The primary phone was not used. RF transmissions in the lab were confined to the disposable victim and local test adapters.

### 5.1 Setup

- Victim: disposable Redmi tanzanite, MT6789, Android 14, Wi-Fi enabled.
- Attacker/injector: Realtek USB Wi-Fi adapter (`wlan0`) in monitor mode on channel 6 (2437 MHz).
- Sniffer for discovery/verification: Intel `wlp2s0` monitor interface on channel 6 (used during two-radio validation).
- Victim repeatedly triggered normal `cfg80211` scans (Android scan requests / `cmd wifi start-scan`).

### 5.2 Observed progression

From the captured victim kernel log (raw log withheld; 20,677 lines, uptime `1623367..1624033`):

1. `main_thread` PID 24067 starts normally at `1623749.285608`.
2. Scans `Seq 1` through `Seq 5` complete normally between `1623749` and `1623772`.
3. At `1623789.564589`, a normal full `cfg80211` scan starts (`mtk_cfg80211_scan`, random scan MAC, 37 channels including channel 6).
4. The scan enters `SCANNING` at `1623789.566752`.
5. The last log message from `main_thread:24067` is at `1623789.567106`.
6. `main_thread:24067` never logs or completes the scan again.
7. From `1623792` onward, the power-management log repeatedly lists:
   ```text
   Pending Wakeup Sources: WLAN main_thread ...
   ```
   confirming the stuck thread continues holding its wake lock.
8. At `1623939.525699`, a Wi-Fi-off operation is attempted. It repeatedly logs:
   ```text
   wlanOffWaitWlanThreads: (INIT WARN) WlanThread not complete for 1 second.
   ```
   This repeats 93 times through the end of the log at `1624033.733652` (~94 seconds) and never completes.

### 5.3 Thread state evidence

From live `top -b -n 1` samples while the hang was active:

```text
PID 24067  root  PR 10  NI -10  S= R  %CPU ~100  TIME+ 0:22.23 -> 2:43.64
```

From `/proc/<pid>/status`, `/proc/<pid>/stat`, `wchan`, and `stack`:

```text
Name:   main_thread
State:  R (running)
Pid:    24067
PPid:   2
...
/proc/24067/stat: 24067 R 0 40349
wchan: 0
```

- `State: R` confirms the kthread is permanently runnable.
- `TIME+`/`stime` increases continuously, confirming CPU spin.
- `wchan = 0` is consistent with a CPU-bound loop rather than sleeping on a wait queue.
- `/proc/24067/stack` reported:
  ```text
  [<0>] __switch_to+0x244/0x4e4
  [<0>] __start___bug_table+0x476c0/0x47c4c
  ```
  The second frame is an unresolved module-text address; the thread was captured while preempted, consistent with the preemptible kernel behavior described below.

### 5.4 Full-device impact

The rest of the device remained alive throughout the observation window:

- `[wdtk] kick watchdog` continued every ~15.5 s.
- Touchscreen input and other Android activity continued.
- No `panic`, `Oops`, `BUG:`, `soft lockup`, or `hard lockup` message was observed.
- No automatic reboot occurred.

This matches the static context analysis: the vulnerable loop runs in a `kthread` with no spinlock held and interrupts enabled. The target kernel vermagic contains `preempt`, so other tasks can still be scheduled on the CPU; the result is one CPU core pinned at ~100%, a held WLAN wake lock, and a permanently dead WLAN subsystem rather than an immediate full-device hard lockup.

Recovery required rebooting the disposable device. Because the loop holds no cancelable state, stopping the injector or trying to turn Wi-Fi off cannot recover it.

### 5.5 Evidence summary

Raw victim logs and thread dumps are withheld from this public repository because they may contain device/network identifiers. During the live test:

- The victim dmesg showed `main_thread` starting, a normal `cfg80211` scan entering `SCANNING`, and then no further `main_thread` progress.
- `/proc/<pid>/status`, `stat`, `wchan`, and `stack` showed a running (`R`) spinning kthread.
- `top` showed the `main_thread` kthread consuming ~100% CPU.
- Repeated Wi-Fi-off attempts logged `wlanOffWaitWlanThreads: WlanThread not complete for 1 second.`

Published sanitized trigger/control pcaps (synthetic MAC addresses and SSIDs):

| File | Description |
|---|---|
| `pcaps/rnr_beacon_mal.pcap` | Malformed RNR Beacon trigger (`C9 04 B0 15 00 00`) |
| `pcaps/rnr_probe_resp_mal.pcap` | Malformed RNR Probe Response trigger |
| `pcaps/rnr_beacon_valid.pcap` | Valid non-looping RNR IE control |
| `pcaps/rnr_beacon_benign.pcap` | Benign control without RNR IE |

SHA-256:

```text
a22761998a32b6ebfefdac9ddd126fec0a72788f5c05437dfe8d31cd8d12017a  pcaps/rnr_beacon_mal.pcap
66bcac56e351edcca2ea3b30cadb755d865368e174fdca710a222f1ddf076321  pcaps/rnr_probe_resp_mal.pcap
29ebad10c3aa92e216875aad09a4a82b38d2e07f9ff43f26fca5751124496967  pcaps/rnr_beacon_valid.pcap
730ac413021cec3723ee531d4d5782b6eed9dc5c9482e6acfca6c6645ede2862  pcaps/rnr_beacon_benign.pcap
```

---

## 6. Security Impact

### Confirmed

- **Unauthenticated remote WLAN DoS:** no association or credentials required; any Beacon/Probe Response carrying the malformed RNR IE is sufficient during a scan.
- **Persistent for the boot:** the WLAN `main_thread` cannot recover; Wi-Fi disable/unload hangs.
- **CPU and power impact:** one CPU core stays busy and the WLAN main-thread wake lock remains held, preventing suspend and increasing battery/thermal load.
- **Repeatable:** if the attacker continues transmitting, the device can be re-triggered after each reboot on a subsequent scan.

### Not demonstrated

- No memory corruption, out-of-bounds write, or use-after-free.
- No information leakage in this path.
- No code execution or privilege escalation.
- No permanent hardware damage or brick.
- No guaranteed kernel panic or automatic full-device reboot. Full-device panic depends on watchdog/panic configuration and was not observed on the test device.

### Indicative severity

A CVSS v3.1 estimate for the confirmed availability impact is:

```text
CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H  (6.5 Medium)
```

This is an indicative score only; it is not a vendor severity assessment. Real-world exploitability depends on how often the victim performs host-side `cfg80211` scans while near the attacker.

---

## 7. PoC Tooling

### 7.1 Exact loop model

`tools/rnr_repro.py`

- Reimplements the target arithmetic and confirms the 8-bit offset stays at 0.
- Generates a minimal Beacon/Probe Response pcap.

### 7.2 Offline trigger and control pcap generator

`tools/rnr_dos_poc.py`

Features:

- Exact target arithmetic model.
- Random or explicit SSID/BSSID.
- Beacon, Probe Response, or both.
- Benign control (no RNR IE).
- Valid-RNR control (non-looping).
- Optional Privacy capability bit.
- Monitor-mode pcap output with RadioTap channel.

### 7.3 Automated lab PoC

`tools/rnr_poc.py`

Automates:

1. Optional adapter selection (`--list-interfaces`, `--iface`).
2. Disconnecting NetworkManager/wpa_supplicant state and switching to monitor mode.
3. Channel assignment and verification (`iw`, `iwconfig` fallback for Realtek vendor drivers).
4. Passive Probe Request discovery and candidate STA table.
5. Explicit or automatic target selection.
6. Random `SSID_xxxx` generation per run to avoid reusing a saved network name.
7. Trigger pcap generation with malformed RNR IE.
8. Continuous injection from a single adapter or separate sniff/inject adapters.
9. Optional adb-driven victim scan trigger.
10. Optional two-radio injection self-test.
11. SIGINT/SIGTERM handling and optional adapter restore.

Example constrained lab invocations:

```bash
# Offline pcap generation only (no RF activity)
python3 tools/rnr_poc.py --generate-only --channel 6 --mode both

# Single-adapter lab run with explicit target after sniffing
sudo python3 tools/rnr_poc.py \
  --lab-only --iface wlan0 --channel 6 \
  --auto-select --mode both --restore
```

Use only with a disposable device and isolated RF environment.

---

## 8. Recommended Fix

The root cause is the combination of:

1. an 8-bit current-length variable,
2. missing entry-size validation against the declared IE length,
3. reading the RNR entry header before verifying enough remaining bytes exist.

A robust parser should:

```c
uint16_t offset = 0;

while (offset + 2 <= ie_len) {
    uint16_t hdr = get_unaligned_le16(ie + 2 + offset);
    uint8_t  tbtt_len = hdr >> 8;
    uint8_t  count = ((hdr >> 4) & 0xf) + 1;

    if (!valid_tbtt_len(tbtt_len))
        break;

    /* 2-byte TBTT header + opclass + channel + count * TBTT info */
    uint32_t entry_len = 4u + (uint32_t)count * tbtt_len;
    if (entry_len > ie_len - offset)
        break;

    /* parse entry using offset and entry_len */
    offset += entry_len;
}
```

Public later gen4m code moved from an 8-bit `ucCurrentLength` to a 16-bit `u2CurrentLength` and added `scanValidRnrTbttInfo()` validation. That class of change fixes this bug.

---

## 9. Public-Fix Status

Public MediaTek gen4m source history inspected during analysis includes:

- [`a335441e`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/a335441e32a4cc6d158d81edb12642c62c4de1e6) — `[ALPS08130807] Fix weird AP carry abnormal RNR IE issue` (2023-06-27), which changes the RNR offset from `uint8_t ucCurrentLength` to `uint16_t u2CurrentLength`.
- [`3ee45bfe`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/3ee45bfe558e39c21fc159fe36fd5daec168bdd8) — `[ALPS07425732] Fix RNR infinite loop issue` (a separate RNR no-BSSID branch that failed to advance).
- [`918c210f`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/918c210f932d878202afde98a41815d420931744) — `[ALPS08131970] Fix OOB Scan And refine NEIGHBOR AP structure`.

The target binary still contains the older 8-bit offset logic, while the public commits and assigned ALPS IDs above cover the fixes in newer gen4m source.

- The vulnerability is confirmed in the target build.
- The exact root cause is fixed in newer public gen4m source.
- The ALPS change-request IDs and public commits above are the authoritative fix references.

---

## 10. Notes / Caveats

- The target firmware manifest date (`20240311`) is not proof of the driver’s source patch level; the driver still has the pre-fix 8-bit RNR parser.
- Normal Android `cfg80211` scans set `fgOobRnrParseEn`; scans performed through internal AIS paths may leave it zero and will not trigger the loop.
- Broadcast Beacons are sufficient; a crafted Probe Response is also accepted by the parse path but is less reliable against Android scan-MAC randomization.
- Absence of RNR/TBTT strings in the victim kernel log is expected: the vulnerable path prints nothing in the steady-state loop. The timing, `main_thread` state, CPU usage, held wake lock, and `wlanOffWaitWlanThreads` loop establish the trigger.
