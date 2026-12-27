# Synthetic trigger and control pcaps

All pcaps in this directory use synthetic MAC addresses (`02:...`) and generic `LAB-*` SSIDs. They are generated for replay in an isolated RF lab only.

## RNR infinite-loop triggers

| File | Frames | Description |
|---|---|---|
| `rnr_beacon_mal.pcap` | 16 | Broadcast Beacon containing malformed RNR IE `C9 04 B0 15 00 00`. |
| `rnr_probe_resp_mal.pcap` | 16 | Unicast Probe Response to synthetic STA `02:00:00:00:00:11` containing the same malformed RNR IE. |
| `rnr_beacon_valid.pcap` | 16 | Beacon with a valid non-looping RNR IE control. |
| `rnr_beacon_benign.pcap` | 16 | Beacon with no RNR IE control. |

The malformed RNR header `B0 15` encodes TBTT count 12 and TBTT length 21, producing `(0 + 4 + 12 * 21) & 0xFF == 0`, which loops on the same four-byte body in the vulnerable 8-bit implementation.

## BAR TID bounds triggers

| File | Frames | Description |
|---|---|---|
| `bar_tid0_control.pcap` | 1 | 20-byte BAR control frame, TID 0, SSN 1000. |
| `bar_tid8_trigger.pcap` | 100 | 20-byte BAR control frame, TID 8, SSN 0. |

Both use synthetic RA `02:00:00:00:00:11` and TA `02:00:00:00:00:22`. In a client-mode test, replace them with the victim STA MAC and associated AP BSSID.
