# Sanitization notes

This public repository is a sanitized export of a private research workspace.

## Removed or replaced

- **Real SSIDs** were replaced with generic `LAB-*` names.
- **Real MAC addresses** (victim, AP, and lab-adapter addresses) were replaced with locally administered synthetic addresses in the `02:xx:xx:xx:xx:xx` range.
- **Lab subnet values** in tool defaults were replaced with the documentation range `192.0.2.0/24`.
- **Raw victim logs, pstore dumps, and host captures** were excluded because they contain network/device identifiers.
- **Absolute host paths and usernames** were excluded.
- **Vendor kernel modules and firmware blobs** were excluded to avoid redistributing proprietary binaries.

## Retained

- Target device model and firmware/kernel build identifiers, because they describe a public software build and are required for reproducibility.
- Technical register/call-trace excerpts and filenames of published sanitized artifacts.
- Public upstream commit links and ALPS IDs.

## Synthetic pcaps

All published pcaps use synthetic MAC addresses and SSIDs. The trigger bytes (RNR IE `C9 04 B0 15 00 00`; BAR TID/SSN fields) are preserved so they remain valid reproductions. No synthetic MAC corresponds to physical hardware.
