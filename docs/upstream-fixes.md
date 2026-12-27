# Upstream fix references

The issues in this repository have public fixes in newer MediaTek gen4m source trees. The vendor module analyzed here predates those fixes.

## Public source trees

- Combined Motorola MT6878 modules tree:  
  https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules
- Gen4m WLAN core mirror:  
  https://github.com/riverqh/moto-6878_mediatek_kernel_modules_connectivity_wlan_core_gen4m
- Public gen4m reconstruction used for binary comparison:  
  https://github.com/yoshi3jp/mtk_kmod_gen4m_neptune_ky42c (tag `ky42c-neptune-oss`)

## RNR infinite-loop fixes

| Commit | ALPS ID | Description |
|---|---|---|
| [`a335441e`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/a335441e32a4cc6d158d81edb12642c62c4de1e6) | `ALPS08130807` | Changes the RNR offset from 8-bit `uint8_t ucCurrentLength` to 16-bit `uint16_t u2CurrentLength`. |
| [`3ee45bfe`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/3ee45bfe558e39c21fc159fe36fd5daec168bdd8) | `ALPS07425732` | Fixes a separate RNR no-BSSID infinite loop. |
| [`918c210f`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/918c210f932d878202afde98a41815d420931744) | `ALPS08131970` | OOB scan / neighbor AP structure fixes. |

The `ALPS08130807` patch also replaces the loop/bounds arithmetic with `u2CurrentLength`, preventing the 256-byte wrap that causes the target loop to repeat at offset 0.

## BAR TID bounds fix

| Commit | ALPS ID | Description |
|---|---|---|
| [`d1208209`](https://github.com/moto-mt6878/android_kernel_motorola_mt6878-mediatek_modules/commit/d1208209110c998bc18f80dce6b886b112468247) | `ALPS09812521` | Adds the missing `ucTid >= CFG_RX_MAX_BA_TID_NUM` check in `qmHandleRxReorderWinShift`. |

## Related previously documented fix

| Commit | ALPS ID | Description |
|---|---|---|
| [`673424c175`](https://github.com/LineageOS/android_kernel_motorola_lyriq-mediatek_modules/commit/673424c17579e964f290805dec385b1c4d7d281a) | `ALPS07921829` | AP Channel Report OOB access check. |

## Fix status

The analyzed vendor module predates the public fixes listed above. The ALPS change-request IDs and upstream commits are the primary references for these issues.
