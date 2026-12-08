# RMX1901 boot-chain update — 2026-12-09

**This repository's host transport and programmer-auth work is unchanged.**
The 2026-12-09 update is downstream of the host sequence; it is recorded here
so the companion research trail is complete.

The full sanitized write-up is in the research repository:
[`rmx1901-research` doc 23](https://github.com/ankitpipalia/rmx1901-research/blob/main/docs/23-boot-chain-loader-and-unlock-update.md).

## What changed

1. **PBL loader verifier — corrected.** The loader control block at
   `0x14810000` is not missing state. PBL handler `0x30E0AC` copies a
   0x130-byte ROM template from `0x327D80`; the verifier
   `0x307FD8 → 0x308BD4` succeeds when `[0x14810000+4] == 0`, not nonzero.
   The earlier "control-block blocker" was an emulator stub artifact. With
   the real handler and a context refresh, the verifier passes in emulation
   and the run stops at the PBL protocol/hardware wait `0x314F08`.
2. **XBL_SEC handoff — corrected model.** The XBL contains a nested ELF at
   `0x14699000` (entry `0x1469C000`) that performs the real EL3→EL1
   transition. The corrected v13/v15 stage-2 sets `state+0xB8 = 1` and
   `state+0x1D8 = 0x1469C000`, keeping `state+0x40` as the SBL1 dispatcher.
   It has **not** been device-served; the last device runs were v9/v10.
3. **Headless unlock site — corrected.** `LoadImageAndAuth` (`0x57D0`)
   sends the Keymaster milestone at its end, so the old `0x1A28` write was
   post-milestone. The corrected build hooks `0x19A0` (the `bl 0x57D0`
   call) before the milestone and patches `0x57C0` to 3, because the
   writer's downstream `0x1C378` still checks it and the not-allowed path
   can roll the unlock back. Unicorn passes; device persistence is
   unverified.
4. **Public source lead.** The browser sweep found
   [`SevenStar77777/UniXNU-rmx1901`](https://github.com/SevenStar77777/UniXNU-rmx1901),
   a device-verified RMX1901 U-Boot/UEFI port. Its ABL notes confirm the
   `gzip + vendor DTB table` boot container, `text_offset = 0`, the vendor
   `os_version`/15-DTB table, no `fastboot boot`, the `misc` BCB protection,
   and the `boot`/`vm-system`/`userdata` LBAs. It does not document an
   unlock; its unit already accepts custom images.

## Status

The bootloader is still locked. No unlock, no persistent root, and no
partition/GPT/RPMB/`devinfo` write is claimed. The corrected chain is ready
for a device test (cold EDL, 100 % stage, destination read-back, marker,
then the unlock write), but that test has not been run.

## What this means for `pblexp-macos`

Nothing in the host transport, `oppo710` sequence, serve path, or programmer
hash work changes. The existing host and serve validation stands. The next
device test uses the same host tooling with a corrected stage-2 and carrier.
