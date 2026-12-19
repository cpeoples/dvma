# Image alt text and captions

Ready-to-paste alt text and captions for each image in
`zero-tap-root-journey.md`. Medium has an alt-text field (accessibility) and a
caption field (visible under the image) for every uploaded image. Use the alt
text for the former and the caption for the latter.

Medium caps alt text at 500 characters. Every alt block below is within that
limit (current lengths: hero 267, avb-chain 312, one-session-flash 392,
boot-seed-flow 415, compare-table 423). Keep any edits under 500.

Order matches where each image appears in the article.

## hero.png (top of article)

Alt text:
Making a Pixel root itself: zero-tap root after a factory wipe, fully offline. A
terminal shows `adb shell su -c id` returning `uid=0(root)` with no taps, beside
a chain from a custom-key vbmeta to a Magisk-patched boot to a seeded system
partition to hands-off root.

Caption:
Zero-tap root on a factory-wiped Pixel, driven entirely from the host.

## avb-chain.png (Wall 1)

Alt text:
Android Verified Boot chain of trust. The bootloader verifies the top-level
vbmeta, which chains to boot/init_boot and to vbmeta_system, and vbmeta_system
chains to system and product. A dotted branch shows that a Magisk patch changes
the boot hash, leading to a red "hash mismatch: device refuses to boot" node.

Caption:
AVB chains trust from vbmeta down to every partition. Patch boot and the hash no
longer matches, so a locked, verifying device refuses to boot.

## one-session-flash.png (Wall 2)

Alt text:
Sequence diagram of a single fastboot session between host and device. In
bootloader mode the host flashes avb_custom_key, runs update with --skip-reboot
(writing system, product, and vbmeta_system without booting), reboots to the
bootloader as a mode switch only, flashes the Magisk-patched boot, flashes vbmeta
with verity and verification disabled, then reboots once into the rooted state.

Caption:
Every write lands in one bootloader session, so the slot is never marked and
/data is never provisioned until the single, final boot.

## boot-seed-flow.png (Wall 4)

Alt text:
Flowchart of the boot-time seed after a wipe. A fresh boot leads init to import
/system/etc/init/avbgraft-seed.rc; on sys.boot_completed=1 init execs the seed as
uid 0 in u:r:magisk:s0; the seed polls until magisk.db accepts writes, then writes
root_access=3 and an allow policy for uid 2000, and copies a self-heal script into
/data/adb/service.d. The result is `adb shell su -c id` returning uid=0 with zero
taps.

Caption:
The seed runs from a signed system-partition init rc, in Magisk's own SELinux
domain, and writes the su grant into a freshly created magisk.db, no taps.

## compare-table.png (How they compare)

Use this in place of the Markdown comparison table, which Medium cannot render.

Alt text:
Comparison of Magisk-plus-seed, KernelSU, and APatch. Grant model: Magisk uses a
human-approved first grant we seed via a signed init rc; KernelSU a
kernel-enforced allowlist; APatch a SuperKey-gated SuperCall. Magisk patches the
boot ramdisk plus re-signed system; KernelSU needs a capable kernel; APatch
patches the kernel image. Magisk has the widest device support. All three achieve
zero-tap root that survives a wipe.

Caption:
Magisk stays the default for device breadth; the system-partition seed closes the
zero-tap gap without switching stacks or touching a kernel.
