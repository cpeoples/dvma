# Making a Pixel Root Itself: Zero-Tap Root After a Factory Wipe

![Making a Pixel root itself: zero-tap root after a factory wipe, fully offline. adb shell su -c id returns uid=0(root) with no taps.](img/hero.png)


*How I got a factory-fresh, freshly-wiped Pixel to boot straight into working
root over adb with no human touching the screen, fully offline. This is the
story of every wall that Android's verified boot and Magisk's security model
put in the way, and how each one fell.*

## The goal

One command on a laptop. Plug in a Pixel with an unlocked bootloader. Walk away.
The phone comes back debuggable, adb pre-authorized, the Setup Wizard gone, and
`adb shell su -c id` returning `uid=0(root)`, with zero taps on the device,
even if `/data` was just wiped.

That last clause is the hard part. Getting *close* to zero-tap is easy. Getting
to actual zero is a fight with two separate security systems that were
explicitly designed to require a human.

Why bother? The target is [dvma](https://github.com/cpeoples/dvma), Damn
Vulnerable Mobile App: a single-codebase, intentionally vulnerable Flutter app
that builds to real native Android and iOS binaries for mobile security training
and pentest practice. Exercising those vulnerabilities (and running on-device
tooling like Frida against them) wants a rooted device you can wipe and reflash
into a known state on demand, with no human babysitting the screen. That is what
makes zero-tap root worth the engineering.

The pipeline lives in that same dvma repo (the
`automation/scripts/root_pixel.sh` driver), with the image re-signing split out
into a companion tool, [avbgraft](https://github.com/cpeoples/avbgraft).

## The two roots people conflate

There are two different "roots" on an Android phone, and only one of them is the
real obstacle.

1. **The phone is rooted.** The `su` binary and the Magisk daemon are installed.
   This is just flashing a patched boot image. Zero taps. Easy.
2. **Something is *allowed to use* that root.** When a process asks to become
   root, Magisk decides yes or no. The *first* time a new caller asks, Magisk
   wants a human to approve it. That approval is the tap.

Everyone who says "just flash Magisk, it's automated" is talking about #1. The
zero-tap problem is entirely about #2.

## Who does what (and do you even need Magisk?)

Worth stating plainly, because it is easy to think the seed or avbgraft is
"the root." They are not. In this pipeline **Magisk is the root** and everything
else exists to make it hands-off:

- **Magisk** provides root: the `su` binary, the `magiskd` daemon, and the
  `magisk.db` policy engine that decides who is allowed root. It is the only
  component that hands out `uid=0`.
- **avbgraft** does not grant root. It makes the flashed image *boot* and be
  *promptless*: verity/verification relaxed at the top (Wall 1), your adb key
  baked in (Wall 3), partitions re-signed under a custom key. It also carries
  the seed files into `/system`.
- **The seed** (`avbgraft-seed.rc` + `avbgraft_seed.sh`) does not grant root
  either. It writes one allow row into *Magisk's* `magisk.db` so Magisk approves
  the adb shell without a prompt (Wall 4). Remove Magisk and the seed has nothing
  to talk to.

So this is one system built around Magisk, not three independent roots. The
honest researcher's caveat: engineering a signed system-partition seed to defeat
a human-approval boundary is the right call only because we deliberately keep
**Magisk** for its universal Pixel support. If you are standing up a fleet from
scratch and your kernels cooperate, you would not build any of this. You would
use **KernelSU** or **APatch**, whose grant models are offline-first by design,
and the whole "seed a grant past the first-tap boundary" problem disappears (see
[The alternative](#the-alternative-kernelsu--apatch) below). We are routing
around Magisk's threat model on purpose, with eyes open, not because it is the
only way to get zero-tap root.

## Wall 1: verified boot rejects a patched boot image

A Pixel ships with Android Verified Boot (AVB). The bootloader verifies the
top-level `vbmeta`, which then chains trust to each partition it describes:
`boot`/`init_boot`, and (via `vbmeta_system`) `system`, `product`, and the rest.
Patch `boot` with Magisk and its hash no longer matches the descriptor `vbmeta`
signed, so the device refuses to boot (or boots to a corruption screen).

```mermaid
%%{init: {'theme':'base', 'themeVariables': {
  'fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace',
  'fontSize':'15px',
  'lineColor':'#64748b',
  'primaryColor':'#0f172a',
  'primaryTextColor':'#e2e8f0',
  'primaryBorderColor':'#22d3ee',
  'edgeLabelBackground':'#ffffff'
}}}%%
flowchart LR
    BL[Bootloader]:::node -->|verifies| VB[vbmeta]:::root
    VB -->|chains| BOOT["boot / init_boot"]:::active
    VB -->|chains| VBS[vbmeta_system]:::node
    VBS -->|chains| SYS[system]:::node
    VBS -->|chains| PROD[product]:::node
    BOOT -.->|Magisk patch<br/>changes the hash| BREAK{{"hash mismatch<br/>device refuses to boot"}}:::break

    classDef node fill:#0f172a,stroke:#334155,stroke-width:1.5px,color:#cbd5e1;
    classDef active fill:#083344,stroke:#22d3ee,stroke-width:2px,color:#a5f3fc;
    classDef root fill:#0e2a47,stroke:#38bdf8,stroke-width:2.5px,color:#e0f2fe;
    classDef break fill:#7f1d1d,stroke:#ef4444,stroke-width:2px,color:#fecaca;
```

The blunt fix is to flash the top-level `vbmeta` with verity and verification
**disabled**:

```bash
fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
```

That is the unavoidable trade-off of *also* wanting root: you give up locked,
fully-verified boot. You can still physically re-lock the bootloader, but a
locked Pixel will not boot an image whose vbmeta has verification disabled, so in
practice you stay unlocked. Every rooted phone accepts this. We keep the rest of
the chain honest (see Wall 3) but the top vbmeta has to be permissive so the
patched boot is allowed to run.

## Wall 2: the two-boot corruption trap

The naive flow is: `fastboot update` the factory image, let it boot, then
reflash `boot` + `vbmeta` and reboot again. On a Pixel this **bricks you into
recovery**. Once Android has booted once with an enforcing `vbmeta` and marked
the slot, changing the slot's verity state in a *second* boot cycle trips
Pixel's rollback/corruption detection.

The fix is to do every write in **one** bootloader session and boot exactly
once:

```bash
fastboot flash avb_custom_key avb_pkmd.bin
fastboot --skip-reboot update update.zip        # writes system/product/vbmeta_system, does NOT boot
fastboot reboot bootloader                       # a MODE switch, not an Android boot
fastboot flash boot magisk_patched.img
fastboot --disable-verity --disable-verification flash vbmeta vbmeta.img
fastboot reboot                                  # the ONE and only boot
```

```mermaid
%%{init: {'theme':'base', 'themeVariables': {
  'fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace',
  'fontSize':'15px',
  'lineColor':'#94a3b8',
  'primaryColor':'#0f172a',
  'primaryTextColor':'#e2e8f0',
  'primaryBorderColor':'#22d3ee',
  'actorBkg':'#0e2a47',
  'actorBorder':'#38bdf8',
  'actorTextColor':'#e0f2fe',
  'actorLineColor':'#475569',
  'signalColor':'#475569',
  'signalTextColor':'#0f172a',
  'messageTextColor':'#0f172a',
  'noteBkgColor':'#083344',
  'noteTextColor':'#a5f3fc',
  'noteBorderColor':'#22d3ee'
}}}%%
sequenceDiagram
    participant H as Host (fastboot)
    participant D as Device
    Note over D: bootloader mode
    H->>D: flash avb_custom_key
    H->>D: update update.zip (--skip-reboot)
    Note right of D: system/product/vbmeta_system written, NOT booted
    H->>D: reboot bootloader
    Note right of D: MODE switch only, slot never marked, /data never provisioned
    H->>D: flash boot (magisk-patched)
    H->>D: flash vbmeta (verity + verification disabled)
    H->>D: reboot
    Note right of D: the single Android boot, into rooted state
```

The insight is that `fastboot reboot bootloader` is a mode switch, not an
Android boot, so it never marks the slot successful and never provisions
userdata. All the state that matters lands before Android ever runs.

## Wall 3: the first-connect adb authorization prompt

Even with root installed, adb still throws the *"Allow USB debugging?"* dialog on
first connect. That is another tap. The fix is to bake your host's key into the
image so the device trusts it before it ever boots. This is where the companion
tool [avbgraft](https://github.com/cpeoples/avbgraft) comes in: it repacks the
factory image to

- set `ro.debuggable=1` in `system`, so `adbd` starts at boot without anyone
  first enabling the Developer-options toggle,
- bake **your** host's adb public key into
  `/product/etc/security/adb_keys` (SELinux-labeled `adb_keys_file`),
- re-sign `system`, `product`, and `vbmeta_system` under a custom AVB key.

Now adb is authorized the instant the device boots. No tap. This is genuine
zero-touch for adb, and it is what lets us drive everything else remotely.

## Wall 4: Magisk's first su grant (the one that almost won)

Here is the wall that ate most of the project. With root installed and adb
pre-authorized, we still could not get `su` for the adb shell without a tap. The
symptoms were confusing, and chasing them taught us how MagiskSU actually
bootstraps itself.

### The stub red herring

On the first boot of a freshly wiped device, the installed Magisk app reported
`versionName=1.0` and showed "please connect to the internet." It looked like
Magisk fundamentally needed a network to finish setup, and for a while we
believed the first su grant simply could not be done offline.

That was wrong, and the reason is worth spelling out because it is a genuine
Magisk-internals gotcha:

- The APK we download from topjohnwu's GitHub (`Magisk-vXX.X.apk`) IS the full
  app. It carries the manager UI in `classes.dex`, plus a tiny (about 70 KB)
  `assets/stub.apk`.
- On first boot of a rooted device with no manager installed, `magiskd`
  **deploys its own bundled `stub.apk`** as the placeholder `com.topjohnwu.magisk`
  (that is the `versionName=1.0`). The stub's job is to fetch the full manager,
  which is why it asks for the internet.
- The fix is entirely offline: `adb install -r Magisk-vXX.X.apk` (the full APK we
  already have and verified) **replaces the stub with the real manager
  instantly, no network**. After that the app shows the normal home screen
  (Ramdisk: Yes, Superuser/Modules/Logs) and the Superuser prompt works offline.

So "Magisk needs a one-time network" was a stub artifact, not a real
constraint. Install the full APK during finalize and the network dependency
disappears.

### The real boundary underneath

Even with the full app installed offline, the adb shell's su request is
**denied by default** because `root_access` does not include ADB out of the box,
and flipping it requires either:

- `magisk --sqlite` (which needs root already, a catch-22), or
- one toggle in the app's Superuser tab (the `[SharedUID] Shell` entry), or
- an approved SuRequest prompt.

This default-deny is MagiskSU's deliberate security boundary: the first
authorization of a new su consumer wants a human. That is the honest core of the
"one tap." Not the stub, not the network, but this single first-grant decision.

### The dead ends for seeding it offline (verified on real hardware)

- `post-fs-data.d` / `service.d` boot scripts run as root at boot, but they
  live in `/data/adb`, which the wipe erases. Gone.
- Hand-dropped modules: same partition, same fate.
- Pre-baking `magisk.db` into the flash: it lands on `/data`. Wiped.
- The only wipe-surviving thing Magisk restores at early init from a protected
  partition is a `sepolicy.rule`, which governs SELinux, not su authorization.
- **`/overlay.d` baked into the boot image.** This one looked like the answer,
  and it cost us a full round-trip on real hardware to disprove. `/overlay.d`
  lives in the boot ramdisk, so it does survive `-w`, and older Magisk lore says
  you can drop `.rc` files and scripts there. So we baked in an
  `overlay.d/init.avbgraft.rc` (a `sys.boot_completed` hook) plus an
  `overlay.d/sbin/avbgraft_seed.sh`, flashed, and watched nothing happen. The
  files were in the ramdisk (confirmed with `magiskboot cpio ls`), but neither
  ran. Reading Magisk v30's actual source (`native/src/init/rootdir.rs`) showed
  why: its overlay `mount_impl` walks every entry and only acts `if
  dest.exists()` - it **bind-mounts over files that are already in the rootfs
  and silently skips anything new**. A brand-new `.rc` there is never imported.
  There is no `.rc`-scanning import step in this version at all. `/overlay.d` is
  a payload-delivery path for Magisk's own `magisk.xz`/`stub.xz`, not a general
  user hook. Dead end.

### The way through: a seed on the re-signed system partition

The breakthrough was flipping the question. Instead of "what hook does Magisk
give us?", ask "what runs as root at boot, survives a wipe, and is loaded by
something we already control?" The answer is Android's own init.

Android init auto-imports **every** `*.rc` under `/system/etc/init`. The system
partition is exactly what avbgraft already re-signs (Wall 3), so we can add files
there and they are covered by our AVB hashtree. Nothing lands on `/data`, so a
`-w` wipe cannot touch it.

The other half of the puzzle was SELinux. `magisk --sqlite` only works from the
`magisk` domain, and the adb shell (`u:r:shell:s0`) is denied. But a Magisk-patched
init **already** execs `magisk --boot-complete` in the `u:r:magisk:s0` domain on
every boot (we confirmed it straight from init's own log):

```text
init: SVC_EXEC service 'exec 26 (/debug_ramdisk/magisk --boot-complete)'
      pid 7186 (uid 0 gid 0+0 context u:r:magisk:s0) started
```

So init can transition into `u:r:magisk:s0` as uid 0. We use the same form. avbgraft
grows a `--seed-rc` flag that bakes two files into the system image:

- `/system/etc/init/avbgraft-seed.rc`, which init auto-imports:

  ```text
  on property:sys.boot_completed=1
      exec u:r:magisk:s0 0 0 -- /system/bin/sh /system/etc/avbgraft_seed.sh
  ```

- `/system/etc/avbgraft_seed.sh` - the seed. It waits for the magisk daemon's db
  to accept writes (a fresh `/data` creates `magisk.db` during early boot, so we
  poll rather than race it), then writes the grant:

  ```sh
  magisk --sqlite "REPLACE INTO settings (key,value) VALUES('root_access',3)"
  magisk --sqlite "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES(2000,2,0,0,0)"
  ```

  `root_access=3` means "Apps and ADB"; the policy row grants uid 2000 (the adb
  shell) the `allow` verdict, forever. It also drops a self-healing copy into
  `/data/adb/service.d` so later boots re-apply the grant even if the db is ever
  reset.

Both files are written into the raw ext4 with `debugfs`, labeled
`u:object_r:system_file:s0`, before avbgraft recomputes the hashtree and re-signs.
Because the image is system-as-root, the on-disk paths are under `/system/`
(the same place the `ro.debuggable` edit lives), a detail that bit us once when
an early version wrote to `/etc` and the rc was never found.

No Magisk fork, no source build, no giving up the signature-pinned official APK.
On the next boot of a freshly wiped device, init imports the rc, execs the seed
as root in the magisk domain, the seed writes the grant into the just-created
`magisk.db`, and `su` works before anything on screen ever appears.

Net result: a freshly wiped Pixel boots to working `su` over adb with **zero
taps**, and it survives reboots (verified: `uid=0` after a fresh wipe, and again
after a subsequent reboot, with the self-heal copy present in `service.d`).

```mermaid
%%{init: {'theme':'base', 'themeVariables': {
  'fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace',
  'fontSize':'15px',
  'lineColor':'#64748b',
  'primaryColor':'#0f172a',
  'primaryTextColor':'#e2e8f0',
  'primaryBorderColor':'#22d3ee',
  'edgeLabelBackground':'#ffffff'
}}}%%
flowchart TD
    A["Fresh boot after -w wipe"]:::start --> B["init imports<br/>/system/etc/init/avbgraft-seed.rc"]:::node
    B --> C{"sys.boot_completed=1"}:::decision
    C --> D["init execs seed as uid 0<br/>in u:r:magisk:s0"]:::active
    D --> E["seed polls until<br/>magisk.db accepts writes"]:::node
    E --> F["write root_access=3<br/>+ allow policy for uid 2000"]:::active
    F --> G["copy self-heal script<br/>into /data/adb/service.d"]:::node
    G --> H["adb shell su -c id -> uid=0<br/>zero taps"]:::win

    classDef node fill:#0f172a,stroke:#334155,stroke-width:1.5px,color:#cbd5e1;
    classDef active fill:#083344,stroke:#22d3ee,stroke-width:2px,color:#a5f3fc;
    classDef start fill:#0e2a47,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe;
    classDef decision fill:#3b2f0b,stroke:#eab308,stroke-width:2px,color:#fde68a;
    classDef win fill:#14432a,stroke:#22c55e,stroke-width:2.5px,color:#bbf7d0;
```

## The alternative: KernelSU / APatch

It is worth being honest that we are swimming upstream against Magisk here.
Magisk was built with a human-approval boundary; we route around it with a
signed system-partition seed. Two other root stacks were designed from the start
for exactly the offline, programmatic provisioning we want.

### KernelSU

[KernelSU](https://kernelsu.org) puts the root implementation **in the kernel**,
not in the boot ramdisk. The grant decision is enforced by a kernel-managed
allowlist rather than by an interactive userspace prompt, so authorizing a uid
is a configuration step, not a per-request approval. A userspace daemon (`ksud`)
handles module and boot-patch work, and the manager app reaches the kernel side
through an ioctl interface (`/dev/ksu_driver`).

- **Grant model:** an allowlist the kernel enforces. You can provision it without
  ever showing a prompt, which is the whole point for CI and fleets.
- **What it needs:** a KernelSU-capable kernel. There are two paths. In **GKI
  mode** you flash a prebuilt GKI kernel that already contains KernelSU (recent
  Pixels are GKI 2.0, kernel 5.10+). In **LKM mode** you keep the stock kernel
  and load `kernelsu.ko` as a module (patched into `init_boot` on Android 13+,
  or `boot`). GKI mode swaps your kernel; LKM mode leaves it in place but tracks
  the KMI version.
- **Wipe behavior:** the root implementation is in the kernel image (`boot` /
  `init_boot`), so nothing depends on `/data`. Zero-tap-on-wipe is native, no
  seed trick required.

### APatch

[APatch](https://github.com/bmax121/APatch) sits between the two: like Magisk it
patches the stock `boot.img` rather than requiring a custom kernel, but like
KernelSU it works at the kernel level. It builds on **KernelPatch**, which
injects a privileged entry point (a "SuperCall" reached through a hijacked
syscall) into the running kernel, so it needs only your stock boot image, not
kernel source. It is a good fit when you want KernelSU-style offline control but
cannot ship a custom kernel.

- **Grant model:** a KernelPatch SuperCall gated by a **SuperKey** you set (newer
  builds also verify the manager signature), configurable without a per-caller
  prompt.
- **What it needs:** a compatible stock kernel image to patch (ARM64, kernel
  3.18-6.12). Broader than KernelSU's GKI-kernel requirement, since it patches
  the image you already have rather than replacing the kernel.
- **Wipe behavior:** the SuperCall is baked into the patched kernel image, so it
  also survives a wipe natively.

### How they compare

| Aspect | Magisk (+ system-partition seed) | KernelSU | APatch |
| --- | --- | --- | --- |
| Grant model | human-approved first grant (we seed it via a signed `/system/etc/init` rc) | kernel-enforced allowlist, offline-first | KernelPatch SuperCall gated by a SuperKey, offline-first |
| What it patches | `boot` / `init_boot` ramdisk (+ we add files to the re-signed `system`) | needs a KernelSU-capable kernel (GKI 2.0 or a patched kernel) | patches the kernel image (Magisk-like flashing) |
| Device breadth | widest, any unlockable Pixel | narrower (kernel-dependent) | broad (kernel-image patch) |
| Zero-tap-on-wipe | yes, via the system-partition seed | native | native |
| Extra moving parts | avbgraft re-sign + a two-line init rc | kernel management | superkey handling |

We keep **Magisk as the default** for its universal device compatibility; the
system-partition seed closes the zero-tap gap without changing stacks or touching
a kernel. If you are standardizing a fleet and your kernels support it,
**KernelSU is the purpose-built choice**, with **APatch** as the middle ground
when you want its allowlist model but must patch a stock kernel image instead of
shipping your own.

## Putting it together

The final `--avbgraft` pipeline, in one hands-off command:

1. Repack the factory image with avbgraft (debuggable + baked adb key +
   the zero-tap seed baked into `/system/etc/init` + re-signed
   system/product/vbmeta_system).
2. Patch `boot`/`init_boot` with the official Magisk patcher.
3. Flash everything in one bootloader session (Wall 2) with a permissive
   top-level `vbmeta` (Wall 1), and boot once.
4. On boot: adb is pre-authorized (Wall 3), init imports our rc and the seed
   grants su (Wall 4), and the Setup Wizard is cleared over adb.

The device ends up avbgraft'd and Magisk-rooted, and `adb shell su -c id`
returns `uid=0` - with nobody touching the screen, even after a full wipe.

The driver ([`root_pixel.sh --avbgraft`](https://github.com/cpeoples/dvma/blob/main/automation/scripts/root_pixel.sh))
and the re-signing tool ([avbgraft](https://github.com/cpeoples/avbgraft)) are
both public if you want to read the exact steps.

## Lessons

- The hard part of "root automation" was never installing root. It was the
  single human-in-the-loop authorization that every serious root solution builds
  in on purpose.
- Beware the stub. A confusing symptom (an app that says "connect to the
  internet") sent us down a "Magisk needs a network" rabbit hole for a while. The
  truth was that `magiskd` deploys its own placeholder stub on first boot, and
  installing the full APK we already had (offline) dissolved the whole problem.
  When a symptom implies a hard constraint, check whether you are even looking at
  the real component first.
- The way past a security boundary is rarely a clever exploit. Here it was
  finding a mechanism the system already trusts (init auto-importing signed
  `/system/etc/init` rc files) and running our own file through it, in the same
  SELinux domain Magisk itself uses.
- Read the source, not just the lore. `/overlay.d` cost us a real flash because
  the old "drop a script there" advice no longer matches Magisk v30, whose
  `rootdir.rs` only overlays files that already exist. `magiskinit` and the init
  bootstage source told us exactly which paths survive a wipe, which get
  imported, and which are silently skipped. That turned a fragile guessing game
  into a deterministic design.
- Pick the right tool for the job. Magisk got us there, but KernelSU/APatch were
  built for this from the start.
