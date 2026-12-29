# Xperia XZs OneClick Root

One-click **temporary root** APK for the Sony Xperia XZs SO-03J on firmware
**41.2.B.0.227** (Android 7.1.1, kernel `3.18.31-perf-gf375602-03370-g9bf9904`,
aarch64).

The app is written in **Kotlin** and packages the CVE-2019-2215 exploit plus a
small root shell daemon as static aarch64 assets. No Java source is used.

The underlying C exploit/adaptation project is
[xperia-xzs-cve-2019-2215-temproot](https://github.com/KanameRana0222/xperia-xzs-cve-2019-2215-temproot).

## Verified target

- Xperia XZs SO-03J, Android 7.1.1, build `41.2.B.0.227`
- Kernel `3.18.31-perf-gf375602-03370-g9bf9904`, KASLR disabled
- Locked bootloader, SELinux enforcing, `ro.secure=1`
- Verified on a real device: fresh boot (Enforcing) -> install APK -> launch
  with `auto_run` -> SELinux set to permissive, root helper runs as
  `uid=0(root)` `u:r:kernel:s0`, `xzs-rootd` root shell available.

This APK is built specifically for the kernel/firmware above. Do not use it on
other builds without re-checking the fixed addresses and binder layout.

## How it works

1. The Kotlin activity copies `xzs-temproot-3.18.31` and `xzs-rootd` from
   assets into the app's private files directory (`/data/user/0/com.xzs.oneclick/files`)
   and marks them executable.
2. It runs `xzs-temproot-3.18.31 --dir <filesDir>` and streams the output to the UI.
3. The exploit:
   - triggers the CVE-2019-2215 binder waitqueue UAF using the Android 7.1.1
     layout (`binder_thread.wait` at `0x48`, `task_list` at `0x50`);
   - arms `thread->wait` with a pending synchronous binder transaction to
     servicemanager while a helper floods servicemanager's async queue;
   - reclaims the freed `kmalloc-512` `binder_thread` with 25 iovecs and gets
     an arbitrary kernel write;
   - writes `selinux_enforcing = 0` (`0xffffffc001cc9e94`);
   - writes `modprobe_path = <filesDir>/xzs_root.sh` (`0xffffffc001a583b8`);
   - triggers `request_module` with an unknown binfmt (falls back to an
     unsupported `socket()` family if app-side exec is denied);
   - the kernel usermodehelper executes the root script as uid 0, which writes
     a proof file, runs an optional root command file and starts `xzs-rootd`.
4. The app connects to `xzs-rootd` on `127.0.0.1:31337` to verify `id` and to
   run arbitrary root commands entered in the UI.

Temporary root is lost on reboot.

## Project layout

```
XperiaXZs-OneClickRoot/
├── app/
│   ├── AndroidManifest.xml
│   ├── assets/
│   │   ├── xzs-temproot-3.18.31   # static aarch64 musl exploit
│   │   └── xzs-rootd              # static aarch64 musl root shell daemon
│   └── src/com/xzs/oneclick/
│       └── MainActivity.kt        # Kotlin UI + orchestration
├── native/
│   ├── xzs-temproot-3.18.31.c
│   └── xzs-rootd.c
├── build.sh
├── XperiaXZs-OneClickRoot.apk     # signed debug APK
└── README.md
```

## Build

Requirements:

- `zig` (`brew install zig`) for static musl aarch64 native binaries
- Android SDK build-tools (default `$HOME/Library/Android/sdk/build-tools/35.0.0`)
- Android platform `android-26` (`android.jar`)
- `kotlinc` (the script auto-detects Android Studio's bundled Kotlin compiler,
  or set `KOTLINC=/path/to/kotlinc`)

```sh
./build.sh
```

This produces `XperiaXZs-OneClickRoot.apk` signed with a local debug keystore.

## Install and use

```sh
adb install -r XperiaXZs-OneClickRoot.apk
```

Open **XZS OneClick Root**, tap **一键提权**. The status line changes to
`状态：临时 Root 已就绪（重启后失效）` and the log shows the exploit proof.

For headless testing:

```sh
adb shell am start -n com.xzs.oneclick/.MainActivity --ez auto_run true
adb logcat -s XzsRoot:*
```

After success a root shell daemon listens on loopback port 31337:

```sh
adb forward tcp:31337 tcp:31337
nc 127.0.0.1 31337
```

The app itself also has a command field (`以 root 执行`) that sends commands to
`xzs-rootd` and displays the output. Additionally, writing commands to
`/data/user/0/com.xzs.oneclick/files/xzs_root_cmd.sh` and re-triggering the
helper executes them as root.

## Notes

- The APK is signed with a generated debug key; it is for research/private use
  on this specific device only.
- The exploit creates a short-lived flood against servicemanager to keep the
  arming transaction unanswered; this is normal for this Android 7.1.1 binder
  variant and only lasts during the run.
- `/data` is mounted `nosuid`, so a setuid `su` binary is not used; `xzs-rootd`
  provides the root shell instead.
