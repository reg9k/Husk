# Compat backend prototype (`run-proot.sh`)

Status: **prototype, unverified on S22** (Snapdragon 8 Gen 1 / Galaxy S22 Ultra SM-S908N). Flags mirror
the LinuxHub 2.0 `prootCommandLegacy` invocation from `tools/bench/proot-run.sh`,
except that the caller's environment is preserved (Husk loader variables and
`LD_PRELOAD` are cleared) instead of using `env -i` + `/bin/sh -c`.

## What it is

`run-proot.sh` is the optional fallback for guest binaries the nr-tools compat
classifier marks as unsupported by the Husk loader — typically raw-svc/static
ELF (Go, Rust static, etc.). It runs the tracee under proot with the LinuxHub
layout and flags, in place of the Husk loader.

## Usage

```sh
tools/compat/run-proot.sh --rootfs /path/to/rootfs \
  [--proot-dir /path/to/proot] [--cwd /root] [--] /usr/bin/tool [args...]
```

- `TARGET` is a guest-absolute path (e.g. `/usr/bin/tool`), not a host path.
- `--cwd` sets the guest working directory; default `/root`.
- `--proot-dir` defaults to `$HUSK_PROOT_DIR`, then
  `/data/user/0/com.linuxhub.myth.husk/files/linux/bench/proot`.
- Exports `LD_LIBRARY_PATH=$PROOT_DIR`, `PROOT_LOADER=$PROOT_DIR/loader`,
  `PROOT_TMP_DIR=$ROOTFS/tmp`; clears `NR_ROOTFS`, `NR_LD`, `NR_LIBRARY_PATH`
  and `LD_PRELOAD` so the tracee cannot inherit the Husk loader environment.
- Invokes:
  `proot --link2symlink -0 -r "$ROOTFS" -b /dev -b "$ROOTFS/dev/shm:/dev/shm" -b /proc -b /sys -w "$CWD" "$TARGET" "$@"`

## Integration contract

- **Host-side preferred.** LinuxHub should call this from its host process
  (Java/Kotlin or native host code) based on the compat classifier verdict,
  not from inside an already-loaded Husk process.
- **No double translation.** The tracee must use `PROOT_LOADER`, never Husk's
  `libld.so`. Do not launch this script from under the Husk loader, and do not
  load Husk's linker into the guest process. One loader per tracee: proot's
  guest loader or Husk's, never both.
- **Only for classified-unsupported targets.** Normal Husk-supported apps must
  continue to use the Husk loader path.

## Known limitations

- Performance: ptrace-based syscall interception adds heavy overhead.
- Device nodes: `/dev/GPU`, DRM and V4L2 access is not properly mediated;
  hardware-accelerated graphics/camera paths will not work.
- ptrace availability: requires `ptrace` to be permitted for the target (SELinux,
  `yama.ptrace_scope`, seccomp may block it on some builds/devices).
- 32/64-bit and arm64 host assumptions follow the LinuxHub proot binary; no
  additional ABI translation is done here.
- Still unverified on S22 hardware: flags are inherited from the LinuxHub 2.0
  benchmark runner, not re-validated for the compat path.
