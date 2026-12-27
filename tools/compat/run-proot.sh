#!/bin/sh
# Prototype compat backend runner for Husk.
#
# Optional compat fallback for a raw-svc/static ELF (e.g. Go/Rust static
# binaries) that the nr-tools compat classifier marks as unsupported by Husk's
# own loader. The tracee runs exclusively under the proot guest loader
# (PROOT_LOADER); it must NEVER be stacked with Husk's libld.so, otherwise
# guest and proot loaders double-translate the same ELF. Never use this for
# normal Husk-supported apps — those go through the Husk loader directly.
#
# Usage:
#   run-proot.sh --rootfs DIR [--proot-dir DIR] [--cwd GUEST_PATH] [--] TARGET [ARGS...]
#
# TARGET is a guest-absolute path (e.g. /usr/bin/tool). CWD defaults to /root.
set -eu

usage() {
	printf 'usage: %s --rootfs DIR [--proot-dir DIR] [--cwd GUEST_PATH] [--] TARGET [ARGS...]\n' "$0" >&2
	exit 2
}

ROOTFS=
PROOT_DIR=${HUSK_PROOT_DIR:-/data/user/0/com.linuxhub.myth.husk/files/linux/bench/proot}
CWD=/root

while [ $# -gt 0 ]; do
	case "$1" in
	--rootfs)
		[ $# -ge 2 ] || usage
		ROOTFS=$2
		shift 2
		;;
	--proot-dir)
		[ $# -ge 2 ] || usage
		PROOT_DIR=$2
		shift 2
		;;
	--cwd)
		[ $# -ge 2 ] || usage
		CWD=$2
		shift 2
		;;
	--)
		shift
		break
		;;
	-h|--help)
		usage
		;;
	-*)
		usage
		;;
	*)
		break
		;;
	esac
done

[ -n "$ROOTFS" ] || usage
[ $# -ge 1 ] || usage
[ -x "$PROOT_DIR/proot" ] || {
	printf 'run-proot: missing %s/proot\n' "$PROOT_DIR" >&2
	exit 1
}
[ -f "$PROOT_DIR/loader" ] || {
	printf 'run-proot: missing %s/loader\n' "$PROOT_DIR" >&2
	exit 1
}
[ -d "$ROOTFS" ] || {
	printf 'run-proot: missing rootfs %s\n' "$ROOTFS" >&2
	exit 1
}

TARGET=$1
shift

# Never let a caller's Husk loader environment leak into the proot tracee
# (and never preload the Husk shim into it).
unset NR_ROOTFS NR_LD NR_LIBRARY_PATH LD_PRELOAD

# Exact LinuxHub 2.0 proot flags (prootCommandLegacy, see tools/bench/proot-run.sh).
export LD_LIBRARY_PATH=$PROOT_DIR
export PROOT_LOADER=$PROOT_DIR/loader
export PROOT_TMP_DIR=$ROOTFS/tmp

[ -d "$ROOTFS/tmp" ] || mkdir -p "$ROOTFS/tmp" || {
	printf 'run-proot: cannot create %s/tmp\n' "$ROOTFS" >&2
	exit 1
}

exec "$PROOT_DIR/proot" --link2symlink -0 -r "$ROOTFS" \
	-b /dev -b "$ROOTFS/dev/shm:/dev/shm" -b /proc -b /sys \
	-w "$CWD" "$TARGET" "$@"
