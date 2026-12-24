#!/bin/sh
# The SUT: a private containerd (a child of the SUT, so the shim and runc
# inherit the hold), a busybox container with alice's volume, an exec into
# it, then teardown. Each ctr blocks until done: no polling.
set -eu
d="$CRFUZZ_DIR/run"
find "$d" -mindepth 1 -delete  # a mount point: emptied, never removed
mkdir -p "$d/root" "$d/state"
# As /tmp, but emptied with $d: what alice puts in runc's way would stay in /tmp.
mkdir -m 1777 "$d/tmp"
export TMPDIR="$d/tmp"
exec 4>>"$CRFUZZ_DIR/logs/containerd.log"
echo "== $(date)" >&4
# Ready once it logs its boot (its socket is listening by then). Read off a
# FIFO, not polled: a poll loop's syscall count varies run to run, and every
# stat it makes is a held event, so a replay could never match it.
# Unbounded here (sh has no `read -t`, and `timeout` would fork held events):
# a containerd that exits closes the FIFO, one that hangs meets the run's --timeout.
mkfifo "$d/log"
# Not the host's config: a metrics or debug address in it is the system
# containerd's. Without `opt` and `cri`, which would make /opt/containerd and /etc/cni.
printf 'version = 2\ndisabled_plugins = ["io.containerd.internal.v1.opt", "io.containerd.grpc.v1.cri"]\n' >"$d/config.toml"
"$CRFUZZ_CONTAINERD" --config "$d/config.toml" --root "$d/root" --state "$d/state" --address "$d/sock" >"$d/log" 2>&1 &
cpid=$!
trap 'kill "$cpid" 2>/dev/null || true' EXIT
exec 3<"$d/log"
up=
while IFS= read -r l <&3; do
	printf '%s\n' "$l" >&4
	case $l in *"containerd successfully booted"*) up=1 && break ;; esac
done
[ -n "$up" ] || { echo "containerd exited before booting" >&2; exit 1; }
cat <&3 >&4 &
# A cgroup of this worker's own (the mount namespace is the worker's): one
# name for all would be shared at --jobs > 1, one per run would pile up.
ns=$(readlink /proc/self/ns/mnt) # mnt:[4026531841]
ns=${ns#mnt:?}
c() { "$CRFUZZ_CTR" --address "$d/sock" "$@"; }
# --rootfs is a boolean: before ctr 2.4 no flag may follow the path.
c run -d --cgroup "/crfuzz-busy-${ns%?}" --runc-root "$d/runc" \
	--fifo-dir "$d/fifo" \
	--mount "type=bind,src=$CRFUZZ_VOL,dst=/vol,options=rbind:rw" \
	--mount "type=tmpfs,src=tmpfs,dst=/vol/sub,options=size=1m" \
	--rootfs "$CRFUZZ_ROOTFS" busy /bin/busybox sleep 30
c task exec --fifo-dir "$d/fifo" --exec-id x busy /bin/busybox sh -c '/bin/busybox echo exec > /vol/out'
c task delete -f busy
c container delete busy
