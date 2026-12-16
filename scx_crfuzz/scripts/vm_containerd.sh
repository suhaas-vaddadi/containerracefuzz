#!/usr/bin/env bash
# From the Mac: build release in the Lima VM, then run the built-in containerd
# target (containerd -> shim -> runc start, exec and teardown) for <seeds> seeds; any further
# arguments go to `scx_crfuzz containerd` (--resume to continue the last
# campaign, which is otherwise refused; --dir D for another).
#
#   vm_containerd.sh <seeds> [args...]   env: VM [sched-ext], TARGET [/var/tmp/crfuzz-target]
#
# The repo mount is read-only in the VM, so the build goes to $TARGET there
# (on disk: the VM's /tmp is a small tmpfs).
# Results stay in the VM under /tmp/crfuzz-containerd.
set -eu
[ $# -ge 1 ] || { echo "usage: $0 <seeds> [args...]" >&2; exit 2; }
VM=${VM:-sched-ext}
TARGET=${TARGET:-/var/tmp/crfuzz-target}
repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

limactl shell --workdir "$repo" "$VM" -- bash -euc '
seeds=$1 target=$2
shift 2
cargo build --release --target-dir "$target"
sudo "$target/release/scx_crfuzz" containerd --seeds "$seeds" "$@" || rc=$?
f=/tmp/crfuzz-containerd/campaign/findings
echo "findings: $(ls "$f" 2>/dev/null | wc -l) in $f (VM $HOSTNAME)"
exit ${rc:-0}
' _ "$1" "$TARGET" "${@:2}"
