#!/bin/sh
# Reset between runs: daemon state and the rootfs and volume the mutator
# rearranged, in place (mount points). `cp -a orig/.` restores each
# directory's own mode too.
set -eu
find "$CRFUZZ_DIR/run" "$CRFUZZ_DIR/rootfs" "$CRFUZZ_VOL" -mindepth 1 -delete
cp -a "$CRFUZZ_DIR/rootfs.orig/." "$CRFUZZ_DIR/rootfs/"
cp -a "$CRFUZZ_DIR/vol.orig/." "$CRFUZZ_VOL/"
