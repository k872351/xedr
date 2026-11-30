package main

import "sync/atomic"

// AG-14: refuse durable outbox growth when the state volume is critically low.
// 64 MiB keeps headroom for WAL checkpoints and crash recovery files.
const stateDiskMinFreeBytes uint64 = 64 << 20

// diskFreeForPath is overridden in tests; production uses platform probeDiskFree.
var diskFreeForPath = probeDiskFree

var diskProtectDrops atomic.Uint64

// stateDiskAllowsWrite reports whether the volume holding path still has enough free space.
// Unknown / unsupported probes return true so collection is not blocked blindly.
func stateDiskAllowsWrite(path string) bool {
	if path == "" {
		return true
	}
	free, ok := diskFreeForPath(path)
	if !ok {
		return true
	}
	return free >= stateDiskMinFreeBytes
}
