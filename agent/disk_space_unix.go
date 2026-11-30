//go:build unix

package main

import "golang.org/x/sys/unix"

func probeDiskFree(path string) (uint64, bool) {
	if path == "" {
		return 0, false
	}
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, false
	}
	free := uint64(st.Bavail) * uint64(st.Bsize)
	return free, true
}
