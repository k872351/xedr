//go:build !windows && !unix

package main

func probeDiskFree(path string) (uint64, bool) {
	return 0, false
}
