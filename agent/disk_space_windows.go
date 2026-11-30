//go:build windows

package main

import (
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func probeDiskFree(path string) (uint64, bool) {
	abs, err := filepath.Abs(path)
	if err != nil || abs == "" {
		return 0, false
	}
	vol := filepath.VolumeName(abs)
	if vol == "" {
		vol = filepath.Dir(abs)
	}
	if len(vol) == 2 && vol[1] == ':' {
		vol += `\`
	}
	p, err := windows.UTF16PtrFromString(vol)
	if err != nil {
		return 0, false
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	getDisk := kernel32.NewProc("GetDiskFreeSpaceExW")
	var free, total, totFree uint64
	r, _, _ := getDisk.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&free)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&totFree)),
	)
	if r == 0 {
		return 0, false
	}
	return free, true
}
