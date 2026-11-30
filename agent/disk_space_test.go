package main

import "testing"

func TestStateDiskAllowsWrite(t *testing.T) {
	old := diskFreeForPath
	t.Cleanup(func() { diskFreeForPath = old })

	diskFreeForPath = func(string) (uint64, bool) { return stateDiskMinFreeBytes, true }
	if !stateDiskAllowsWrite(`C:\tmp`) {
		t.Fatal("exact min free should allow")
	}
	diskFreeForPath = func(string) (uint64, bool) { return stateDiskMinFreeBytes - 1, true }
	if stateDiskAllowsWrite(`C:\tmp`) {
		t.Fatal("below min free should deny")
	}
	diskFreeForPath = func(string) (uint64, bool) { return 0, false }
	if !stateDiskAllowsWrite(`C:\tmp`) {
		t.Fatal("unknown probe should allow")
	}
	if !stateDiskAllowsWrite("") {
		t.Fatal("empty path should allow")
	}
}
