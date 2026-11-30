//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinDosAttrsHidden(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "hidden_probe")
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	pathPtr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := windows.GetFileAttributes(pathPtr)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetFileAttributes(pathPtr, attrs|windows.FILE_ATTRIBUTE_HIDDEN); err != nil {
		t.Fatal(err)
	}
	h, _, ok := winDosAttrs(p)
	if !ok {
		t.Fatal("expected attrs ok")
	}
	if !h {
		t.Fatal("expected hidden=true")
	}
	item := map[string]any{"path": p}
	applyWinDosAttrs(item)
	if item["hidden"] != true {
		t.Fatalf("applyWinDosAttrs hidden=%v", item["hidden"])
	}
}

func TestEvmHiddenAllowed(t *testing.T) {
	if !evmHiddenAllowed("hidden", map[string]any{"hidden": true}) {
		t.Fatal("hidden true should allow")
	}
	if evmHiddenAllowed("hidden", map[string]any{"hidden": false}) {
		t.Fatal("hidden false should deny")
	}
	if evmHiddenAllowed("hidden", map[string]any{}) {
		t.Fatal("missing hidden should deny")
	}
	if !evmHiddenAllowed("", map[string]any{}) {
		t.Fatal("empty filter should allow")
	}
}
