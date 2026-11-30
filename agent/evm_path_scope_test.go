package main

import "testing"

func TestPathRootOnlyMatch(t *testing.T) {
	base := `c:\users\public\`
	if !pathRootOnlyMatch(`c:\users\public\drop.exe`, base) {
		t.Fatal("expected root file to match")
	}
	if pathRootOnlyMatch(`c:\users\public\sub\drop.exe`, base) {
		t.Fatal("nested file must not match root-only")
	}
	if pathRootOnlyMatch(`c:\users\public\`, base) {
		t.Fatal("directory itself must not match")
	}
}

func TestPathScopeAllowedRecursiveVsRootOnly(t *testing.T) {
	nested := `C:\Users\Public\sub\a.exe`
	root := `C:\Users\Public\a.exe`
	d := map[string]any{}

	if !pathScopeAllowed([]string{`C:\Users\Public\`}, nested, d) {
		t.Fatal("single trailing slash should match nested paths")
	}
	if !pathScopeAllowed([]string{`C:\Users\Public\`}, root, d) {
		t.Fatal("single trailing slash should match root file")
	}
	if pathScopeAllowed([]string{`C:\Users\Public\\`}, nested, d) {
		t.Fatal("double trailing slash must not match nested paths")
	}
	if !pathScopeAllowed([]string{`C:\Users\Public\\`}, root, d) {
		t.Fatal("double trailing slash should match root file")
	}
	if !pathScopeAllowed(nil, nested, d) {
		t.Fatal("empty prefixes allow all")
	}
}
