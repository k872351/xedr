//go:build windows

package main

import "testing"

func TestEvalSCACheckEmpty(t *testing.T) {
	ok, _ := evalSCACheck(scaCheck{Condition: "all"})
	if !ok {
		t.Fatal("empty rules should pass under all")
	}
}
