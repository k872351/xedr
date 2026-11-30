//go:build !windows

package main

func applyWinDosAttrs(item map[string]any) {}

func collectDriveRootDirs() []any { return nil }
