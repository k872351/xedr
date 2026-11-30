package main

import (
	"testing"
)

func TestSCABundleCursorAndDefaultsAG15(t *testing.T) {
	loadSCABundle(map[string]any{
		"version": 3,
		"policies": []any{map[string]any{
			"id": "fixture", "name": "Fixture", "platform": "windows",
			"checks": []any{
				map[string]any{"id": 1, "title": "one", "rules": []any{}},
				map[string]any{"id": 2, "title": "two", "rules": []any{}},
				map[string]any{"id": 3, "title": "three", "rules": []any{}},
			},
		}},
	})
	if scaMaxPerRun() != 48 {
		t.Fatalf("default max checks: %d", scaMaxPerRun())
	}
	checks := []scaCheck{{ID: 1}, {ID: 2}, {ID: 3}}
	if batch := scaNextChecks("fixture", checks, 2); len(batch) != 2 || batch[0].ID != 1 {
		t.Fatalf("first batch: %+v", batch)
	}
	if batch := scaNextChecks("fixture", checks, 2); len(batch) != 1 || batch[0].ID != 3 {
		t.Fatalf("second batch: %+v", batch)
	}
	if batch := scaNextChecks("fixture", checks, 2); len(batch) != 2 || batch[0].ID != 1 {
		t.Fatalf("cursor wrap: %+v", batch)
	}
}