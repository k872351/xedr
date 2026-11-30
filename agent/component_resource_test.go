package main

import (
	"testing"
	"time"
)

func TestBeginComponentWorkRecordsCallsAndSnapshot(t *testing.T) {
	id := "unit-resource-probe"
	componentResourceUsage.Lock()
	delete(componentResourceUsage.items, id)
	componentResourceUsage.Unlock()

	done := beginComponentWork(id)
	time.Sleep(2 * time.Millisecond)
	done()

	snap := componentResourceSnapshot(id)
	if snap["calls_total"] != uint64(1) {
		t.Fatalf("calls_total = %v; want 1", snap["calls_total"])
	}
	if ms, _ := snap["active_ms_total"].(float64); ms <= 0 {
		t.Fatalf("active_ms_total should be > 0, got %v", snap["active_ms_total"])
	}
	if snap["last_activity_at"] == "" {
		t.Fatal("last_activity_at missing")
	}
	if snap["memory_metric"] != "sampled_allocations_estimate" {
		t.Fatalf("unexpected memory_metric %v", snap["memory_metric"])
	}
}
