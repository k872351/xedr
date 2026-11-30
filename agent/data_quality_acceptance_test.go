package main

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var collectedAtRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$`)
var rfc3339RE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T`)

func TestInventoryQualitySourceContractAG03(t *testing.T) {
	recordInventoryQuality("contract-probe", 12, nil)
	row := inventoryQualitySnapshot()["contract-probe"]
	for _, key := range []string{"platform", "scope", "observed_at", "status", "completeness", "possible_truncation", "returned", "limit"} {
		if row[key] == nil {
			t.Fatalf("missing %q in inventory quality row: %v", key, row)
		}
	}
	if row["scope"] != "configured_inventory" {
		t.Fatalf("scope: %v", row["scope"])
	}
	observed := asString(row["observed_at"])
	if _, err := time.Parse(time.RFC3339, observed); err != nil {
		t.Fatalf("observed_at not RFC3339: %q (%v)", observed, err)
	}
	if row["completeness"] != string(CompletenessComplete) {
		t.Fatalf("completeness: %v", row["completeness"])
	}
	recordInventoryQuality("contract-probe", 0, nil)
	if row = inventoryQualitySnapshot()["contract-probe"]; row["status"] != "empty" || row["completeness"] != string(CompletenessComplete) {
		t.Fatalf("empty collection: status=%v completeness=%v", row["status"], row["completeness"])
	}
}

func TestInventorySnapshotTimestampsAG03(t *testing.T) {
	p := newInventory(nil).plan("service", "fixture", []any{
		map[string]any{"name": "fixture-svc", "status": "Running"},
	}, true)
	at := asString(p.payload["collected_at"])
	if !collectedAtRE.MatchString(at) {
		t.Fatalf("collected_at format: %q", at)
	}
}

func TestProcessItemKeyConsistencyAG05(t *testing.T) {
	item := map[string]any{
		"pid": 4242, "name": "Fixture.exe", "process_guid": "{GUID}",
		"memory_mb": 99.0,
	}
	p := newInventory(nil).plan("process", "fixture", []any{item}, true)
	keys := p.payload["keys"].([]string)
	if len(keys) != 1 || keys[0] != "{guid}|4242" {
		t.Fatalf("process key: %v", keys)
	}
	// volatile field must not change item hash across plans
	item2 := map[string]any{"pid": 4242, "name": "Fixture.exe", "process_guid": "{GUID}", "memory_mb": 1.0}
	if itemHash(item) != itemHash(item2) {
		t.Fatal("volatile fields must not affect content hash")
	}
}

func TestNetworkItemKeyConsistencyAG06(t *testing.T) {
	item := map[string]any{"proto": "TCP", "local": "10.0.0.1:443", "remote": "10.0.0.2:80", "pid": "42"}
	got := itemKey("network", item, itemHash(item))
	want := "tcp|10.0.0.1:443|10.0.0.2:80|42"
	if got != want {
		t.Fatalf("network key %q, want %q", got, want)
	}
}

func TestFIMDeleteMetadataContractAG07(t *testing.T) {
	ev := fimEvent("fim_delete", fimRoot{Path: t.TempDir(), Label: "L", Severity: "high"},
		fimEntry{Path: `C:\Temp\gone.dll`}, fimEntry{Path: `C:\Temp\gone.dll`, Size: 9, SHA: "old"}, nil)
	d := ev["detail"].(map[string]any)
	if d["source"] != "fim" || d["old_sha256"] != "old" {
		t.Fatalf("delete detail: %v", d)
	}
	for _, forbidden := range []string{"sha256", "size", "mtime"} {
		if _, ok := d[forbidden]; ok {
			t.Fatalf("delete must omit %q", forbidden)
		}
	}
	if ev["severity"] != "medium" {
		t.Fatalf("high delete downgrades severity: %v", ev["severity"])
	}
}

func TestJournalUnifiedSourceFieldsAG08(t *testing.T) {
	event, _, err := parseJournalLine([]byte(`{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1730000000000000","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"accepted auth"}`))
	if err != nil || event == nil {
		t.Fatal(err)
	}
	d := event["detail"].(map[string]any)
	if d["source"] != "linux_journal" || d["platform"] != "linux" || d["channel"] != "sudo" {
		t.Fatalf("journal provenance: %v", d)
	}
	ts := asString(event["ts"])
	if !rfc3339RE.MatchString(ts) {
		t.Fatalf("journal ts: %q", ts)
	}
}

func TestSoftwareItemKeyConsistencyAG09(t *testing.T) {
	item := map[string]any{"name": "Fixture App", "version": "9.0", "arch": "64", "hive": "HKLM", "publisher": "x"}
	got := itemKey("software", item, itemHash(item))
	want := "fixture app|9.0|64|hklm"
	if got != want {
		t.Fatalf("software key %q, want %q", got, want)
	}
}

func TestServiceSnapshotContractAG10(t *testing.T) {
	items := []any{
		map[string]any{"name": "wuauserv", "status": "Running", "start_type": "Auto", "pid": 0},
		map[string]any{"name": "BITS", "status": "Stopped", "start_type": "Manual"},
	}
	p := newInventory(nil).plan("service", "fixture", items, true)
	keys, _ := p.payload["keys"].([]string)
	if len(keys) != len(items) {
		t.Fatalf("keys=%d items=%d", len(keys), len(items))
	}
	for i, it := range items {
		m := it.(map[string]any)
		if keys[i] != strings.ToLower(asString(m["name"])) {
			t.Fatalf("service key[%d]=%q name=%q", i, keys[i], m["name"])
		}
		st := asString(m["status"])
		if st != "Running" && st != "Stopped" {
			t.Fatalf("unexpected status %q", st)
		}
	}
}

func TestInventoryComponentHealthSnapshotShape(t *testing.T) {
	recordComponentObservation("inventory_network", cStateHealthy, "collected 2 items")
	out := inventoryComponentHealthSnapshot([]string{"network", "network", "process", "unknown"})
	if len(out) != 3 {
		t.Fatalf("dedupe or shape: %+v", out)
	}
	for _, row := range out {
		if asString(row["name"]) == "" || asString(row["state"]) == "" {
			t.Fatalf("name/state required: %+v", row)
		}
		if !strings.HasPrefix(asString(row["name"]), "inventory_") {
			t.Fatalf("component id: %v", row["name"])
		}
		if asString(row["state"]) != "UNKNOWN" && asString(row["observed_at"]) == "" {
			t.Fatalf("observed modules must include observed_at: %+v", row)
		}
	}
}