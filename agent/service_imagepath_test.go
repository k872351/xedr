package main

import (
	"strings"
	"testing"
)

func TestSplitImagePath(t *testing.T) {
	exe, args := splitImagePath(`"C:\Users\Public\a.exe" -s`)
	if exe != `C:\Users\Public\a.exe` || args != "-s" {
		t.Fatalf("got %q %q", exe, args)
	}
	exe, args = splitImagePath(`C:\Windows\System32\svchost.exe -k netsvcs`)
	if !strings.Contains(exe, "svchost.exe") || args == "" {
		t.Fatalf("got %q %q", exe, args)
	}
}

func TestApplyServiceInstallSeverity(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		signed string
		lone   bool
		want   string
	}{
		{"suspicious", `C:\ProgramData\host\dmservice.exe`, "Valid", false, "high"},
		{"unsigned", `C:\Tools\svc.exe`, "NotSigned", false, "high"},
		{"signed_vendor", `C:\Program Files\Huorong\Sysdiag\bin\HipsDaemon.exe`, "Valid", false, "info"},
		{"signed_other", `C:\Tools\svc.exe`, "Valid", false, "medium"},
		{"vendor_unknown", `C:\Program Files\Foo\bar.exe`, "", false, "medium"},
		{"default", `C:\Tools\svc.exe`, "", false, "medium"},
		{"lone_unsigned", `C:\OddPlace\alone.exe`, "", true, "high"},
		{"lone_signed", `C:\OddPlace\alone.exe`, "Valid", true, "medium"},
	}
	for _, tc := range cases {
		d := map[string]any{"path": tc.path, "name": "svc", "signed": tc.signed}
		exe, _ := splitImagePath(tc.path)
		d["service_exe"] = exe
		if taskSuspiciousExecute(exe) {
			d["suspicious_path"] = true
		}
		if tc.lone {
			d["lone_file"] = true
			d["dir_file_count"] = 1
			d["dir_pe_count"] = 1
		}
		ev := map[string]any{"etype": "win_service_install", "detail": d}
		applyServiceInstallSeverity(ev)
		if got := asString(ev["severity"]); got != tc.want {
			t.Fatalf("%s: severity=%q want %q detail=%v", tc.name, got, tc.want, ev["detail"])
		}
	}
}
