package main

import (
	"os"
	"path/filepath"
	"strings"
)

// splitImagePath 拆服务 ImagePath：`"C:\a.exe" -arg` → exe + args。
func splitImagePath(raw string) (exe, args string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if strings.HasPrefix(s, `"`) {
		rest := s[1:]
		i := strings.Index(rest, `"`)
		if i >= 0 {
			exe = rest[:i]
			args = strings.TrimSpace(rest[i+1:])
			return exe, args
		}
	}
	// 无引号：第一个空格前视为路径（含空格路径时尽量匹配 .exe/.dll/.sys）
	low := strings.ToLower(s)
	for _, ext := range []string{`.exe`, `.dll`, `.sys`, `.com`} {
		if j := strings.Index(low, ext); j >= 0 {
			end := j + len(ext)
			exe = s[:end]
			args = strings.TrimSpace(s[end:])
			return exe, args
		}
	}
	parts := strings.Fields(s)
	if len(parts) == 0 {
		return s, ""
	}
	return parts[0], strings.TrimSpace(strings.TrimPrefix(s, parts[0]))
}

func enrichServiceInstallDetail(d map[string]any, imagePath string) {
	if d == nil {
		return
	}
	exe, args := splitImagePath(imagePath)
	if exe != "" {
		d["service_exe"] = exe
		d["payload_path"] = exe
		d["image"] = exe
		d["matched"] = exe
		d["name"] = filepath.Base(exe)
	}
	if args != "" {
		d["service_args"] = args
	}
	if imagePath != "" {
		d["path"] = imagePath
		d["command_line"] = imagePath
	}
	if exe != "" && taskSuspiciousExecute(exe) {
		d["suspicious_path"] = true
	}
	if exe != "" {
		enrichServiceDirStats(d, exe)
	}
}

// enrichServiceDirStats：目录文件数 / PE 数；独立文件（稀疏目录）拉服务常见于投放落点。
func enrichServiceDirStats(d map[string]any, exe string) {
	dir := filepath.Dir(strings.TrimSpace(exe))
	if dir == "" || dir == "." || dir == string(filepath.Separator) {
		return
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	fileN, peN := 0, 0
	const capN = 128
	for i, e := range ents {
		if i >= capN {
			break
		}
		if e.IsDir() {
			continue
		}
		fileN++
		name := strings.ToLower(e.Name())
		switch {
		case strings.HasSuffix(name, ".exe"), strings.HasSuffix(name, ".dll"),
			strings.HasSuffix(name, ".sys"), strings.HasSuffix(name, ".ocx"),
			strings.HasSuffix(name, ".scr"), strings.HasSuffix(name, ".com"):
			peN++
		}
	}
	d["dir_file_count"] = fileN
	d["dir_pe_count"] = peN
	d["service_dir"] = dir
	// 同目录文件很少 / 几乎只有这一个 PE → 独立文件服务
	lone := (fileN > 0 && fileN <= 3 && peN <= 2) || (peN == 1 && fileN <= 5)
	if lone && !serviceInstallVendorDir(exe) {
		d["lone_file"] = true
	}
}

func enrichServiceInstallEvent(ev map[string]any) {
	if ev == nil {
		return
	}
	d, _ := ev["detail"].(map[string]any)
	if d == nil {
		return
	}
	ip := asString(d["path"])
	if ip == "" {
		return
	}
	svcName := asString(d["name"])
	if svcName != "" {
		d["service_name"] = svcName
	}
	enrichServiceInstallDetail(d, ip)
	exe := asString(d["service_exe"])
	if exe == "" {
		applyServiceInstallSeverity(ev)
		return
	}
	label := asString(d["service_name"])
	if label == "" {
		label = svcName
	}
	ev["summary"] = "服务安装: " + filepath.Base(exe) + " · " + label
	applyServiceInstallSeverity(ev)
}

func serviceInstallSignedValid(st string) bool {
	s := strings.ToLower(strings.TrimSpace(st))
	return s == "valid" || s == "valid signature" || s == "signed" || s == "trusted" || s == "true"
}

func serviceInstallSignedBad(st string) bool {
	s := strings.ToLower(strings.TrimSpace(st))
	if s == "" {
		return false
	}
	return strings.Contains(s, "notsigned") || strings.Contains(s, "unavailable") ||
		strings.Contains(s, "hashmismatch") || strings.Contains(s, "expired") ||
		strings.Contains(s, "nottrusted") || strings.Contains(s, "untrusted") ||
		s == "unsigned" || strings.Contains(s, "未签名")
}

func serviceInstallVendorDir(exe string) bool {
	l := strings.ToLower(filepath.Clean(exe))
	if l == "" {
		return false
	}
	return strings.Contains(l, `\program files\`) ||
		strings.Contains(l, `\program files (x86)\`) ||
		strings.HasPrefix(l, `c:\program files\`) ||
		strings.HasPrefix(l, `c:\program files (x86)\`)
}

// applyServiceInstallSeverity：
// 可疑路径 / 明确未签名 → high；有效签名+厂商目录 → info；有效签名 → medium；其余 → medium。
func applyServiceInstallSeverity(ev map[string]any) {
	if ev == nil {
		return
	}
	d, _ := ev["detail"].(map[string]any)
	if d == nil {
		ev["severity"] = "medium"
		return
	}
	exe := asString(d["service_exe"])
	if exe == "" {
		exe = asString(d["image"])
	}
	if exe == "" {
		exe, _ = splitImagePath(asString(d["path"]))
	}
	signed := asString(d["signed"])
	if signed == "" {
		signed = asString(d["signature_status"])
	}

	lone := d["lone_file"] == true
	switch {
	case d["suspicious_path"] == true:
		ev["severity"] = "high"
		d["severity_reason"] = "suspicious_path"
	case serviceInstallSignedBad(signed):
		ev["severity"] = "high"
		d["severity_reason"] = "unsigned"
	case lone && !serviceInstallSignedValid(signed):
		// 独立文件拉起服务且非明确有效签名 → 高危
		ev["severity"] = "high"
		d["severity_reason"] = "lone_file"
	case serviceInstallSignedValid(signed) && serviceInstallVendorDir(exe):
		ev["severity"] = "info"
		d["severity_reason"] = "signed_vendor"
	case serviceInstallSignedValid(signed) && lone:
		ev["severity"] = "medium"
		d["severity_reason"] = "signed_lone"
	case serviceInstallSignedValid(signed):
		ev["severity"] = "medium"
		d["severity_reason"] = "signed"
	case serviceInstallVendorDir(exe):
		ev["severity"] = "medium"
		d["severity_reason"] = "vendor_dir"
	case lone:
		ev["severity"] = "high"
		d["severity_reason"] = "lone_file"
	default:
		ev["severity"] = "medium"
		d["severity_reason"] = "default"
	}
}
