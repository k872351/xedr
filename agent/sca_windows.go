//go:build windows

package main

import (
	"context"
	"log"
	"strings"
	"time"
)

func startSCALoop(ctx context.Context, box *outbox, aid func() string) {
	go func() {
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		runSCA(box, aid)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if integrationEnabled("sca") {
					runSCA(box, aid)
				}
			}
		}
	}()
}

func runSCA(box *outbox, aid func() string) {
	checks := []map[string]any{
		scaCheckFirewall(),
		scaCheckDefenderService(),
		scaCheckGuestAccount(),
	}
	var failed []map[string]any
	for _, c := range checks {
		if c["status"] == "fail" {
			failed = append(failed, c)
		}
	}
	failed = append(failed, runBundledSCA()...)
	if len(failed) == 0 {
		return
	}
	log.Printf("sca: %d failed checks", len(failed))
	box.enqueue(outEvent, 50, map[string]any{
		"agent_id": aid(), "module": "sca", "severity": "medium",
		"title": "SCA 合规检查未通过",
		"detail": map[string]any{"failed": failed, "count": len(failed)},
	})
}

func scaCheckFirewall() map[string]any {
	out, err := runCmd(8*time.Second, "netsh", "advfirewall", "show", "allprofiles", "state")
	ok := err == nil && (containsFold(out, "ON") || containsFold(out, "启用"))
	st := "pass"
	if !ok {
		st = "fail"
	}
	return map[string]any{"id": "sca.firewall", "title": "防火墙开启", "status": st}
}

func scaCheckDefenderService() map[string]any {
	out, err := runCmd(8*time.Second, "sc", "query", "WinDefend")
	ok := err == nil && scaDefenderServiceRunning(out)
	st := "pass"
	if !ok {
		st = "fail"
	}
	return map[string]any{"id": "sca.defender", "title": "Defender 服务运行", "status": st, "evidence": trimEvidence(out)}
}

// scaDefenderServiceRunning parses `sc query WinDefend` STATE line.
func scaDefenderServiceRunning(out string) bool {
	if containsFold(out, "RUNNING") || containsFold(out, "正在运行") || containsFold(out, "运行中") {
		return true
	}
	// STATE : 4  RUNNING（部分区域仅数字）
	for _, line := range splitLines(out) {
		low := toLowerASCII(strings.TrimSpace(line))
		if !strings.Contains(low, "state") {
			continue
		}
		if strings.Contains(low, ": 4") || strings.HasSuffix(low, " 4") || strings.Contains(low, "\t4") {
			return true
		}
	}
	return false
}

func scaCheckGuestAccount() map[string]any {
	out, err := runCmd(8*time.Second, "net", "user", "guest")
	disabled := err == nil && scaGuestAccountDisabled(out)
	// Guest 账户不存在：等同未启用，记为通过
	if err != nil && (containsFold(out, "does not exist") || containsFold(out, "找不到") || containsFold(out, "不存在")) {
		disabled = true
	}
	st := "pass"
	if !disabled {
		st = "fail"
	}
	return map[string]any{"id": "sca.guest", "title": "Guest 账户禁用", "status": st, "evidence": trimEvidence(out)}
}

// scaGuestAccountDisabled parses `net user guest` output.
// English: "Account active … No"；中文常见「帐户启用 … No/否」，不一定出现 disabled/已禁用。
func scaGuestAccountDisabled(out string) bool {
	if out == "" {
		return false
	}
	if containsFold(out, "account disabled") || containsFold(out, "is disabled") ||
		containsFold(out, "已禁用") || containsFold(out, "帐户已禁用") || containsFold(out, "账户已禁用") {
		return true
	}
	for _, line := range splitLines(out) {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		low := toLowerASCII(l)
		isActiveLine := strings.Contains(low, "account active") ||
			strings.Contains(l, "帐户启用") || strings.Contains(l, "账户启用") ||
			strings.Contains(l, "帳號啟用") || strings.Contains(l, "帐户已启用") ||
			strings.Contains(l, "账户已启用")
		if !isActiveLine {
			continue
		}
		// 取行尾状态词
		fields := strings.Fields(l)
		if len(fields) == 0 {
			continue
		}
		tail := toLowerASCII(fields[len(fields)-1])
		switch tail {
		case "no", "false", "0", "否", "禁用", "已禁用":
			return true
		case "yes", "true", "1", "是", "启用", "已启用":
			return false
		}
		if strings.Contains(low, " no") || strings.HasSuffix(low, "\tno") {
			return true
		}
		if strings.Contains(l, "否") {
			return true
		}
	}
	return false
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.Split(s, "\n")
}

func trimEvidence(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 240 {
		return s[:240]
	}
	return s
}

func containsFold(s, sub string) bool {
	return len(sub) > 0 && (len(s) >= len(sub)) && (stringIndexFold(s, sub) >= 0)
}

func stringIndexFold(s, sub string) int {
	// 简化：小写子串
	ls, lsub := toLowerASCII(s), toLowerASCII(sub)
	for i := 0; i+len(lsub) <= len(ls); i++ {
		if ls[i:i+len(lsub)] == lsub {
			return i
		}
	}
	return -1
}

func toLowerASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
