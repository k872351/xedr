package main

import (
	"regexp"
	"strings"
	"sync"
)

type evmRule struct {
	ID                 string   `json:"id"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	Etype              string   `json:"etype"`
	SummaryContains    string   `json:"summary_contains"`
	PathPrefixes       []string `json:"path_prefixes"`
	FileExts           []string `json:"file_exts"`
	Patterns           []string `json:"patterns"`
	Match              string   `json:"match"`
	SignedFilter       string   `json:"signed_filter"`
	HiddenFilter       string   `json:"hidden_filter"`
	ExcludePatterns    []string `json:"exclude_patterns"`
	ParentNameContains string   `json:"parent_name_contains"`
	BuildingBlock      bool     `json:"building_block"`
}

var (
	evmMu    sync.RWMutex
	evmRules []evmRule
	evmRev   string
)

func loadEVMDocument(doc map[string]any) {
	if doc == nil {
		return
	}
	raw, ok := doc["rules"].([]any)
	if !ok {
		return
	}
	var rules []evmRule
	for _, x := range raw {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		pr := stringsFromAnySlice(m["path_prefixes"])
		pats := stringsFromAnySlice(m["patterns"])
		rules = append(rules, evmRule{
			ID: asString(m["id"]), Title: asString(m["title"]), Severity: asString(m["severity"]),
			Etype:           strings.ToLower(asString(m["etype"])),
			SummaryContains: asString(m["summary_contains"]),
			PathPrefixes:    pr, FileExts: stringsFromAnySlice(m["file_exts"]), Patterns: pats, Match: asString(m["match"]),
			SignedFilter:       asString(m["signed_filter"]),
			HiddenFilter:       asString(m["hidden_filter"]),
			ExcludePatterns:    stringsFromAnySlice(m["exclude_patterns"]),
			ParentNameContains: asString(m["parent_name_contains"]),
			BuildingBlock:      m["building_block"] == true,
		})
	}
	evmMu.Lock()
	evmRules = rules
	evmRev = asString(doc["rev"])
	evmMu.Unlock()
	if len(rules) > 0 {
		persistEvmLKG(doc)
	}
}

func evmEvaluate(ev map[string]any) []map[string]any {
	evmMu.RLock()
	rules := append([]evmRule(nil), evmRules...)
	evmMu.RUnlock()
	if len(rules) == 0 {
		return nil
	}
	et := strings.ToLower(asString(ev["etype"]))
	sum := strings.ToLower(asString(ev["summary"]))
	d, _ := ev["detail"].(map[string]any)
	path := strings.ToLower(asString(d["path"]))
	if path == "" {
		path = strings.ToLower(asString(d["image"]))
	}
	var out []map[string]any
	for _, r := range rules {
		if r.Etype != "" && r.Etype != et {
			continue
		}
		if r.SummaryContains != "" && !strings.Contains(sum, strings.ToLower(r.SummaryContains)) {
			continue
		}
		if len(r.PathPrefixes) > 0 && !pathScopeAllowed(r.PathPrefixes, path, d) {
			continue
		}
		if len(r.FileExts) > 0 && !evmFileExtAllowed(r.FileExts, path, d) {
			continue
		}
		if len(r.Patterns) > 0 {
			if !evmPatternsMatch(r, sum, path, d) {
				continue
			}
		}
		if len(r.ExcludePatterns) > 0 && evmExcludeMatch(r, sum, path, d) {
			continue
		}
		if pn := strings.ToLower(r.ParentNameContains); pn != "" {
			parent := strings.ToLower(asString(d["parent_name"]))
			if parent == "" {
				if px, ok := d["process_ext"].(map[string]any); ok {
					parent = strings.ToLower(asString(px["parent_name"]))
				}
			}
			if !strings.Contains(parent, pn) {
				continue
			}
		}
		if r.SignedFilter == "unsigned" || r.SignedFilter == "signed" {
			if !evmSignatureAllowed(r.SignedFilter, d) {
				continue
			}
		}
		if r.HiddenFilter == "hidden" || r.HiddenFilter == "not_hidden" {
			if !evmHiddenAllowed(r.HiddenFilter, d) {
				continue
			}
		}
		sev := r.Severity
		if sev == "" {
			sev = "medium"
		}
		rsrc := "evm"
		idLow := strings.ToLower(r.ID)
		if strings.HasPrefix(idLow, "elastic-") {
			rsrc = "elastic"
		} else if strings.Contains(idLow, ".prot.evm") {
			rsrc = "protections"
		}
		dhit := map[string]any{
			"rule_id": r.ID, "rule_title": r.Title, "title": r.Title,
			"rule_source": rsrc, "source_etype": et,
			"building_block": r.BuildingBlock, "evm_rev": evmRev,
		}
		if sum := strings.TrimSpace(asString(ev["summary"])); sum != "" {
			dhit["source_summary"] = sum
		}
		if d != nil {
			evmCopyDetailFields(dhit, d)
		}
		if asString(dhit["matched"]) == "" {
			dhit["matched"] = evmBuildMatched(dhit, asString(ev["summary"]))
		}
		out = append(out, map[string]any{
			"etype": "evm_hit", "severity": sev,
			"summary": "EVM: " + r.Title,
			"detail":  dhit,
		})
	}
	return out
}

func evmCopyDetailFields(dhit, d map[string]any) {
	if dhit == nil || d == nil {
		return
	}
	if pid := asInt(d["pid"]); pid > 0 {
		dhit["pid"] = pid
	}
	for _, k := range []string{
		"name", "path", "image", "command_line", "parent_name", "process_name",
		"remote", "remote_ip", "domain", "local", "proto", "key", "reg_key",
		"value", "value_name", "operation", "module_name",
		// BITS / 文件 / 签名类字段：否则 EVM「BITS 传输」等命中详情空白
		"job_name", "remote_url", "local_path", "owner", "payload_path",
		"signed", "signer", "sha256", "md5", "sha1", "company", "file_version",
		"user", "entity_id", "parent_entity_id", "ppid", "ext", "size", "size_kb",
		"matched", "share", "status", "channel", "event_id",
	} {
		if v := asString(d[k]); v != "" {
			if _, exists := dhit[k]; !exists || asString(dhit[k]) == "" {
				dhit[k] = d[k]
			}
		}
	}
	if asString(dhit["matched"]) == "" {
		if cmd := asString(d["command_line"]); cmd != "" {
			dhit["matched"] = cmd
		}
	}
}

func evmBuildMatched(dhit map[string]any, summary string) string {
	var parts []string
	if s := strings.TrimSpace(summary); s != "" {
		parts = append(parts, s)
	}
	if job := asString(dhit["job_name"]); job != "" {
		parts = append(parts, "job="+job)
	}
	if url := asString(dhit["remote_url"]); url != "" {
		parts = append(parts, url)
	}
	if lp := asString(dhit["local_path"]); lp != "" {
		parts = append(parts, lp)
	}
	if rm := asString(dhit["remote"]); rm != "" {
		line := rm
		if dom := asString(dhit["domain"]); dom != "" {
			line += " (" + dom + ")"
		}
		parts = append(parts, line)
	}
	k := asString(dhit["reg_key"])
	if k == "" {
		k = asString(dhit["key"])
	}
	if k != "" {
		parts = append(parts, k)
	} else if p := asString(dhit["path"]); p != "" {
		parts = append(parts, p)
	}
	if cmd := asString(dhit["command_line"]); cmd != "" {
		parts = append(parts, cmd)
	}
	return strings.TrimSpace(strings.Join(parts, " · "))
}

func evmProcessTrusted(d map[string]any) bool {
	signed := strings.ToLower(asString(d["signed"]))
	if signed == "valid" || signed == "true" {
		return true
	}
	if px, ok := d["process_ext"].(map[string]any); ok {
		if strings.EqualFold(asString(px["reputation"]), "trusted") {
			return true
		}
		if cs, ok := px["code_signature"].(map[string]any); ok && cs["trusted"] == true {
			return true
		}
	}
	return false
}

func evmSignatureAllowed(filter string, detail map[string]any) bool {
	status := strings.ToLower(strings.TrimSpace(asString(detail["signed"])))
	if status == "" {
		if ext, ok := detail["process_ext"].(map[string]any); ok {
			if sig, ok := ext["code_signature"].(map[string]any); ok && sig["trusted"] == true {
				status = "valid"
			} else {
				status = strings.ToLower(strings.TrimSpace(asString(ext["reputation"])))
			}
		}
	}
	if status == "" || status == "unknown" || status == "undefined" || status == "n/a" || status == "-" {
		return false
	}
	valid := status == "valid" || status == "valid signature" || status == "signed" || status == "trusted" || status == "true"
	if filter == "signed" {
		return valid
	}
	if filter != "unsigned" || valid {
		return false
	}
	return status == "unsigned" || status == "notsigned" || status == "hashmismatch" || status == "nottrusted" || status == "incompatible" || status == "untrusted" || strings.Contains(status, "expired")
}

func evmHiddenAllowed(filter string, detail map[string]any) bool {
	sf := strings.ToLower(strings.TrimSpace(filter))
	if sf == "" || sf == "any" {
		return true
	}
	v, ok := detail["hidden"]
	if !ok {
		return false
	}
	hidden, ok := v.(bool)
	if !ok {
		switch t := v.(type) {
		case string:
			hidden = strings.EqualFold(t, "true") || t == "1"
			ok = true
		case float64:
			hidden = t != 0
			ok = true
		case int:
			hidden = t != 0
			ok = true
		}
	}
	if !ok {
		return false
	}
	if sf == "hidden" {
		return hidden
	}
	if sf == "not_hidden" {
		return !hidden
	}
	return true
}

func evmFileExtAllowed(allowed []string, path string, detail map[string]any) bool {
	ext := strings.ToLower(strings.TrimSpace(asString(detail["ext"])))
	ext = strings.TrimPrefix(ext, ".")
	if ext == "" {
		base := strings.ToLower(strings.ReplaceAll(path, "/", "\\"))
		if i := strings.LastIndex(base, "\\"); i >= 0 {
			base = base[i+1:]
		}
		if i := strings.LastIndex(base, "."); i >= 0 && i < len(base)-1 {
			ext = base[i+1:]
		}
	}
	if ext == "" {
		return false
	}
	for _, candidate := range allowed {
		candidate = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(candidate), "."))
		if candidate == ext {
			return true
		}
	}
	return false
}

func evmExcludeMatch(r evmRule, sum, path string, d map[string]any) bool {
	blob := evmMatchBlob(sum, path, d)
	for _, p := range r.ExcludePatterns {
		p = strings.TrimSpace(p)
		if p != "" && strings.Contains(blob, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func evmMatchBlob(sum, path string, d map[string]any) string {
	b := sum + "\n" + path + "\n" + strings.ToLower(asString(d["command_line"]))
	b += "\n" + strings.ToLower(asString(d["process_name"]))
	b += "\n" + strings.ToLower(asString(d["name"]))
	b += "\n" + strings.ToLower(asString(d["module_name"]))
	b += "\n" + strings.ToLower(asString(d["image"]))
	if px, ok := d["process_ext"].(map[string]any); ok {
		b += "\n" + strings.ToLower(asString(px["parent_name"]))
		b += "\n" + strings.ToLower(asString(px["parent_path"]))
		b += "\n" + strings.ToLower(asString(px["grandparent_name"]))
		b += "\n" + strings.ToLower(asString(px["path"]))
		b += "\n" + strings.ToLower(asString(px["reputation"]))
		if anc, ok := px["ancestry"].([]any); ok {
			for _, x := range anc {
				if m, ok := x.(map[string]any); ok {
					b += "\n" + strings.ToLower(asString(m["path"]))
				}
			}
		}
	}
	b += "\n" + strings.ToLower(asString(d["parent_path"]))
	return b
}

// pathRootOnlyMatch mirrors backend.agent_rules._path_root_only_match:
// base must end with "\"; path must be base + filename with no further "\".
func pathRootOnlyMatch(pathLine, base string) bool {
	line := strings.ToLower(strings.ReplaceAll(pathLine, "/", "\\"))
	b := strings.ToLower(strings.ReplaceAll(base, "/", "\\"))
	if line == "" || b == "" {
		return false
	}
	if !strings.HasSuffix(b, "\\") {
		b += "\\"
	}
	if !strings.HasPrefix(line, b) {
		return false
	}
	rest := line[len(b):]
	return rest != "" && !strings.Contains(rest, "\\")
}

// pathChildrenOnlyMatch: under base, and at least one more subdirectory level
// (subdir\file — at least two non-empty path segments after base).
func pathChildrenOnlyMatch(pathLine, base string) bool {
	line := strings.ToLower(strings.ReplaceAll(pathLine, "/", "\\"))
	b := strings.ToLower(strings.ReplaceAll(base, "/", "\\"))
	if line == "" || b == "" {
		return false
	}
	if !strings.HasSuffix(b, "\\") {
		b += "\\"
	}
	if !strings.HasPrefix(line, b) {
		return false
	}
	rest := line[len(b):]
	parts := 0
	for _, p := range strings.Split(rest, "\\") {
		if p != "" {
			parts++
		}
	}
	return parts >= 2
}

// pathScopeAllowed mirrors backend.agent_rules._path_scope_allowed.
// Drive prefixes use HasPrefix (recursive).
// Trailing "\\" (e.g. C:\Users\Public\\) → root-only.
// Trailing "\*" (e.g. C:\Users\Public\*) → children-only (not root files).
func pathScopeAllowed(prefixes []string, path string, d map[string]any) bool {
	if len(prefixes) == 0 {
		return true
	}
	blob := evmMatchBlob("", path, d)
	normPath := strings.ToLower(strings.ReplaceAll(path, "/", "\\"))
	for _, p := range prefixes {
		pref := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "/", "\\"))
		if pref == "" {
			continue
		}
		// Children-only: C:\Users\Public\*
		if strings.HasSuffix(pref, "\\*") || (strings.HasSuffix(pref, "*") && strings.Contains(pref, "\\")) {
			base := strings.TrimRight(strings.TrimSuffix(pref, "*"), "\\") + "\\"
			if pathChildrenOnlyMatch(normPath, base) {
				return true
			}
			for _, line := range strings.Split(blob, "\n") {
				if pathChildrenOnlyMatch(line, base) {
					return true
				}
			}
			continue
		}
		// Root-only: trailing double-backslash.
		if strings.HasSuffix(pref, "\\\\") {
			base := strings.TrimRight(pref, "\\") + "\\"
			if pathRootOnlyMatch(normPath, base) {
				return true
			}
			for _, line := range strings.Split(blob, "\n") {
				if pathRootOnlyMatch(line, base) {
					return true
				}
			}
			continue
		}
		if len(pref) >= 3 && pref[1] == ':' && pref[2] == '\\' {
			if strings.HasPrefix(normPath, pref) || strings.Contains(blob, pref) {
				return true
			}
			continue
		}
		frag := pref
		if !strings.HasPrefix(frag, "\\") {
			frag = "\\" + strings.Trim(frag, "\\")
		}
		if strings.Contains(blob, pref) || strings.Contains(blob, frag) {
			return true
		}
	}
	return false
}

func evmPatternsMatch(r evmRule, sum, path string, d map[string]any) bool {
	blob := evmMatchBlob(sum, path, d)
	for _, p := range r.Patterns {
		p = strings.TrimSpace(p)
		if p == "" || p == "*" {
			return true
		}
		if r.Match == "regex" {
			re, err := regexp.Compile("(?i)" + p)
			if err == nil && re.MatchString(blob) {
				return true
			}
			continue
		}
		if strings.Contains(blob, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func loadEmbeddedEVM() {
	loadEVMDocument(map[string]any{
		"rev": "embedded",
		"rules": []any{
			map[string]any{
				"id": "evm.embed.lsass", "title": "LSASS 访问", "severity": "high",
				"etype": "process_access", "summary_contains": "lsass",
			},
			map[string]any{
				"id": "evm.embed.ps_enc", "title": "PowerShell 编码", "severity": "high",
				"etype": "", "summary_contains": "",
				"patterns": []any{"-enc ", "frombase64string"}, "match": "substring",
			},
		},
	})
}
