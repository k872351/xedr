//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// winDosAttrs reads Windows DOS attributes for path.
func winDosAttrs(path string) (hidden, system, ok bool) {
	p := strings.TrimSpace(path)
	if p == "" {
		return false, false, false
	}
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
	if err != nil {
		return false, false, false
	}
	hidden = attrs&windows.FILE_ATTRIBUTE_HIDDEN != 0
	system = attrs&windows.FILE_ATTRIBUTE_SYSTEM != 0
	return hidden, system, true
}

func applyWinDosAttrs(item map[string]any) {
	if item == nil {
		return
	}
	p := asString(item["path"])
	h, s, ok := winDosAttrs(p)
	if !ok {
		return
	}
	item["hidden"] = h
	item["system"] = s
}

// collectDriveRootDirs lists one-level directories under C:\ D:\ E:\ with DOS attrs.
// Used so hidden folders like C:\Drivers can be matched by file rules.
func collectDriveRootDirs() []any {
	out := make([]any, 0, 64)
	for _, drive := range []string{`C:\`, `D:\`, `E:\`} {
		entries, err := os.ReadDir(drive)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			name := e.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			p := filepath.Join(drive, name)
			// Keep trailing slash so path_prefixes like C:\Drivers\ / \Drivers\ match.
			if !strings.HasSuffix(p, `\`) {
				p += `\`
			}
			item := map[string]any{
				"name":      name,
				"path":      p,
				"ext":       "",
				"size":      int64(0),
				"size_kb":   0,
				"directory": drive,
				"location":  drive,
				"is_dir":    true,
			}
			applyWinDosAttrs(item)
			if h, _ := item["hidden"].(bool); h {
				item["risk_tags"] = "隐藏目录"
				item["risk_score"] = 55
			}
			out = append(out, item)
			if len(out) >= 200 {
				return out
			}
		}
	}
	return out
}
