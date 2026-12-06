package scan

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	repoURL     = "https://github.com/rohitgollarahalli/mcpx"
	rulesDocURL = repoURL + "/blob/main/docs/scan-rules.md"
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	srcRootID   = "%SRCROOT%"
)

// RuleHelpURI is the documentation anchor for a rule, used as the SARIF
// helpUri. docs/scan-rules.md has one "## <id> <name>" heading per rule.
func RuleHelpURI(r Rule) string {
	return rulesDocURL + "#" + strings.ToLower(r.ID) + "-" + r.Name
}

// WriteSARIF renders the report as SARIF 2.1.0 so findings show up in
// GitHub code scanning and other static-analysis dashboards. Config files
// inside the current directory are reported relative to it (the repository
// root in CI), which is what GitHub needs to link a result to a file.
func (r *Report) WriteSARIF(w io.Writer) error {
	root, _ := os.Getwd()
	return r.WriteSARIFRoot(w, root)
}

// WriteSARIFRoot is WriteSARIF with an explicit root for relative URIs.
func (r *Report) WriteSARIFRoot(w io.Writer, root string) error {
	level := func(s Severity) string {
		switch {
		case s >= SevHigh:
			return "error"
		case s == SevMedium:
			return "warning"
		default:
			return "note"
		}
	}
	type msg struct {
		Text     string `json:"text"`
		Markdown string `json:"markdown,omitempty"`
	}
	rules := make([]map[string]any, 0, len(Rules))
	index := map[string]int{}
	for i, ru := range Rules {
		index[ru.ID] = i
		uri := RuleHelpURI(ru)
		rules = append(rules, map[string]any{
			"id":                   ru.ID,
			"name":                 ru.Name,
			"shortDescription":     msg{Text: ru.Name},
			"fullDescription":      msg{Text: ru.Summary},
			"help":                 msg{Text: ru.Summary + " How to fix it: " + uri, Markdown: ru.Summary + "\n\n[How to fix it](" + uri + ")"},
			"helpUri":              uri,
			"defaultConfiguration": map[string]string{"level": level(ru.Severity)},
			"properties":           map[string]any{"tags": []string{"security", "mcp"}, "security-severity": securityScore(ru.Severity)},
		})
	}
	results := []map[string]any{}
	for _, f := range r.Findings {
		text := fmt.Sprintf("[%s] server %q", f.Rule, f.Server)
		if f.Tool != "" {
			text += fmt.Sprintf(", tool %q", f.Tool)
		}
		text += fmt.Sprintf(" (%s): %s", f.Location, f.Message)
		if f.Evidence != "" {
			text += " — " + f.Evidence
		}
		loc := map[string]any{
			"logicalLocations": []map[string]string{{"name": f.Tool, "fullyQualifiedName": f.Server + "/" + f.Tool + "#" + f.Location, "kind": "function"}},
		}
		// Code scanning wants a file. Findings always carry their config
		// file; for one that does not, use the first scanned config.
		src := f.Source
		if src == "" && len(r.Configs) > 0 {
			src = r.Configs[0].Path
		}
		if src != "" {
			phys := map[string]any{"artifactLocation": sarifArtifact(src, root)}
			if f.Line > 0 && f.Source != "" {
				phys["region"] = map[string]int{"startLine": f.Line}
			}
			loc["physicalLocation"] = phys
		}
		res := map[string]any{
			"ruleId":              f.RuleID,
			"level":               level(f.Severity),
			"message":             msg{Text: text},
			"locations":           []map[string]any{loc},
			"partialFingerprints": map[string]string{"mcpx/v1": f.RuleID + ":" + f.Server + ":" + f.Tool + ":" + f.Location},
		}
		if i, ok := index[f.RuleID]; ok {
			res["ruleIndex"] = i
		}
		results = append(results, res)
	}
	doc := map[string]any{
		"$schema": sarifSchema,
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": sarifDriver(r.Version, rules)},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

// sarifArtifact turns a config path into a SARIF artifactLocation: a
// root-relative URI with uriBaseId when the file is inside root, a file://
// URI for anything else (such as ~/.cursor/mcp.json).
func sarifArtifact(source, root string) map[string]string {
	abs, err := filepath.Abs(source)
	if err != nil {
		abs = source
	}
	if root != "" {
		if rel, err := filepath.Rel(root, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			u := url.URL{Path: filepath.ToSlash(rel)}
			return map[string]string{"uri": u.EscapedPath(), "uriBaseId": srcRootID}
		}
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}
	if !strings.HasPrefix(u.Path, "/") {
		u.Path = "/" + u.Path // Windows drive paths
	}
	return map[string]string{"uri": u.String()}
}

// securityScore maps a severity onto GitHub's 0-10 security-severity scale.
func securityScore(s Severity) string {
	return [...]string{"1.0", "3.0", "5.5", "8.0", "9.5"}[s]
}

// sarifDriver builds the SARIF tool.driver object. SARIF 2.1.0
// requires semanticVersion to be a SemVer string, so it is only set when the
// version looks like one; the free-form version property is always set.
func sarifDriver(version string, rules any) map[string]any {
	d := map[string]any{
		"name":           "mcpx",
		"version":        version,
		"informationUri": repoURL,
		"rules":          rules,
	}
	if version != "" && version[0] >= '0' && version[0] <= '9' {
		d["semanticVersion"] = version
	}
	return d
}
