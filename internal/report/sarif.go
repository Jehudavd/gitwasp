package report

import (
	"encoding/json"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Jehudavd/gitwasp/internal/model"
)

const (
	sarifSchemaURL = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion   = "2.1.0"
	toolInfoURI    = "https://github.com/Jehudavd/gitwasp"
)

type sarifReport struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	DefaultConfiguration sarifDefaultConfig `json:"defaultConfiguration"`
	Properties           sarifRuleProps     `json:"properties"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// WriteSARIF encodes res as an OASIS SARIF 2.1.0 JSON report suitable for GitHub Code Scanning.
func WriteSARIF(w io.Writer, res model.ScanResult, toolVersion string) error {
	ruleMap := make(map[string]sarifRule)
	ruleRank := make(map[string]int)
	results := make([]sarifResult, 0, len(res.Findings))

	for _, f := range res.Findings {
		level, secScore := mapSARIFSeverity(f.Severity)
		rank := model.SeverityRank(f.Severity)

		if existingRank, ok := ruleRank[f.RuleID]; !ok || rank > existingRank {
			ruleRank[f.RuleID] = rank
			ruleMap[f.RuleID] = sarifRule{
				ID:                   f.RuleID,
				ShortDescription:     sarifMessage{Text: f.Title},
				DefaultConfiguration: sarifDefaultConfig{Level: level},
				Properties: sarifRuleProps{
					SecuritySeverity: secScore,
					Tags:             []string{"security", "supply-chain"},
				},
			}
		}

		msg := f.Detail
		if f.Snippet != "" {
			msg += "\nCode: " + f.Snippet
		}
		if f.Reference != "" {
			msg += "\nRef: " + f.Reference
		}

		phys := sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: normalizeSARIFURI(f.File)},
		}
		if f.Line >= 1 {
			reg := &sarifRegion{StartLine: f.Line}
			if f.Column >= 1 {
				reg.StartColumn = f.Column
			}
			phys.Region = reg
		}

		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     level,
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: phys}},
		})
	}

	rules := make([]sarifRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool {
		return rules[i].ID < rules[j].ID
	})

	doc := sarifReport{
		Schema:  sarifSchemaURL,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "gitwasp",
					Version:        strings.TrimSpace(toolVersion),
					InformationURI: toolInfoURI,
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func mapSARIFSeverity(s model.Severity) (level, secSeverity string) {
	switch s {
	case model.SeverityCritical:
		return "error", "9.5"
	case model.SeverityHigh:
		return "error", "7.5"
	case model.SeverityMedium:
		return "warning", "5.0"
	case model.SeverityLow:
		return "note", "2.5"
	default:
		return "note", "2.5"
	}
}

func normalizeSARIFURI(raw string) string {
	slash := filepath.ToSlash(strings.TrimSpace(raw))
	slash = strings.TrimPrefix(slash, "./")
	slash = strings.TrimLeft(slash, "/")
	if slash == "" || slash == "." {
		return ".gitwasp"
	}
	return slash
}
