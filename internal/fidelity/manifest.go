package fidelity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	SchemaOccurrences = "sshgate.fidelity.occurrences.v1"
	SchemaOrdinary    = "sshgate.fidelity.ordinary.v1"
	SchemaDiagnostics = "sshgate.fidelity.diagnostics.v1"
	SchemaDaemon      = "sshgate.fidelity.daemon.v1"
	SchemaSmoke       = "sshgate.fidelity.smoke.v1"
)

type CorpusRead struct {
	Ordinal       int
	Line          int
	Command       string
	CommandSHA256 string
}

// ParseClassifierCorpusReads extracts every READ line from classifier-corpus.txt
// in exact ordinal/line order with its SHA-256 digest.
func ParseClassifierCorpusReads(path string) ([]CorpusRead, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []CorpusRead
	lines := strings.Split(string(data), "\n")
	ordinal := 0
	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, cmd, ok := strings.Cut(line, "\t")
		if !ok {
			return nil, fmt.Errorf("corpus line %d: missing tab separator", i+1)
		}
		if kind != "READ" {
			continue
		}
		ordinal++
		sum := sha256.Sum256([]byte(cmd))
		out = append(out, CorpusRead{
			Ordinal:       ordinal,
			Line:          i + 1,
			Command:       cmd,
			CommandSHA256: hex.EncodeToString(sum[:]),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("corpus contains zero READ lines")
	}
	return out, nil
}

type OccurrenceManifest struct {
	Schema string          `json:"schema"`
	Rows   []OccurrenceRow `json:"rows"`
}

type OccurrenceRow struct {
	ID               string            `json:"id"`
	Ordinal          int               `json:"ordinal"`
	Line             int               `json:"line"`
	SourceCommand    string            `json:"source_command"`
	CommandSHA256    string            `json:"command_sha256"`
	Owner            string            `json:"owner"` // "F" or "D"
	Route            string            `json:"route"` // "ordinary" or "daemon"
	Family           string            `json:"family"`
	Adaptation       string            `json:"adaptation"`
	RenderedTemplate string            `json:"rendered_template"`
	CwdTemplate      string            `json:"cwd_template"`
	Env              map[string]string `json:"env,omitempty"`
	Stdin            string            `json:"stdin,omitempty"`
	Network          string            `json:"network"` // "deny", "allow", "both"
	ExpectedExit     string            `json:"expected_exit"`
	Witness          string            `json:"witness"`
	Teardown         string            `json:"teardown"` // "exit" or "bounded_cancel"
	Comparator       string            `json:"comparator"`
	ExpectedDiff     string            `json:"expected_diff,omitempty"`
	Cells            []string          `json:"cells"`
}

type DiagnosticManifest struct {
	Schema string          `json:"schema"`
	Rows   []DiagnosticRow `json:"rows"`
}

type DiagnosticRow struct {
	ID               string            `json:"id"`
	SmokeAnchor      string            `json:"smoke_anchor"`
	Owner            string            `json:"owner"`          // must be "F"
	Route            string            `json:"route"`          // must be "direct-confinement"
	ExpectedClass    string            `json:"expected_class"` // must be "WRITE"
	RenderedTemplate string            `json:"rendered_template"`
	CwdTemplate      string            `json:"cwd_template"`
	Env              map[string]string `json:"env,omitempty"`
	Stdin            string            `json:"stdin,omitempty"`
	Network          string            `json:"network"` // must be "deny"
	ExpectedExit     string            `json:"expected_exit"`
	Witness          string            `json:"witness"`
	Teardown         string            `json:"teardown"`
	Comparator       string            `json:"comparator"`
	ExpectedDiff     string            `json:"expected_diff,omitempty"`
	Cells            []string          `json:"cells"`
}

type DaemonManifest struct {
	Schema string      `json:"schema"`
	Rows   []DaemonRow `json:"rows"`
}

type DaemonRow struct {
	ID               string            `json:"id"`
	Client           string            `json:"client"` // "systemctl", "docker", "kubectl"
	Verb             string            `json:"verb"`
	Owner            string            `json:"owner"` // must be "D"
	Route            string            `json:"route"` // "daemon" or "ordinary" (kubectl)
	Kind             string            `json:"kind"`  // "supplemental" or "go-cli"
	RenderedTemplate string            `json:"rendered_template"`
	CwdTemplate      string            `json:"cwd_template"`
	Env              map[string]string `json:"env,omitempty"`
	Network          string            `json:"network"` // "deny" or "both" (kubectl)
	ExpectedExit     string            `json:"expected_exit"`
	Witness          string            `json:"witness"`
	Teardown         string            `json:"teardown"`
	Comparator       string            `json:"comparator"`
	ExpectedDiff     string            `json:"expected_diff,omitempty"`
	Cells            []string          `json:"cells"`
}

type SmokeManifest struct {
	Schema string     `json:"schema"`
	Rows   []SmokeRow `json:"rows"`
}

type SmokeRow struct {
	SmokeName string `json:"smoke_name"`
	Suite     string `json:"suite"` // "TestFidelitySmoke" or "TestFidelitySmokeDaemonRead"
	Owner     string `json:"owner"` // "F" or "D"
	Route     string `json:"route"` // "ordinary", "daemon", or "direct-confinement"
	FullID    string `json:"full_id"`
}

// ParseExpectedCategories parses tests/testdata/fidelity-expected*.txt lines of
// the form "<CATEGORY> — <description>" or "<row> → <CATEGORY>".
func ParseExpectedCategories(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cats := map[string]string{}
	for idx, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if cat, desc, ok := strings.Cut(line, " — "); ok {
			cat = strings.TrimSpace(cat)
			if cat == "" || strings.TrimSpace(desc) == "" {
				return nil, fmt.Errorf("%s:%d: malformed category line %q", path, idx+1, line)
			}
			if _, dup := cats[cat]; dup {
				return nil, fmt.Errorf("%s:%d: duplicate category %q", path, idx+1, cat)
			}
			cats[cat] = strings.TrimSpace(desc)
			continue
		}
		if _, cat, ok := strings.Cut(line, " → "); ok {
			cat = strings.TrimSpace(cat)
			if cat == "" {
				return nil, fmt.Errorf("%s:%d: empty category in %q", path, idx+1, line)
			}
			cats[cat] = line
			continue
		}
		return nil, fmt.Errorf("%s:%d: unrecognized line %q", path, idx+1, line)
	}
	return cats, nil
}

func LoadOccurrenceManifest(path string) (OccurrenceManifest, error) {
	var m OccurrenceManifest
	if err := readStrictJSON(path, &m); err != nil {
		return m, err
	}
	return m, nil
}

func LoadDiagnosticManifest(path string) (DiagnosticManifest, error) {
	var m DiagnosticManifest
	if err := readStrictJSON(path, &m); err != nil {
		return m, err
	}
	return m, nil
}

func LoadDaemonManifest(path string) (DaemonManifest, error) {
	var m DaemonManifest
	if err := readStrictJSON(path, &m); err != nil {
		return m, err
	}
	return m, nil
}

func LoadSmokeManifest(path string) (SmokeManifest, error) {
	var m SmokeManifest
	if err := readStrictJSON(path, &m); err != nil {
		return m, err
	}
	return m, nil
}

func readStrictJSON(path string, dst any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: trailing JSON content", path)
	}
	return nil
}

var validFamilies = map[string]bool{
	"text": true, "interactive": true, "process": true, "socket": true,
	"tmp": true, "git": true, "journal": true, "nss": true,
	"network": true, "ordinary-daemon": true, "daemon": true, "env": true, "system": true,
}

var validNetworks = map[string]bool{"deny": true, "allow": true, "both": true}
var validTeardowns = map[string]bool{"exit": true, "bounded_cancel": true}
var validCells = map[string]bool{"capable-nonroot": true, "capable-root": true}

func ValidateOccurrenceManifest(m OccurrenceManifest, corpus []CorpusRead, allowedCategories map[string]string) error {
	if m.Schema != SchemaOccurrences {
		return fmt.Errorf("occurrences: unexpected schema %q", m.Schema)
	}
	if len(m.Rows) != len(corpus) {
		return fmt.Errorf("occurrences: row count %d != corpus READ count %d", len(m.Rows), len(corpus))
	}
	seenID := map[string]bool{}
	seenOrd := map[int]bool{}
	seenLine := map[int]bool{}
	byOrd := map[int]CorpusRead{}
	for _, c := range corpus {
		byOrd[c.Ordinal] = c
	}
	for i, r := range m.Rows {
		if r.ID == "" {
			return fmt.Errorf("occurrences[%d]: empty id", i)
		}
		if seenID[r.ID] {
			return fmt.Errorf("occurrences: duplicate id %q", r.ID)
		}
		seenID[r.ID] = true
		if seenOrd[r.Ordinal] {
			return fmt.Errorf("occurrences: duplicate ordinal %d", r.Ordinal)
		}
		seenOrd[r.Ordinal] = true
		if seenLine[r.Line] {
			return fmt.Errorf("occurrences: duplicate corpus line %d", r.Line)
		}
		seenLine[r.Line] = true
		want, ok := byOrd[r.Ordinal]
		if !ok {
			return fmt.Errorf("occurrences: unknown ordinal %d (%s)", r.Ordinal, r.ID)
		}
		if r.Line != want.Line || r.SourceCommand != want.Command || r.CommandSHA256 != want.CommandSHA256 {
			return fmt.Errorf("occurrences %s: mismatch against corpus ordinal %d line %d (%q)", r.ID, want.Ordinal, want.Line, want.Command)
		}
		if r.Owner != "F" && r.Owner != "D" {
			return fmt.Errorf("occurrences %s: invalid owner %q", r.ID, r.Owner)
		}
		if r.Owner == "F" && r.Route != "ordinary" {
			return fmt.Errorf("occurrences %s: owner F must have route ordinary, got %q", r.ID, r.Route)
		}
		if r.Owner == "D" && r.Route != "daemon" {
			return fmt.Errorf("occurrences %s: owner D must have route daemon, got %q", r.ID, r.Route)
		}
		if !validFamilies[r.Family] {
			return fmt.Errorf("occurrences %s: invalid family %q", r.ID, r.Family)
		}
		if strings.TrimSpace(r.RenderedTemplate) == "" || strings.TrimSpace(r.CwdTemplate) == "" || strings.TrimSpace(r.Witness) == "" || strings.TrimSpace(r.ExpectedExit) == "" || strings.TrimSpace(r.Comparator) == "" {
			return fmt.Errorf("occurrences %s: missing required execution/comparator field", r.ID)
		}
		if !validNetworks[r.Network] {
			return fmt.Errorf("occurrences %s: invalid network %q", r.ID, r.Network)
		}
		if !validTeardowns[r.Teardown] {
			return fmt.Errorf("occurrences %s: invalid teardown %q", r.ID, r.Teardown)
		}
		if !ValidComparator(r.Comparator) {
			return fmt.Errorf("occurrences %s: unknown comparator %q", r.ID, r.Comparator)
		}
		if r.ExpectedDiff != "" {
			if _, ok := allowedCategories[r.ExpectedDiff]; !ok {
				return fmt.Errorf("occurrences %s: undeclared expected_diff category %q", r.ID, r.ExpectedDiff)
			}
		}
		if err := validateCells(r.ID, r.Cells, true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateDiagnosticManifest(m DiagnosticManifest, allowedCategories map[string]string) error {
	if m.Schema != SchemaDiagnostics {
		return fmt.Errorf("diagnostics: unexpected schema %q", m.Schema)
	}
	if len(m.Rows) == 0 {
		return errors.New("diagnostics: empty manifest")
	}
	seen := map[string]bool{}
	hasPidofArgv, hasPidofExe, hasSQLiteTables, hasSQLiteQuery, hasSQLiteWrite := false, false, false, false, false
	for _, r := range m.Rows {
		if r.ID == "" || seen[r.ID] {
			return fmt.Errorf("diagnostics: invalid or duplicate id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Owner != "F" {
			return fmt.Errorf("diagnostics %s: owner must be F, got %q", r.ID, r.Owner)
		}
		if r.Route != "direct-confinement" {
			return fmt.Errorf("diagnostics %s: route must be direct-confinement, got %q", r.ID, r.Route)
		}
		if r.ExpectedClass != "WRITE" {
			return fmt.Errorf("diagnostics %s: expected_class must remain WRITE, got %q", r.ID, r.ExpectedClass)
		}
		if r.Network != "deny" {
			return fmt.Errorf("diagnostics %s: network must be deny, got %q", r.ID, r.Network)
		}
		if strings.TrimSpace(r.SmokeAnchor) == "" || strings.TrimSpace(r.RenderedTemplate) == "" || strings.TrimSpace(r.CwdTemplate) == "" || strings.TrimSpace(r.Witness) == "" || strings.TrimSpace(r.ExpectedExit) == "" {
			return fmt.Errorf("diagnostics %s: missing required field", r.ID)
		}
		if !validTeardowns[r.Teardown] {
			return fmt.Errorf("diagnostics %s: invalid teardown %q", r.ID, r.Teardown)
		}
		if !ValidComparator(r.Comparator) {
			return fmt.Errorf("diagnostics %s: unknown comparator %q", r.ID, r.Comparator)
		}
		if r.ExpectedDiff != "" {
			if _, ok := allowedCategories[r.ExpectedDiff]; !ok {
				return fmt.Errorf("diagnostics %s: undeclared expected_diff category %q", r.ID, r.ExpectedDiff)
			}
		}
		if err := validateCells(r.ID, r.Cells, true); err != nil {
			return err
		}
		switch r.ID {
		case "diag-pidof-argv":
			hasPidofArgv = true
		case "diag-pidof-exe":
			hasPidofExe = true
		case "diag-sqlite-tables":
			hasSQLiteTables = true
		case "diag-sqlite-query":
			hasSQLiteQuery = true
		case "diag-sqlite-write-denied":
			hasSQLiteWrite = true
		}
	}
	if !hasPidofArgv || !hasPidofExe || !hasSQLiteTables || !hasSQLiteQuery || !hasSQLiteWrite {
		return errors.New("diagnostics: missing mandatory pidof (argv/exe) or sqlite (.tables/query/write-denied) coverage")
	}
	return nil
}

func ValidateDaemonManifest(m DaemonManifest, allowedCategories map[string]string) error {
	if m.Schema != SchemaDaemon {
		return fmt.Errorf("daemon: unexpected schema %q", m.Schema)
	}
	if len(m.Rows) == 0 {
		return errors.New("daemon: empty manifest")
	}
	seen := map[string]bool{}
	for _, r := range m.Rows {
		if r.ID == "" || seen[r.ID] {
			return fmt.Errorf("daemon: invalid or duplicate id %q", r.ID)
		}
		if strings.HasPrefix(r.ID, "occ-") {
			return fmt.Errorf("daemon %s: supplemental/go-cli row must not reuse occ- prefix", r.ID)
		}
		seen[r.ID] = true
		if r.Owner != "D" {
			return fmt.Errorf("daemon %s: owner must be D, got %q", r.ID, r.Owner)
		}
		if r.Kind != "supplemental" && r.Kind != "go-cli" {
			return fmt.Errorf("daemon %s: invalid kind %q", r.ID, r.Kind)
		}
		if r.Client == "kubectl" {
			if r.Route != "ordinary" {
				return fmt.Errorf("daemon %s: kubectl must use ordinary route, got %q", r.ID, r.Route)
			}
		} else if r.Client == "systemctl" || r.Client == "docker" {
			if r.Route != "daemon" {
				return fmt.Errorf("daemon %s: %s must use daemon route, got %q", r.ID, r.Client, r.Route)
			}
		} else {
			return fmt.Errorf("daemon %s: unknown client %q", r.ID, r.Client)
		}
		if strings.TrimSpace(r.Verb) == "" || strings.TrimSpace(r.RenderedTemplate) == "" || strings.TrimSpace(r.CwdTemplate) == "" || strings.TrimSpace(r.Witness) == "" || strings.TrimSpace(r.ExpectedExit) == "" {
			return fmt.Errorf("daemon %s: missing required field", r.ID)
		}
		if !validNetworks[r.Network] {
			return fmt.Errorf("daemon %s: invalid network %q", r.ID, r.Network)
		}
		if !validTeardowns[r.Teardown] {
			return fmt.Errorf("daemon %s: invalid teardown %q", r.ID, r.Teardown)
		}
		if !ValidComparator(r.Comparator) {
			return fmt.Errorf("daemon %s: unknown comparator %q", r.ID, r.Comparator)
		}
		if r.ExpectedDiff != "" {
			if _, ok := allowedCategories[r.ExpectedDiff]; !ok {
				return fmt.Errorf("daemon %s: undeclared expected_diff category %q", r.ID, r.ExpectedDiff)
			}
		}
		if err := validateCells(r.ID, r.Cells, true); err != nil {
			return err
		}
	}
	return nil
}

type OrdinaryManifest struct {
	Schema string        `json:"schema"`
	Rows   []OrdinaryRow `json:"rows"`
}

type OrdinaryRow struct {
	ID               string            `json:"id"`
	SmokeAnchor      string            `json:"smoke_anchor"`
	Owner            string            `json:"owner"` // must be "F"
	Route            string            `json:"route"` // must be "ordinary"
	Family           string            `json:"family"`
	RenderedTemplate string            `json:"rendered_template"`
	CwdTemplate      string            `json:"cwd_template"`
	Env              map[string]string `json:"env,omitempty"`
	Network          string            `json:"network"`
	ExpectedExit     string            `json:"expected_exit"`
	Witness          string            `json:"witness"`
	Teardown         string            `json:"teardown"`
	Comparator       string            `json:"comparator"`
	ExpectedDiff     string            `json:"expected_diff,omitempty"`
	Cells            []string          `json:"cells"`
}

func LoadOrdinaryManifest(path string) (OrdinaryManifest, error) {
	var m OrdinaryManifest
	if err := readStrictJSON(path, &m); err != nil {
		return m, err
	}
	return m, nil
}

func ValidateOrdinaryManifest(m OrdinaryManifest, allowedCategories map[string]string) error {
	if m.Schema != SchemaOrdinary {
		return fmt.Errorf("ordinary: unexpected schema %q", m.Schema)
	}
	seen := map[string]bool{}
	for _, r := range m.Rows {
		if r.ID == "" || seen[r.ID] || !strings.HasPrefix(r.ID, "ord-") {
			return fmt.Errorf("ordinary: invalid/duplicate id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Owner != "F" || r.Route != "ordinary" {
			return fmt.Errorf("ordinary %s: must be owner F route ordinary", r.ID)
		}
		if !validFamilies[r.Family] || !validNetworks[r.Network] || !validTeardowns[r.Teardown] || !ValidComparator(r.Comparator) {
			return fmt.Errorf("ordinary %s: invalid family/network/teardown/comparator", r.ID)
		}
		if strings.TrimSpace(r.SmokeAnchor) == "" || strings.TrimSpace(r.RenderedTemplate) == "" || strings.TrimSpace(r.CwdTemplate) == "" || strings.TrimSpace(r.Witness) == "" || strings.TrimSpace(r.ExpectedExit) == "" {
			return fmt.Errorf("ordinary %s: missing required field", r.ID)
		}
		if r.ExpectedDiff != "" {
			if _, ok := allowedCategories[r.ExpectedDiff]; !ok {
				return fmt.Errorf("ordinary %s: undeclared expected_diff %q", r.ID, r.ExpectedDiff)
			}
		}
		if err := validateCells(r.ID, r.Cells, true); err != nil {
			return err
		}
	}
	return nil
}

func ValidateSmokeSubset(smoke SmokeManifest, occ OccurrenceManifest, ord OrdinaryManifest, diag DiagnosticManifest, daemon DaemonManifest) error {
	if smoke.Schema != SchemaSmoke {
		return fmt.Errorf("smoke: unexpected schema %q", smoke.Schema)
	}
	type target struct{ owner, route string }
	index := map[string]target{}
	for _, r := range occ.Rows {
		index[r.ID] = target{r.Owner, r.Route}
	}
	for _, r := range ord.Rows {
		if _, dup := index[r.ID]; dup {
			return fmt.Errorf("smoke: colliding full id %q", r.ID)
		}
		index[r.ID] = target{r.Owner, r.Route}
	}
	for _, r := range diag.Rows {
		if _, dup := index[r.ID]; dup {
			return fmt.Errorf("smoke: colliding full id %q", r.ID)
		}
		index[r.ID] = target{r.Owner, r.Route}
	}
	for _, r := range daemon.Rows {
		if _, dup := index[r.ID]; dup {
			return fmt.Errorf("smoke: colliding full id %q", r.ID)
		}
		index[r.ID] = target{r.Owner, r.Route}
	}
	seenSmoke := map[string]bool{}
	for _, s := range smoke.Rows {
		key := s.Suite + "/" + s.SmokeName
		if seenSmoke[key] {
			return fmt.Errorf("smoke: duplicate smoke row %q", key)
		}
		seenSmoke[key] = true
		got, ok := index[s.FullID]
		if !ok {
			return fmt.Errorf("smoke %q: full_id %q does not exist in any full manifest", key, s.FullID)
		}
		if got.owner != s.Owner || got.route != s.Route {
			return fmt.Errorf("smoke %q: owner/route (%s/%s) disagrees with full row %q (%s/%s)", key, s.Owner, s.Route, s.FullID, got.owner, got.route)
		}
	}
	if len(smoke.Rows) < 20 {
		return fmt.Errorf("smoke: expected at least 20 smoke rows (16 ordinary/direct + 4 daemon), got %d", len(smoke.Rows))
	}
	return nil
}

func validateCells(id string, cells []string, requireBothPrivileges bool) error {
	if len(cells) == 0 {
		return fmt.Errorf("%s: empty cells", id)
	}
	seen := map[string]bool{}
	for _, c := range cells {
		if !validCells[c] {
			return fmt.Errorf("%s: invalid cell %q", id, c)
		}
		if seen[c] {
			return fmt.Errorf("%s: duplicate cell %q", id, c)
		}
		seen[c] = true
	}
	if requireBothPrivileges && (!seen["capable-nonroot"] || !seen["capable-root"]) {
		return fmt.Errorf("%s: must cover both capable-nonroot and capable-root cells", id)
	}
	return nil
}
