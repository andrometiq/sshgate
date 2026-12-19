package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

type ProbeSpec struct {
	ID                   string   `json:"id"`
	Package              string   `json:"package"`
	Root                 string   `json:"root"`
	Leaves               []string `json:"leaves"`
	KernelConstraint     string   `json:"kernel_constraint"`
	Informational        bool     `json:"informational"`
	RequiredObservations []string `json:"required_observations"`
}

type ProbeManifest struct {
	Schema string      `json:"schema"`
	Probes []ProbeSpec `json:"probes"`
}

type FrozenSelector struct {
	Package string   `json:"package"`
	Tests   []string `json:"tests"`
}

type LaneExpectation struct {
	Capability           string `json:"capability"` // "capable" | "absent"
	ExpectedAbsentReason string `json:"expected_absent_reason,omitempty"`
}

type MatrixConfigSpec struct {
	ID               string                     `json:"id"`
	DistroFamily     string                     `json:"distro_family"`
	ExpectedABIClass string                     `json:"expected_abi_class"`
	AppArmorMode     string                     `json:"apparmor_mode"`
	Lanes            map[string]LaneExpectation `json:"lanes"`
	RequiresDocker   bool                       `json:"requires_docker"`
	RequiresSystemd  bool                       `json:"requires_systemd"`
	UnionHost        bool                       `json:"union_host"`
}

type MatrixManifest struct {
	Schema                  string             `json:"schema"`
	RequiredFrozenSelectors []FrozenSelector   `json:"required_frozen_selectors"`
	RequiredCIPathFilters   []string           `json:"required_ci_path_filters"`
	Configurations          []MatrixConfigSpec `json:"configurations"`
}

type ReadSafeRow struct {
	Fstype               string   `json:"fstype"`
	Scope                string   `json:"scope"`
	ReachableOps         string   `json:"reachable_ops"`
	DelegationAndBacking string   `json:"delegation_and_backing"`
	Walls                []string `json:"walls"`
	AcceptedResiduals    []string `json:"accepted_residuals"`
	Disposition          string   `json:"disposition"` // "retained" | "removed" | "unresolved"
	ReviewEvidence       string   `json:"review_evidence"`
	RuntimeEvidence      string   `json:"runtime_evidence"`
	FidelityConsequences string   `json:"fidelity_consequences"`
}

type ReadSafeInventory struct {
	Schema           string        `json:"schema"`
	FstypeListSHA256 string        `json:"fstype_list_sha256"`
	KernelScope      string        `json:"kernel_scope"`
	Rows             []ReadSafeRow `json:"rows"`
}

type KernelLabelReleaseState struct {
	Schema          string `json:"schema"`
	IntendedEnabled bool   `json:"intended_enabled"`
	Phase           string `json:"phase"`
	Note            string `json:"note"`
}

func decodeStrictJSON(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return fmt.Errorf("%s: trailing JSON content", path)
	}
	return nil
}

func loadProbeManifest(path string) (ProbeManifest, error) {
	var m ProbeManifest
	if err := decodeStrictJSON(path, &m); err != nil {
		return ProbeManifest{}, err
	}
	return m, validateProbeManifest(m)
}

func validateProbeManifest(m ProbeManifest) error {
	if m.Schema != "sshgate.p60.probes.v1" {
		return fmt.Errorf("unexpected probe schema %q", m.Schema)
	}
	wantProbes := map[string]bool{
		"p60-block-transport":  false,
		"p60-xfs-external-log": false,
		"p60-binfmt-autoload":  false,
		"p60-socket-core":      false,
	}
	seen := map[string]bool{}
	for _, p := range m.Probes {
		if p.ID == "" || seen[p.ID] {
			return fmt.Errorf("invalid or duplicate probe id %q", p.ID)
		}
		seen[p.ID] = true
		if _, ok := wantProbes[p.ID]; ok {
			wantProbes[p.ID] = true
		}
		if p.Package == "" || !strings.HasPrefix(p.Root, "TestP60") {
			return fmt.Errorf("probe %s: invalid package or root %q", p.ID, p.Root)
		}
		if len(p.Leaves) == 0 || len(p.RequiredObservations) == 0 {
			return fmt.Errorf("probe %s: leaves and required_observations must be non-empty", p.ID)
		}
		leafSeen := map[string]bool{}
		for _, leaf := range p.Leaves {
			if !strings.HasPrefix(leaf, p.Root+"/") || leafSeen[leaf] {
				return fmt.Errorf("probe %s: invalid or duplicate leaf %q", p.ID, leaf)
			}
			leafSeen[leaf] = true
		}
		if p.KernelConstraint == "" {
			return fmt.Errorf("probe %s: missing kernel_constraint", p.ID)
		}
	}
	for id, ok := range wantProbes {
		if !ok {
			return fmt.Errorf("missing required P6.0 probe %q", id)
		}
	}
	return nil
}

func loadMatrixManifest(path string) (MatrixManifest, error) {
	var m MatrixManifest
	if err := decodeStrictJSON(path, &m); err != nil {
		return MatrixManifest{}, err
	}
	return m, validateMatrixManifest(m)
}

func validateMatrixManifest(m MatrixManifest) error {
	if m.Schema != "sshgate.jail.matrix.v1" {
		return fmt.Errorf("unexpected matrix schema %q", m.Schema)
	}
	if len(m.RequiredFrozenSelectors) < 6 {
		return errors.New("matrix manifest missing frozen selectors")
	}
	for _, sel := range m.RequiredFrozenSelectors {
		if sel.Package == "" || len(sel.Tests) == 0 {
			return fmt.Errorf("invalid frozen selector: %+v", sel)
		}
	}
	if len(m.RequiredCIPathFilters) == 0 {
		return errors.New("matrix manifest missing required_ci_path_filters")
	}
	requiredConfigs := []string{
		"ubuntu-22.04",
		"ubuntu-24.04-stock-absent",
		"ubuntu-24.04-apparmor-profile",
		"debian-12",
		"rhel-9",
		"al2023",
		"linux-abi5",
		"linux-abi6",
		"arch-abi9plus",
	}
	seen := map[string]bool{}
	unionHosts := 0
	for _, cfg := range m.Configurations {
		if cfg.ID == "" || seen[cfg.ID] {
			return fmt.Errorf("invalid or duplicate configuration %q", cfg.ID)
		}
		seen[cfg.ID] = true
		if cfg.DistroFamily == "" || cfg.ExpectedABIClass == "" || cfg.AppArmorMode == "" {
			return fmt.Errorf("config %s missing distro_family/expected_abi_class/apparmor_mode", cfg.ID)
		}
		for _, lane := range []string{"non-root", "root"} {
			l, ok := cfg.Lanes[lane]
			if !ok {
				return fmt.Errorf("config %s missing %s lane expectation", cfg.ID, lane)
			}
			switch l.Capability {
			case "capable":
				if l.ExpectedAbsentReason != "" {
					return fmt.Errorf("config %s/%s: capable lane must not declare absent reason", cfg.ID, lane)
				}
			case "absent":
				if !strings.HasPrefix(l.ExpectedAbsentReason, "jail:absent:") {
					return fmt.Errorf("config %s/%s: absent lane requires jail:absent:* reason", cfg.ID, lane)
				}
			default:
				return fmt.Errorf("config %s/%s: unknown capability %q", cfg.ID, lane, l.Capability)
			}
		}
		if cfg.UnionHost {
			unionHosts++
		}
	}
	for _, id := range requiredConfigs {
		if !seen[id] {
			return fmt.Errorf("matrix manifest missing required configuration %q", id)
		}
	}
	if unionHosts < 2 {
		return fmt.Errorf("matrix manifest must designate at least 2 independent union hosts (got %d)", unionHosts)
	}
	return nil
}

var readSafeLiteralRe = regexp.MustCompile(`var\s+readSafeFstypes\s*=\s*strings\.Fields\("([^"]+)"\)`)

func parseReadSafeFstypesFromSource(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	m := readSafeLiteralRe.FindSubmatch(b)
	if len(m) != 2 {
		return nil, fmt.Errorf("could not find readSafeFstypes literal in %s", path)
	}
	fields := strings.Fields(string(m[1]))
	if len(fields) == 0 {
		return nil, errors.New("empty readSafeFstypes literal")
	}
	return fields, nil
}

func fstypeListDigest(list []string) string {
	sum := sha256.Sum256([]byte(strings.Join(list, " ")))
	return hex.EncodeToString(sum[:])
}

// ValidateReadSafeInventory checks schema, complete accounting against code,
// unique rows, required scope fields, and valid dispositions. Explicitly
// unresolved rows ARE permitted at the P6.0-1 inventory stage (plan §6).
func ValidateReadSafeInventory(inv ReadSafeInventory, codeList []string) error {
	if inv.Schema != "sshgate.readsafe.inventory.v1" {
		return fmt.Errorf("unexpected inventory schema %q", inv.Schema)
	}
	if inv.KernelScope == "" {
		return errors.New("inventory missing kernel_scope")
	}
	wantDigest := fstypeListDigest(codeList)
	if inv.FstypeListSHA256 != wantDigest {
		return fmt.Errorf("inventory list digest mismatch: got %s want %s", inv.FstypeListSHA256, wantDigest)
	}
	seen := map[string]bool{}
	for _, row := range inv.Rows {
		if row.Fstype == "" || seen[row.Fstype] {
			return fmt.Errorf("invalid or duplicate fstype row %q", row.Fstype)
		}
		seen[row.Fstype] = true
		if row.Scope == "" || row.ReachableOps == "" || row.DelegationAndBacking == "" {
			return fmt.Errorf("fstype %s missing required scope/ops/delegation fields", row.Fstype)
		}
		if len(row.Walls) == 0 {
			return fmt.Errorf("fstype %s missing walls anchors", row.Fstype)
		}
		switch row.Disposition {
		case "retained", "removed", "unresolved":
		default:
			return fmt.Errorf("fstype %s invalid disposition %q", row.Fstype, row.Disposition)
		}
		if row.Disposition == "removed" && slices.Contains(codeList, row.Fstype) {
			return fmt.Errorf("fstype %s marked removed but still present in code", row.Fstype)
		}
	}
	for _, fs := range codeList {
		if !seen[fs] {
			return fmt.Errorf("inventory missing code fstype %q", fs)
		}
	}
	return nil
}

func currentGitSHA() string {
	out, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}
