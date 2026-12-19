package main

import (
	"errors"
	"fmt"
	"strings"
)

type ReceiptArtifact struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Kind    string `json:"kind"` // baseline | baseline-status | nested-jailmut | nested-srcmut | fidelity | doctor | union | apparmor
}

type ExecutableIdentity struct {
	Role   string `json:"role"` // release-candidate | source-built-production | guarded-test | mutant | legacy-fixture | source-derived-direct-diagnostic
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type DirectDiagnosticRecord struct {
	RowID            string             `json:"row_id"`
	Route            string             `json:"route"` // must be "direct-confinement"
	ClassifierResult string             `json:"classifier_result"`
	ABI              string             `json:"abi"` // native | abi1
	Privilege        string             `json:"privilege"`
	Executable       ExecutableIdentity `json:"executable"`
	ClientIdentity   string             `json:"client_identity"`
	Passed           bool               `json:"passed"`
}

type AppArmorAttachmentEvidence struct {
	ClampBefore     int    `json:"clamp_before"`
	ClampAfter      int    `json:"clamp_after"`
	ProductionPath  string `json:"production_path"`
	HelperPath      string `json:"helper_path"`
	ObservedProfile string `json:"observed_profile"`
	ReadyWitness    bool   `json:"ready_witness"`
	UnprofiledRefused bool `json:"unprofiled_refused"`
	CleanupOK       bool   `json:"cleanup_ok"`
}

type LaneReceipt struct {
	Privilege           string                     `json:"privilege"` // non-root | root
	DeclaredCapability  string                     `json:"declared_capability"` // capable | absent
	ObservedCapability  string                     `json:"observed_capability"`
	AbsentReason        string                     `json:"absent_reason,omitempty"`
	BaselineStatus      *int                       `json:"baseline_status,omitempty"`
	FinalVerdictOK      bool                       `json:"final_verdict_ok"`
	Executables         []ExecutableIdentity       `json:"executables"`
	DirectDiagnostics   []DirectDiagnosticRecord   `json:"direct_diagnostics,omitempty"`
	NestedEvidenceIndex []ReceiptArtifact          `json:"nested_evidence_index,omitempty"`
	Artifacts           []ReceiptArtifact          `json:"artifacts"`
	AppArmor            *AppArmorAttachmentEvidence `json:"apparmor,omitempty"`
}

type MatrixReceipt struct {
	Schema              string        `json:"schema"`
	SourceSHA           string        `json:"source_sha"`
	IntendedEnabled     bool          `json:"intended_enabled"`
	ConfigID            string        `json:"config_id"`
	ManifestSHA256      string        `json:"manifest_sha256"`
	ImageIdentity       string        `json:"image_identity"`
	KernelRelease       string        `json:"kernel_release"`
	LandlockABI         int           `json:"landlock_abi"`
	RegistryFingerprint string        `json:"registry_fingerprint"`
	LocalUnionVerdictOK bool          `json:"local_union_verdict_ok"`
	Lanes               []LaneReceipt `json:"lanes"`
}

// ValidateMatrixReceipt validates a single configuration's receipt against the
// frozen MatrixConfigSpec (read-jail-p6-p7-plan.md §§4, 7, 8, 9).
func ValidateMatrixReceipt(rec MatrixReceipt, cfg MatrixConfigSpec, wantSourceSHA, wantManifestSHA string) error {
	if rec.Schema != "sshgate.jailmatrix.receipt.v1" {
		return fmt.Errorf("receipt: unexpected schema %q", rec.Schema)
	}
	if rec.ConfigID != cfg.ID {
		return fmt.Errorf("receipt: config_id mismatch got %q want %q", rec.ConfigID, cfg.ID)
	}
	if wantSourceSHA != "" && rec.SourceSHA != wantSourceSHA {
		return fmt.Errorf("receipt: source_sha mismatch got %q want %q", rec.SourceSHA, wantSourceSHA)
	}
	if wantManifestSHA != "" && rec.ManifestSHA256 != wantManifestSHA {
		return fmt.Errorf("receipt: manifest_sha256 mismatch got %q want %q", rec.ManifestSHA256, wantManifestSHA)
	}
	if rec.ImageIdentity == "" || rec.KernelRelease == "" || rec.RegistryFingerprint == "" {
		return errors.New("receipt: missing image_identity, kernel_release, or registry_fingerprint")
	}
	if cfg.UnionHost && !rec.LocalUnionVerdictOK {
		return fmt.Errorf("receipt %s: union host requires local_union_verdict_ok=true", cfg.ID)
	}
	seenLanes := map[string]bool{}
	for _, lane := range rec.Lanes {
		if lane.Privilege != "non-root" && lane.Privilege != "root" {
			return fmt.Errorf("receipt %s: invalid privilege lane %q", cfg.ID, lane.Privilege)
		}
		if seenLanes[lane.Privilege] {
			return fmt.Errorf("receipt %s: duplicate lane %s", cfg.ID, lane.Privilege)
		}
		seenLanes[lane.Privilege] = true
		wantLane, ok := cfg.Lanes[lane.Privilege]
		if !ok {
			return fmt.Errorf("receipt %s: undeclared lane %s", cfg.ID, lane.Privilege)
		}
		if lane.DeclaredCapability != wantLane.Capability {
			return fmt.Errorf("receipt %s/%s: declared capability %q != manifest %q", cfg.ID, lane.Privilege, lane.DeclaredCapability, wantLane.Capability)
		}
		if lane.ObservedCapability != wantLane.Capability {
			return fmt.Errorf("receipt %s/%s: unexpected capability %q (manifest declared %q)", cfg.ID, lane.Privilege, lane.ObservedCapability, wantLane.Capability)
		}
		if !lane.FinalVerdictOK {
			return fmt.Errorf("receipt %s/%s: final_verdict_ok=false", cfg.ID, lane.Privilege)
		}
		if wantLane.Capability == "absent" {
			if lane.AbsentReason != wantLane.ExpectedAbsentReason {
				return fmt.Errorf("receipt %s/%s: absent reason %q != expected %q", cfg.ID, lane.Privilege, lane.AbsentReason, wantLane.ExpectedAbsentReason)
			}
			continue
		}
		// Capable lane checks:
		if lane.BaselineStatus == nil || *lane.BaselineStatus != 0 {
			return fmt.Errorf("receipt %s/%s: missing or non-zero baseline_status", cfg.ID, lane.Privilege)
		}
		hasBaselineStatusArt := false
		for _, a := range lane.Artifacts {
			if a.Kind == "baseline-status" && isLowerHex(a.SHA256, 64) {
				hasBaselineStatusArt = true
			}
		}
		if !hasBaselineStatusArt {
			return fmt.Errorf("receipt %s/%s: missing baseline-status artifact hash", cfg.ID, lane.Privilege)
		}
		if len(lane.NestedEvidenceIndex) == 0 {
			return fmt.Errorf("receipt %s/%s: missing nested mutation evidence index", cfg.ID, lane.Privilege)
		}
		for _, ne := range lane.NestedEvidenceIndex {
			if ne.RelPath == "" || !isLowerHex(ne.SHA256, 64) {
				return fmt.Errorf("receipt %s/%s: invalid nested evidence entry %+v", cfg.ID, lane.Privilege, ne)
			}
		}
		if err := validateDirectDiagnosticsForLane(cfg.ID, lane.Privilege, lane.DirectDiagnostics); err != nil {
			return err
		}
		if cfg.AppArmorMode == "scoped-operator-profile" && lane.Privilege == "non-root" {
			if err := ValidateAppArmorAttachment(lane.AppArmor); err != nil {
				return fmt.Errorf("receipt %s/%s: %w", cfg.ID, lane.Privilege, err)
			}
		}
	}
	for wantPriv := range cfg.Lanes {
		if !seenLanes[wantPriv] {
			return fmt.Errorf("receipt %s: missing required lane %s", cfg.ID, wantPriv)
		}
	}
	return nil
}

func validateDirectDiagnosticsForLane(cfgID, priv string, rows []DirectDiagnosticRecord) error {
	// Mandatory direct-confinement diagnostics at BOTH native and abi1
	// matching tests/testdata/fidelity-diagnostics.json (plan §7).
	required := map[string]bool{
		"native|diag-pidof-argv":          false,
		"native|diag-pidof-exe":           false,
		"native|diag-sqlite-tables":       false,
		"native|diag-sqlite-query":        false,
		"native|diag-sqlite-write-denied": false,
		"abi1|diag-pidof-argv":            false,
		"abi1|diag-pidof-exe":             false,
		"abi1|diag-sqlite-tables":         false,
		"abi1|diag-sqlite-query":          false,
		"abi1|diag-sqlite-write-denied":   false,
	}
	for _, r := range rows {
		if r.Route != "direct-confinement" {
			return fmt.Errorf("receipt %s/%s: direct diagnostic %s has invalid route %q", cfgID, priv, r.RowID, r.Route)
		}
		if r.ClassifierResult != "WRITE" {
			return fmt.Errorf("receipt %s/%s: direct diagnostic %s classifier_result=%q, want WRITE", cfgID, priv, r.RowID, r.ClassifierResult)
		}
		if r.Executable.Role == "release-candidate" {
			return fmt.Errorf("receipt %s/%s: direct diagnostic %s must never claim release-candidate role", cfgID, priv, r.RowID)
		}
		if !isLowerHex(r.Executable.SHA256, 64) || r.ClientIdentity == "" || !r.Passed {
			return fmt.Errorf("receipt %s/%s: incomplete or failed direct diagnostic %+v", cfgID, priv, r)
		}
		if r.Privilege != priv {
			return fmt.Errorf("receipt %s/%s: direct diagnostic %s privilege mismatch %q", cfgID, priv, r.RowID, r.Privilege)
		}
		key := r.ABI + "|" + r.RowID
		if _, ok := required[key]; ok {
			required[key] = true
		}
	}
	for k, ok := range required {
		if !ok {
			return fmt.Errorf("receipt %s/%s: missing mandatory direct-confinement diagnostic %s", cfgID, priv, k)
		}
	}
	return nil
}

func ValidateAppArmorAttachment(ev *AppArmorAttachmentEvidence) error {
	if ev == nil {
		return errors.New("missing AppArmor attachment evidence")
	}
	if ev.ClampBefore != 1 || ev.ClampAfter != 1 {
		return fmt.Errorf("AppArmor clamp must remain 1 before and after (got before=%d after=%d)", ev.ClampBefore, ev.ClampAfter)
	}
	if ev.ProductionPath == "" || ev.HelperPath == "" || ev.ProductionPath == ev.HelperPath {
		return errors.New("AppArmor production_path and helper_path must be declared separately")
	}
	if strings.TrimSpace(ev.ObservedProfile) == "" || strings.EqualFold(strings.TrimSpace(ev.ObservedProfile), "unconfined") {
		return fmt.Errorf("AppArmor observed_profile must name attached profile, got %q", ev.ObservedProfile)
	}
	if !ev.ReadyWitness || !ev.UnprofiledRefused || !ev.CleanupOK {
		return errors.New("AppArmor attachment requires ready_witness=true, unprofiled_refused=true, and cleanup_ok=true")
	}
	return nil
}
