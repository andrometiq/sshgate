package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type ReviewOutcome struct {
	Reviewer string `json:"reviewer"`
	Verdict  string `json:"verdict"` // must be "GO"
	Scope    string `json:"scope"`
}

// ReadSafeClosureBundle is the immutable, versioned closure artifact validated
// by `make check-readsafe-closure` before P7.1-1 activation (plan §6).
type ReadSafeClosureBundle struct {
	Schema           string          `json:"schema"`
	SourceSHA        string          `json:"source_sha"`
	FstypeListSHA256 string          `json:"fstype_list_sha256"`
	KernelScope      string          `json:"kernel_scope"`
	Reviews          []ReviewOutcome `json:"reviews"`
	Rows             []ReadSafeRow   `json:"rows"`
}

// ValidateReadSafeClosure enforces the strict pre-activation closure gate:
//   - Every code-retained fstype must have a completed "retained" row (ZERO
//     "unresolved" rows permitted).
//   - Every row must carry non-empty scope, ops, delegation, walls, review
//     evidence, and runtime evidence.
//   - Any row marked "removed" must NOT still appear in codeList.
//   - SourceSHA and FstypeListSHA256 must match expected values (rejecting
//     stale closure artifacts).
//   - At least one completed independent review verdict must be "GO".
func ValidateReadSafeClosure(bundle ReadSafeClosureBundle, codeList []string, expectedSourceSHA string) error {
	if bundle.Schema != "sshgate.readsafe.closure.v1" {
		return fmt.Errorf("closure: unexpected schema %q", bundle.Schema)
	}
	if !isLowerHex(bundle.SourceSHA, 40) || (expectedSourceSHA != "" && bundle.SourceSHA != expectedSourceSHA) {
		return fmt.Errorf("closure: invalid, stale, or missing 40-hex source_sha (got %q want %q)", bundle.SourceSHA, expectedSourceSHA)
	}
	if strings.TrimSpace(bundle.KernelScope) == "" {
		return errors.New("closure: missing kernel_scope")
	}
	wantListDigest := fstypeListDigest(codeList)
	if bundle.FstypeListSHA256 != wantListDigest {
		return fmt.Errorf("closure: stale list digest (got %s want %s)", bundle.FstypeListSHA256, wantListDigest)
	}
	if len(bundle.Reviews) == 0 {
		return errors.New("closure: missing completed independent review outcomes")
	}
	for _, rev := range bundle.Reviews {
		if strings.TrimSpace(rev.Reviewer) == "" || rev.Verdict != "GO" || strings.TrimSpace(rev.Scope) == "" {
			return fmt.Errorf("closure: review outcome must be GO with reviewer and scope: %+v", rev)
		}
	}
	seen := map[string]ReadSafeRow{}
	for _, row := range bundle.Rows {
		if row.Fstype == "" {
			return errors.New("closure: empty fstype row")
		}
		if _, dup := seen[row.Fstype]; dup {
			return fmt.Errorf("closure: duplicate fstype row %q", row.Fstype)
		}
		seen[row.Fstype] = row
		if row.Scope == "" || row.ReachableOps == "" || row.DelegationAndBacking == "" || len(row.Walls) == 0 {
			return fmt.Errorf("closure: fstype %s missing required scope/ops/delegation/walls", row.Fstype)
		}
		if strings.TrimSpace(row.ReviewEvidence) == "" || strings.TrimSpace(row.RuntimeEvidence) == "" {
			return fmt.Errorf("closure: fstype %s missing review_evidence or runtime_evidence", row.Fstype)
		}
		switch row.Disposition {
		case "retained":
			if !slices.Contains(codeList, row.Fstype) {
				return fmt.Errorf("closure: retained fstype %q is not present in code", row.Fstype)
			}
		case "removed":
			if slices.Contains(codeList, row.Fstype) {
				return fmt.Errorf("closure: removed fstype %q is still present in code", row.Fstype)
			}
		case "unresolved":
			return fmt.Errorf("closure: fstype %q is still unresolved (activation blocked)", row.Fstype)
		default:
			return fmt.Errorf("closure: fstype %q has invalid disposition %q", row.Fstype, row.Disposition)
		}
	}
	for _, fs := range codeList {
		row, ok := seen[fs]
		if !ok {
			return fmt.Errorf("closure: missing review row for code fstype %q", fs)
		}
		if row.Disposition != "retained" {
			return fmt.Errorf("closure: code fstype %q has disposition %q (want retained)", fs, row.Disposition)
		}
	}
	return nil
}
