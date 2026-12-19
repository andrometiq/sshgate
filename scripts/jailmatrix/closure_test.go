package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSafeReviewClosure(t *testing.T) {
	root := repoRoot(t)
	codeList, err := parseReadSafeFstypesFromSource(filepath.Join(root, "src/gate/confine/fstypes_linux.go"))
	if err != nil {
		t.Fatal(err)
	}
	var inv ReadSafeInventory
	if err := decodeStrictJSON(filepath.Join(root, "tests/testdata/readsafe-review-inventory.json"), &inv); err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Schema string `json:"schema"`
		Cases  []struct {
			Name        string `json:"name"`
			Mutate      string `json:"mutate"`
			ExpectError string `json:"expect_error"`
		} `json:"cases"`
	}
	if err := decodeStrictJSON(filepath.Join(root, "tests/testdata/readsafe-closure-fixtures.json"), &fx); err != nil {
		t.Fatal(err)
	}

	const synthSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	makeValidBundle := func() ReadSafeClosureBundle {
		rows := make([]ReadSafeRow, len(inv.Rows))
		for i, r := range inv.Rows {
			r.Disposition = "retained"
			r.RuntimeEvidence = "Verified across P6.0/P6.1/P6.2"
			rows[i] = r
		}
		return ReadSafeClosureBundle{
			Schema:           "sshgate.readsafe.closure.v1",
			SourceSHA:        synthSHA,
			FstypeListSHA256: fstypeListDigest(codeList),
			KernelScope:      inv.KernelScope,
			Reviews: []ReviewOutcome{
				{Reviewer: "independent-whole-path", Verdict: "GO", Scope: "23 retained read-safe filesystems"},
			},
			Rows: rows,
		}
	}

	for _, tc := range fx.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			b := makeValidBundle()
			switch tc.Mutate {
			case "":
			case "set_ext4_unresolved":
				for i := range b.Rows {
					if b.Rows[i].Fstype == "ext4" {
						b.Rows[i].Disposition = "unresolved"
					}
				}
			case "drop_pstore":
				var kept []ReadSafeRow
				for _, r := range b.Rows {
					if r.Fstype != "pstore" {
						kept = append(kept, r)
					}
				}
				b.Rows = kept
			case "mark_ramfs_removed":
				for i := range b.Rows {
					if b.Rows[i].Fstype == "ramfs" {
						b.Rows[i].Disposition = "removed"
					}
				}
			case "tamper_list_digest":
				b.FstypeListSHA256 = strings.Repeat("0", 64)
			case "clear_proc_evidence":
				for i := range b.Rows {
					if b.Rows[i].Fstype == "proc" {
						b.Rows[i].ReviewEvidence = ""
					}
				}
			case "tamper_source_sha":
				b.SourceSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			default:
				t.Fatalf("unknown fixture mutation %q", tc.Mutate)
			}
			err := ValidateReadSafeClosure(b, codeList, synthSHA)
			if tc.ExpectError == "" {
				if err != nil {
					t.Fatalf("valid bundle rejected: %v", err)
				}
			} else if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.ExpectError)) {
				t.Fatalf("case %s: err=%v; want substring %q", tc.Name, err, tc.ExpectError)
			}
		})
	}
}
