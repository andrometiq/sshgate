package capability

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
)

const fullJailWire = `{"v":1,"profile":"ro-v1","enforcement":"kernel","pinned":true,"net":false,"landlock_abi":4,"label":"kernel-jailed (read-only label not enabled in this build)","net_grants":true,"reason":"","unmet":[],"accept_fs":[],"core_pattern":"core"}`

func TestHostCapabilityParse(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 123456789, time.FixedZone("IST", 5*3600+30*60))

	t.Run("complete_false_booleans_and_empty_unmet", func(t *testing.T) {
		wire := `{"v":1,"enforcement":"unavailable","pinned":false,"net":false,"label":"reads denied (jail unavailable)","unmet":[],"extra_future":{"k":1}}`
		snap, err := ParseSnapshot([]byte(wire+"\n"), probed)
		if err != nil {
			t.Fatalf("ParseSnapshot failed: %v", err)
		}
		if snap.Enforcement != EnforcementUnavailable || snap.Pinned || snap.Net ||
			snap.Label != "reads denied (jail unavailable)" || snap.LabelClauseUnmet == nil || len(snap.LabelClauseUnmet) != 0 ||
			snap.ProbedAt != "2026-12-18T04:30:00Z" {
			t.Fatalf("unexpected snapshot: %+v", snap)
		}
	})

	t.Run("em_dash_and_unknown_printable_label_copied_verbatim", func(t *testing.T) {
		for _, lbl := range []string{
			"kernel-jailed, network open — not read-only",
			"future-producer-label (custom — v9)",
		} {
			wire := `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"label":` + mustJSON(t, lbl) + `,"unmet":["clause-a"]}`
			snap, err := ParseSnapshot([]byte(wire), probed)
			if err != nil {
				t.Fatalf("label %q rejected: %v", lbl, err)
			}
			if snap.Label != lbl || len(snap.LabelClauseUnmet) != 1 || snap.LabelClauseUnmet[0] != "clause-a" {
				t.Fatalf("label=%q unmet=%v", snap.Label, snap.LabelClauseUnmet)
			}
		}
	})

	t.Run("rejects_incomplete_or_malformed", func(t *testing.T) {
		bad := []struct {
			name string
			wire string
		}{
			{"empty", ""},
			{"non_json", "not json"},
			{"array_json", `[]`},
			{"wrong_version", `{"v":2,"enforcement":"kernel","pinned":true,"net":false,"label":"ok","unmet":[]}`},
			{"missing_v", `{"enforcement":"kernel","pinned":true,"net":false,"label":"ok","unmet":[]}`},
			{"unknown_enforcement", `{"v":1,"enforcement":"unknown","pinned":true,"net":false,"label":"ok","unmet":[]}`},
			{"missing_pinned", `{"v":1,"enforcement":"kernel","net":false,"label":"ok","unmet":[]}`},
			{"null_pinned", `{"v":1,"enforcement":"kernel","pinned":null,"net":false,"label":"ok","unmet":[]}`},
			{"wrong_type_pinned", `{"v":1,"enforcement":"kernel","pinned":"true","net":false,"label":"ok","unmet":[]}`},
			{"missing_net", `{"v":1,"enforcement":"kernel","pinned":true,"label":"ok","unmet":[]}`},
			{"missing_label", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"unmet":[]}`},
			{"empty_label", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"","unmet":[]}`},
			{"control_label", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"bad\nlabel","unmet":[]}`},
			{"bidi_label", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"safe` + "\u202e" + `label","unmet":[]}`},
			{"oversized_label", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"` + strings.Repeat("a", MaxLabelBytes+1) + `","unmet":[]}`},
			{"missing_unmet", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"ok"}`},
			{"null_unmet", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"ok","unmet":null}`},
			{"empty_unmet_item", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"ok","unmet":[""]}`},
			{"two_lines", fullJailWire + "\n" + fullJailWire},
			{"two_values", fullJailWire + fullJailWire},
			{"oversized_line", `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"ok","unmet":[],"pad":"` + strings.Repeat("x", MaxWireLineBytes) + `"}`},
		}
		for _, tc := range bad {
			t.Run(tc.name, func(t *testing.T) {
				if snap, err := ParseSnapshot([]byte(tc.wire), probed); err == nil || snap != nil {
					t.Fatalf("case %s accepted: %+v", tc.name, snap)
				}
			})
		}
	})

	t.Run("routing_parser_stays_decoupled_from_rich_unmet", func(t *testing.T) {
		narrow := `{"v":1,"enforcement":"kernel","pinned":true,"net":true,"net_grants":true,"label":"ready","reason":""}`
		r := ParseRouting([]byte(narrow))
		if r == nil || r.V != 1 || r.Enforcement != EnforcementKernel || !r.Pinned || !r.Net || !r.NetGrants {
			t.Fatalf("ParseRouting rejected Phase-4 wire: %+v", r)
		}
		if _, err := ParseSnapshot([]byte(narrow), probed); err == nil {
			t.Fatal("ParseSnapshot accepted reply missing unmet")
		}
	})

	t.Run("bound_error_sanitizes_and_caps", func(t *testing.T) {
		raw := "bad\nline\u202e" + strings.Repeat("€", MaxErrorBytes)
		got := BoundError(raw)
		if len(got) > MaxErrorBytes || !PrintableUTF8(got, MaxErrorBytes) {
			t.Fatalf("BoundError produced invalid/oversized output: len=%d %q", len(got), got)
		}
	})
}

func TestHostCapabilitySchema(t *testing.T) {
	t.Parallel()
	type hostRow struct {
		Alias          string `json:"alias"`
		HostCapability View   `json:"host_capability"`
	}
	type readRow struct {
		Enforcement    string `json:"enforcement,omitempty"`
		HostCapability *View  `json:"host_capability,omitempty"`
	}

	hostSchema, err := jsonschema.For[hostRow](nil)
	if err != nil {
		t.Fatalf("jsonschema.For[hostRow]: %v", err)
	}
	resolvedHost, err := hostSchema.Resolve(nil)
	if err != nil {
		t.Fatalf("resolve hostSchema: %v", err)
	}
	readSchema, err := jsonschema.For[readRow](nil)
	if err != nil {
		t.Fatalf("jsonschema.For[readRow]: %v", err)
	}
	resolvedRead, err := readSchema.Resolve(nil)
	if err != nil {
		t.Fatalf("resolve readSchema: %v", err)
	}

	// 1. Complete view with explicit false booleans and empty [].
	complete := ViewFromSnapshot(&Snapshot{
		Enforcement:      EnforcementKernel,
		Pinned:           false,
		Net:              false,
		Label:            "classifier-only (jail available; pin to claim)",
		LabelClauseUnmet: []string{},
		ProbedAt:         "2026-12-18T10:00:00Z",
	})
	rawComplete, err := json.Marshal(hostRow{Alias: "web", HostCapability: complete})
	if err != nil {
		t.Fatalf("marshal complete: %v", err)
	}
	for _, needle := range []string{`"pinned":false`, `"net":false`, `"label_clause_unmet":[]`, `"probed_at":"2026-12-18T10:00:00Z"`} {
		if !strings.Contains(string(rawComplete), needle) {
			t.Fatalf("complete JSON missing %s: %s", needle, rawComplete)
		}
	}
	var objComplete any
	if err := json.Unmarshal(rawComplete, &objComplete); err != nil {
		t.Fatal(err)
	}
	if err := resolvedHost.Validate(objComplete); err != nil {
		t.Fatalf("complete hostRow failed OutputSchema validation: %v (json=%s)", err, rawComplete)
	}

	// 2. Unknown view AND zero View{} must marshal literally as {"enforcement":"unknown"} and pass schema.
	for name, view := range map[string]View{"unknown": UnknownView(), "zero": {}} {
		rawUnknown, err := json.Marshal(hostRow{Alias: "old", HostCapability: view})
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		want := `{"alias":"old","host_capability":{"enforcement":"unknown"}}`
		if string(rawUnknown) != want {
			t.Fatalf("%s JSON = %s, want %s", name, rawUnknown, want)
		}
		var objUnknown any
		if err := json.Unmarshal(rawUnknown, &objUnknown); err != nil {
			t.Fatal(err)
		}
		if err := resolvedHost.Validate(objUnknown); err != nil {
			t.Fatalf("%s hostRow failed OutputSchema validation: %v", name, err)
		}
	}

	// 3. Pointer *View on readRow (unknown and complete) validates and preserves exact shape.
	unk := UnknownView()
	for name, row := range map[string]readRow{
		"read-complete": {Enforcement: EnforcementUnknown, HostCapability: &complete},
		"read-unknown":  {Enforcement: EnforcementUnknown, HostCapability: &unk},
		"write-omitted": {},
	} {
		b, err := json.Marshal(row)
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		var obj any
		if err := json.Unmarshal(b, &obj); err != nil {
			t.Fatal(err)
		}
		if err := resolvedRead.Validate(obj); err != nil {
			t.Fatalf("%s failed readSchema validation: %v (json=%s)", name, err, b)
		}
	}

	// 4. Schema must reject an invalid shape (missing required enforcement).
	var badObj any
	if err := json.Unmarshal([]byte(`{"alias":"bad","host_capability":{"pinned":true}}`), &badObj); err != nil {
		t.Fatal(err)
	}
	if err := resolvedHost.Validate(badObj); err == nil {
		t.Fatal("resolvedHost.Validate accepted host_capability without required enforcement")
	}
}

func TestViewUnmarshalJSON(t *testing.T) {
	t.Parallel()
	var v View
	if err := json.Unmarshal([]byte(`{"enforcement":"kernel","pinned":true,"net":false,"label":"ok","label_clause_unmet":[],"probed_at":"2026-12-18T10:00:00Z"}`), &v); err != nil {
		t.Fatalf("unmarshal complete: %v", err)
	}
	if !v.IsComplete() || v.Enforcement != EnforcementKernel || !*v.Pinned || *v.Net || v.Label != "ok" {
		t.Fatalf("complete view mismatch: %+v", v)
	}
	for name, raw := range map[string]string{
		"null":       `null`,
		"unknown":    `{"enforcement":"unknown"}`,
		"incomplete": `{"enforcement":"kernel","pinned":true}`,
	} {
		var u View
		if err := json.Unmarshal([]byte(raw), &u); err != nil {
			t.Fatalf("%s unmarshal err: %v", name, err)
		}
		if u.IsComplete() || u.Enforcement != EnforcementUnknown {
			t.Fatalf("%s view=%+v want unknown", name, u)
		}
	}
	var bad View
	if err := json.Unmarshal([]byte(`{not-json`), &bad); err == nil {
		t.Fatal("malformed JSON accepted by View.UnmarshalJSON")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
