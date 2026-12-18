package capability

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Standalone source-mutation leaves for P-M-CAPABILITY-COMPLETE and
// P-M-CAPABILITY-LABEL (docs/plans/v0.2/read-jail-p5-plan.md §7).

func TestCapabilityIncompleteSnapshotDirect(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	// Missing unmet and missing pinned: valid JSON, but incomplete rich snapshot.
	wire := `{"v":1,"enforcement":"kernel","net":false,"label":"kernel-jailed (read-only label not enabled in this build)"}`
	if snap, err := ParseSnapshot([]byte(wire), probed); err == nil || snap != nil {
		t.Logf("incomplete wire accepted: %+v", snap)
		t.Fatal("MUTATION-EFFECT incomplete-snapshot-claimed-direct")
	}
}

func TestCapabilityIncompleteSnapshotEffect(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	// Missing unmet array: reporting path must surface literal unknown, never a concrete view.
	wire := `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"kernel-jailed (read-only label not enabled in this build)"}`
	snap, _ := ParseSnapshot([]byte(wire), probed)
	view := ViewFromSnapshot(snap)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"enforcement":"unknown"}` {
		t.Logf("reporting view exposed concrete incomplete observation: %s", raw)
		t.Fatal("MUTATION-EFFECT incomplete-snapshot-claimed")
	}
}

func TestCapabilityCompleteSnapshotControl(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	snap, err := ParseSnapshot([]byte(fullJailWire), probed)
	if err != nil || snap == nil || !snap.Complete() {
		t.Fatalf("complete wire rejected: snap=%+v err=%v", snap, err)
	}
	view := ViewFromSnapshot(snap)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"enforcement":"kernel"`) || !strings.Contains(string(raw), `"label_clause_unmet":[]`) {
		t.Fatalf("complete view wrong: %s", raw)
	}
}

func TestCapabilityLabelCopiedDirect(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	const customLabel = "custom-producer-label (verbatim — v1)"
	wire := `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"` + customLabel + `","unmet":[]}`
	snap, err := ParseSnapshot([]byte(wire), probed)
	if err != nil {
		t.Fatalf("ParseSnapshot failed: %v", err)
	}
	if snap.Label != customLabel {
		t.Logf("label mutated from %q to %q", customLabel, snap.Label)
		t.Fatal("MUTATION-EFFECT label-reconstructed-direct")
	}
}

func TestCapabilityLabelCopiedEffect(t *testing.T) {
	t.Parallel()
	probed := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	const customLabel = "custom-producer-label (verbatim — v1)"
	wire := `{"v":1,"enforcement":"kernel","pinned":true,"net":false,"label":"` + customLabel + `","unmet":[]}`
	snap, err := ParseSnapshot([]byte(wire), probed)
	if err != nil {
		t.Fatalf("ParseSnapshot failed: %v", err)
	}
	raw, err := json.Marshal(ViewFromSnapshot(snap))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"label":"`+customLabel+`"`) {
		t.Logf("projected view reconstructed label: %s", raw)
		t.Fatal("MUTATION-EFFECT label-reconstructed")
	}
}

func TestCapabilityUnknownLabelControl(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(ViewFromSnapshot(nil))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"enforcement":"unknown"}` {
		t.Fatalf("unknown view = %s", raw)
	}
}
