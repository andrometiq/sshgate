package approvalplan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSLCBoundsConstants(t *testing.T) {
	t.Parallel()
	if PickupWindowSeconds != 60 {
		t.Fatalf("PickupWindowSeconds = %d, want 60", PickupWindowSeconds)
	}
	if MaxPreMintLag != 5*time.Second {
		t.Fatalf("MaxPreMintLag = %s, want 5s", MaxPreMintLag)
	}
	if !slices.Equal(ValidityCapPresetsExec, []int{15, 30, 60, 120}) {
		t.Fatalf("ValidityCapPresetsExec = %v, want [15 30 60 120]", ValidityCapPresetsExec)
	}
	if !slices.Equal(ValidityCapPresetsGrant, []int{900, 3600, 14400}) {
		t.Fatalf("ValidityCapPresetsGrant = %v, want [900 3600 14400]", ValidityCapPresetsGrant)
	}
}

// TestLegacyRecordBytesUnchanged verifies that every legacy fixture in
// testdata/ (r1-write*.json, drafts/, plans/) decodes strictly and re-encodes
// byte-identically with no v0.4 fields emitted (v0.4 S2, SLC-8).
func TestLegacyRecordBytesUnchanged(t *testing.T) {
	t.Parallel()
	r1Files, err := filepath.Glob("testdata/r1-write*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(r1Files) == 0 {
		t.Fatal("no testdata/r1-write*.json fixtures found")
	}
	for _, path := range r1Files {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := DecodeR1(raw)
			if err != nil {
				var probe R1
				if json.Unmarshal(raw, &probe) == nil {
					if enc, encErr := Canonical(probe); encErr == nil && bytes.Contains(enc, []byte(`"pickup_seconds"`)) {
						t.Logf("DecodeR1(%s): %v (re-encoded contains pickup_seconds)", path, err)
						t.Fatal("MUTATION-EFFECT pickup-seconds-no-omitempty")
					}
				}
				t.Fatalf("DecodeR1(%s): %v", path, err)
			}
			again, err := EncodeR1(rec)
			if err != nil {
				t.Fatalf("EncodeR1(%s): %v", path, err)
			}
			for _, absent := range []string{`"pickup_seconds"`, `"mint_at_pickup"`, `"minted_at"`, `"validity_cap_seconds"`} {
				if bytes.Contains(again, []byte(absent)) {
					t.Logf("%s unexpectedly contains %s", path, absent)
					if absent == `"pickup_seconds"` {
						t.Fatal("MUTATION-EFFECT pickup-seconds-no-omitempty")
					}
					t.FailNow()
				}
			}
			if !bytes.Equal(again, raw) {
				t.Fatalf("%s re-encoded bytes differ from legacy golden", path)
			}
		})
	}

	draftFiles, err := filepath.Glob("testdata/drafts/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(draftFiles) == 0 {
		t.Fatal("no testdata/drafts/*.json fixtures found")
	}
	for _, path := range draftFiles {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			d, err := DecodeDraft(raw)
			if err != nil {
				t.Fatalf("DecodeDraft(%s): %v", path, err)
			}
			again, err := Canonical(d)
			if err != nil {
				t.Fatalf("Canonical(%s): %v", path, err)
			}
			if !bytes.Equal(again, raw) {
				t.Fatalf("%s re-encoded bytes differ from legacy golden", path)
			}
		})
	}

	planFiles, err := filepath.Glob("testdata/plans/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(planFiles) == 0 {
		t.Fatal("no testdata/plans/*.json fixtures found")
	}
	for _, path := range planFiles {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var p ApprovalPlanV1
			if err := decodeCanonical(raw, &p); err != nil {
				t.Fatalf("decodeCanonical(%s): %v", path, err)
			}
			if err := p.Validate(); err != nil {
				t.Fatalf("Validate(%s): %v", path, err)
			}
			again, err := Canonical(p)
			if err != nil {
				t.Fatalf("Canonical(%s): %v", path, err)
			}
			if !bytes.Equal(again, raw) {
				t.Fatalf("%s re-encoded bytes differ from legacy golden", path)
			}
		})
	}
}

func TestMintAtPickupDraftPlanRoundTripAndStrictDecode(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"write", "transfer", "grant-all"} {
		t.Run(name, func(t *testing.T) {
			var fx fixture
			for _, f := range fixtures() {
				if f.name == name {
					fx = f
					break
				}
			}
			if fx.draft == nil {
				t.Fatalf("missing fixture %s", name)
			}
			d := *fx.draft
			d.MintAtPickup = true
			rawDraft, err := Canonical(d)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(rawDraft, []byte(`"mint_at_pickup":true`)) {
				t.Fatalf("encoded draft missing mint_at_pickup: %s", rawDraft)
			}
			backDraft, err := DecodeDraft(rawDraft)
			if err != nil {
				t.Fatalf("DecodeDraft: %v", err)
			}
			if !backDraft.MintAtPickup {
				t.Fatal("DecodeDraft lost MintAtPickup")
			}
			againDraft, err := Canonical(backDraft)
			if err != nil || !bytes.Equal(againDraft, rawDraft) {
				t.Fatalf("draft round trip mismatch: err=%v", err)
			}

			// Strict decode refuses non-canonical explicit false and non-bool values.
			falseDraft := bytes.Replace(rawDraft, []byte(`"mint_at_pickup":true`), []byte(`"mint_at_pickup":false`), 1)
			if _, err := DecodeDraft(falseDraft); codeOf(err) != CodeInvalidRequest {
				t.Fatalf("DecodeDraft accepted non-canonical mint_at_pickup:false: %v", err)
			}
			intDraft := bytes.Replace(rawDraft, []byte(`"mint_at_pickup":true`), []byte(`"mint_at_pickup":1`), 1)
			if _, err := DecodeDraft(intDraft); codeOf(err) != CodeInvalidRequest {
				t.Fatalf("DecodeDraft accepted mint_at_pickup:1: %v", err)
			}

			// FreezeDraft copies MintAtPickup into ApprovalPlanV1.
			p, err := FreezeDraft(d, freezeInputs(fx.plan))
			if err != nil {
				t.Fatalf("FreezeDraft: %v", err)
			}
			if !p.MintAtPickup {
				t.Fatal("FreezeDraft did not copy MintAtPickup")
			}
			rawPlan, err := Canonical(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(rawPlan, []byte(`"mint_at_pickup":true`)) {
				t.Fatalf("encoded plan missing mint_at_pickup: %s", rawPlan)
			}
			var backPlan ApprovalPlanV1
			if err := decodeCanonical(rawPlan, &backPlan); err != nil {
				t.Fatalf("decodeCanonical plan: %v", err)
			}
			if err := backPlan.Validate(); err != nil {
				t.Fatalf("plan Validate: %v", err)
			}
			if !backPlan.MintAtPickup {
				t.Fatal("decodeCanonical lost plan MintAtPickup")
			}
			falsePlan := bytes.Replace(rawPlan, []byte(`"mint_at_pickup":true`), []byte(`"mint_at_pickup":false`), 1)
			if err := decodeCanonical(falsePlan, &ApprovalPlanV1{}); err == nil {
				t.Fatal("decodeCanonical accepted non-canonical plan mint_at_pickup:false")
			}
		})
	}
}

func TestPlanHashDiffersWithMintAtPickup(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"write", "transfer", "grant-all"} {
		t.Run(name, func(t *testing.T) {
			var fx fixture
			for _, f := range fixtures() {
				if f.name == name {
					fx = f
					break
				}
			}
			dOff := *fx.draft
			dOff.MintAtPickup = false
			dOn := *fx.draft
			dOn.MintAtPickup = true

			pOff, err := FreezeDraft(dOff, freezeInputs(fx.plan))
			if err != nil {
				t.Fatal(err)
			}
			pOn, err := FreezeDraft(dOn, freezeInputs(fx.plan))
			if err != nil {
				t.Fatal(err)
			}
			hOff, err := PlanHash(pOff)
			if err != nil {
				t.Fatal(err)
			}
			hOn, err := PlanHash(pOn)
			if err != nil {
				t.Fatal(err)
			}
			if hOff == hOn {
				t.Fatalf("%s: plan_hash did not change with MintAtPickup (%s)", name, hOff)
			}
			dhOff, err := DraftHash(dOff)
			if err != nil {
				t.Fatal(err)
			}
			dhOn, err := DraftHash(dOn)
			if err != nil {
				t.Fatal(err)
			}
			if dhOff == dhOn {
				t.Fatalf("%s: draft_hash did not change with MintAtPickup (%s)", name, dhOff)
			}
		})
	}
}

func TestSubmitNewPickupSeconds(t *testing.T) {
	t.Parallel()
	makeSubmit := func(t *testing.T, fxName string, flag bool) (Submit, ApprovalDraft, ApprovalPlanV1) {
		t.Helper()
		var fx fixture
		for _, f := range fixtures() {
			if f.name == fxName {
				fx = f
				break
			}
		}
		if fx.draft == nil {
			t.Fatalf("missing fixture %s", fxName)
		}
		d := *fx.draft
		d.MintAtPickup = flag
		p, err := FreezeDraft(d, freezeInputs(fx.plan))
		if err != nil {
			t.Fatal(err)
		}
		return Submit{
			Draft:             d,
			Plan:              p,
			ReviewSnapshot:    reviewOK,
			RationaleRedacted: d.Rationale,
			RequiredApprovals: 1,
			AssistDeadline:    t0.Add(5 * time.Second),
			Allowance:         LocalSkew,
		}, d, p
	}

	now := Now{Wall: t0, Elapsed: time.Hour}
	in := Inputs{Epoch: epochA, Settings: LocalSettings}

	t.Run("flagged command job sets 60", func(t *testing.T) {
		sub, _, _ := makeSubmit(t, "write", true)
		rec, ans := Apply(nil, sub, now, in)
		if ans.Code != "" || !ans.Changed || rec.Header.PickupSeconds != PickupWindowSeconds {
			t.Logf("Apply submit: ans=%+v PickupSeconds=%d, want %d", ans, rec.Header.PickupSeconds, PickupWindowSeconds)
			t.Fatal("MUTATION-EFFECT submitnew-ignores-flag")
		}
		if !rec.Payload.Plan.MintAtPickup {
			t.Fatal("stored plan lost MintAtPickup")
		}
	})

	t.Run("flagged transfer sets 60", func(t *testing.T) {
		sub, _, _ := makeSubmit(t, "transfer", true)
		rec, ans := Apply(nil, sub, now, in)
		if ans.Code != "" || !ans.Changed {
			t.Fatalf("Apply submit: %+v", ans)
		}
		if rec.Header.PickupSeconds != PickupWindowSeconds {
			t.Logf("PickupSeconds = %d, want %d", rec.Header.PickupSeconds, PickupWindowSeconds)
			t.Fatal("MUTATION-EFFECT submitnew-ignores-flag")
		}
	})

	t.Run("flagged grant sets 0", func(t *testing.T) {
		sub, _, _ := makeSubmit(t, "grant-all", true)
		rec, ans := Apply(nil, sub, now, in)
		if ans.Code != "" || !ans.Changed {
			t.Fatalf("Apply submit: %+v", ans)
		}
		if rec.Header.PickupSeconds != 0 {
			t.Fatalf("grant PickupSeconds = %d, want 0", rec.Header.PickupSeconds)
		}
		if !rec.Payload.Plan.MintAtPickup {
			t.Fatal("stored grant plan lost MintAtPickup")
		}
	})

	t.Run("unflagged command job sets 0", func(t *testing.T) {
		sub, _, _ := makeSubmit(t, "write", false)
		rec, ans := Apply(nil, sub, now, in)
		if ans.Code != "" || !ans.Changed {
			t.Fatalf("Apply submit: %+v", ans)
		}
		if rec.Header.PickupSeconds != 0 {
			t.Fatalf("legacy PickupSeconds = %d, want 0", rec.Header.PickupSeconds)
		}
	})

	t.Run("planMatchesDraft rejects MintAtPickup mismatch", func(t *testing.T) {
		subOn, dOn, pOn := makeSubmit(t, "write", true)
		subOff, dOff, pOff := makeSubmit(t, "write", false)

		bad1 := subOn
		bad1.Plan = pOff
		if _, ans := Apply(nil, bad1, now, in); ans.Code != CodeInvalidRequest {
			t.Fatalf("draft=true plan=false: got %+v, want invalid_request", ans)
		}
		bad2 := subOff
		bad2.Draft = dOff
		bad2.Plan = pOn
		if _, ans := Apply(nil, bad2, now, in); ans.Code != CodeInvalidRequest {
			t.Fatalf("draft=false plan=true: got %+v, want invalid_request", ans)
		}
		_ = dOn
	})
}

func makePickupR1(t *testing.T, fxName string, pickup bool) R1 {
	t.Helper()
	var fx fixture
	for _, f := range fixtures() {
		if f.name == fxName {
			fx = f
			break
		}
	}
	if fx.draft == nil {
		t.Fatalf("missing fixture %s", fxName)
	}
	d := *fx.draft
	d.MintAtPickup = pickup
	p, err := FreezeDraft(d, freezeInputs(fx.plan))
	if err != nil {
		t.Fatal(err)
	}
	return frozenR1(t, p, 1, "Restart nginx", reviewOK)
}

func approveR1(rec R1, capSec int) R1 {
	decided := t0.Add(10 * time.Second)
	rec.Header.Votes = []Vote{{
		Operator:           "telegram:42",
		Decision:           VoteApprove,
		TS:                 decided,
		Authn:              "telegram",
		ValidityCapSeconds: capSec,
	}}
	rec.Header.Decision = &Decision{
		Status:             ApprovalApproved,
		DecidedAt:          decided,
		DecidedBy:          "telegram:42",
		Epoch:              epochA,
		AssistBound:        AssistBound{State: AssistNotApplicable},
		ValidityCapSeconds: capSec,
	}
	return rec
}

func assertR1RoundTrip(t *testing.T, rec R1, wantSubstrings ...string) []byte {
	t.Helper()
	b, err := EncodeR1(rec)
	if err != nil {
		t.Fatalf("EncodeR1: %v", err)
	}
	for _, sub := range wantSubstrings {
		if !bytes.Contains(b, []byte(sub)) {
			t.Errorf("encoded R1 missing %s", sub)
		}
	}
	back, err := DecodeR1(b)
	if err != nil {
		t.Fatalf("DecodeR1: %v", err)
	}
	again, err := EncodeR1(back)
	if err != nil {
		t.Fatalf("re-EncodeR1: %v", err)
	}
	if !bytes.Equal(again, b) {
		t.Fatal("R1 round-trip changed bytes")
	}
	return b
}

func assertR1Refused(t *testing.T, name string, rec R1) {
	t.Helper()
	if _, err := EncodeR1(rec); codeOf(err) != CodeInvalidRequest {
		t.Errorf("%s: EncodeR1 = %v, want invalid_request", name, err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("%s: marshal: %v", name, err)
	}
	if _, err := DecodeR1(raw); codeOf(err) != CodeRecordCorrupt {
		t.Errorf("%s: DecodeR1 = %v, want record_corrupt", name, err)
	}
}

func TestSLCRecordFieldsRoundTripAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("pickup_seconds valid and refused cases", func(t *testing.T) {
		rec := makePickupR1(t, "write", true)
		b := assertR1RoundTrip(t, rec, `"pickup_seconds":60`, `"mint_at_pickup":true`)

		// Shed pickup record round-trips with pickup_seconds:60.
		shed := Shed(rec)
		assertR1RoundTrip(t, shed, `"pickup_seconds":60`)

		// Strict decode refuses non-canonical pickup_seconds:0.
		legacy := makePickupR1(t, "write", false)
		legacyBytes := assertR1RoundTrip(t, legacy)
		nonCanon := bytes.Replace(legacyBytes, []byte(`"step_count":1,`), []byte(`"step_count":1,"pickup_seconds":0,`), 1)
		if _, err := DecodeR1(nonCanon); codeOf(err) != CodeRecordCorrupt {
			t.Fatalf("DecodeR1 accepted non-canonical pickup_seconds:0: %v", err)
		}

		// Header with pickup_seconds but no plan flag is invalid.
		hdrOnly := makePickupR1(t, "write", false)
		hdrOnly.Header.PickupSeconds = PickupWindowSeconds
		assertR1Refused(t, "pickup_seconds without plan flag", hdrOnly)

		// Plan flag set on execution kind but header pickup_seconds is 0 is invalid.
		planOnly := makePickupR1(t, "write", true)
		planOnly.Header.PickupSeconds = 0
		assertR1Refused(t, "plan flag without pickup_seconds", planOnly)

		// Invalid pickup_seconds values (neither 0 nor 60).
		for _, badVal := range []int{-60, 1, 30, 120} {
			bad := makePickupR1(t, "write", true)
			bad.Header.PickupSeconds = badVal
			assertR1Refused(t, fmt.Sprintf("pickup_seconds=%d", badVal), bad)
			badShed := Shed(bad)
			assertR1Refused(t, fmt.Sprintf("shed pickup_seconds=%d", badVal), badShed)
		}

		// Grant with pickup_seconds is invalid (with or without plan flag, unshed or shed).
		for _, flag := range []bool{false, true} {
			grant := makePickupR1(t, "grant-all", flag)
			grant.Header.PickupSeconds = PickupWindowSeconds
			assertR1Refused(t, fmt.Sprintf("grant pickup_seconds flag=%v", flag), grant)
			assertR1Refused(t, fmt.Sprintf("shed grant pickup_seconds flag=%v", flag), Shed(grant))
		}

		_ = b
	})

	t.Run("minted_at valid and refused cases", func(t *testing.T) {
		mintedAt := t0.Add(25 * time.Second)
		rec := approveR1(makePickupR1(t, "write", true), 0)
		rec.Header.Mint = &MintSlot{State: MintSignatures, Digest: digestA, At: &mintedAt}
		b := assertR1RoundTrip(t, rec, `"minted_at":"`+mintedAt.Format(time.RFC3339Nano)+`"`)

		// Strict decode refuses minted_at:null.
		nullMinted := bytes.Replace(b, []byte(`,"minted_at":"`+mintedAt.Format(time.RFC3339Nano)+`"`), []byte(`,"minted_at":null`), 1)
		if _, err := DecodeR1(nullMinted); codeOf(err) != CodeRecordCorrupt {
			t.Fatalf("DecodeR1 accepted minted_at:null: %v", err)
		}

		// Legacy record cannot carry minted_at.
		legacy := approveR1(makePickupR1(t, "write", false), 0)
		legacy.Header.Mint = &MintSlot{State: MintSignatures, Digest: digestA, At: &mintedAt}
		assertR1Refused(t, "legacy minted_at", legacy)

		// MintError cannot carry minted_at even on a pickup record.
		errMint := approveR1(makePickupR1(t, "write", true), 0)
		errMint.Header.Mint = &MintSlot{State: MintError, Reason: MintReasonWindowClosed, At: &mintedAt}
		assertR1Refused(t, "mint error with minted_at", errMint)

		// Zero and non-UTC minted_at refused.
		zeroTime := time.Time{}
		zeroRec := approveR1(makePickupR1(t, "write", true), 0)
		zeroRec.Header.Mint = &MintSlot{State: MintSignatures, Digest: digestA, At: &zeroTime}
		assertR1Refused(t, "zero minted_at", zeroRec)

		nonUTC := mintedAt.In(time.FixedZone("UTC+2", 2*3600))
		tzRec := approveR1(makePickupR1(t, "write", true), 0)
		tzRec.Header.Mint = &MintSlot{State: MintSignatures, Digest: digestA, At: &nonUTC}
		assertR1Refused(t, "non-UTC minted_at", tzRec)
	})

	t.Run("validity_cap_seconds valid and refused cases", func(t *testing.T) {
		for _, preset := range ValidityCapPresetsExec {
			rec := approveR1(makePickupR1(t, "write", true), preset)
			assertR1RoundTrip(t, rec, fmt.Sprintf(`"validity_cap_seconds":%d`, preset))
		}
		for _, preset := range ValidityCapPresetsGrant {
			rec := approveR1(makePickupR1(t, "grant-all", false), preset)
			assertR1RoundTrip(t, rec, fmt.Sprintf(`"validity_cap_seconds":%d`, preset))
		}

		// Strict decode refuses validity_cap_seconds:0 on vote or decision.
		rec := approveR1(makePickupR1(t, "write", true), 15)
		b := assertR1RoundTrip(t, rec)
		zeroVoteCap := bytes.Replace(b, []byte(`"validity_cap_seconds":15`), []byte(`"validity_cap_seconds":0`), 1)
		if _, err := DecodeR1(zeroVoteCap); codeOf(err) != CodeRecordCorrupt {
			t.Fatalf("DecodeR1 accepted validity_cap_seconds:0: %v", err)
		}

		// Capped deny vote refused (pickup exec and grant).
		denyExec := makePickupR1(t, "write", true)
		denyExec.Header.Votes = []Vote{{Operator: "op", Decision: VoteDeny, TS: t0, Authn: "telegram", ValidityCapSeconds: 15}}
		assertR1Refused(t, "capped deny on exec", denyExec)

		denyGrant := makePickupR1(t, "grant-all", false)
		denyGrant.Header.Votes = []Vote{{Operator: "op", Decision: VoteDeny, TS: t0, Authn: "telegram", ValidityCapSeconds: 900}}
		assertR1Refused(t, "capped deny on grant", denyGrant)

		// Cap on legacy execution record refused (both vote and decision).
		legacyVoteCap := makePickupR1(t, "write", false)
		legacyVoteCap.Header.Votes = []Vote{{Operator: "op", Decision: VoteApprove, TS: t0, Authn: "telegram", ValidityCapSeconds: 15}}
		assertR1Refused(t, "vote cap on legacy exec", legacyVoteCap)

		legacyDecCap := approveR1(makePickupR1(t, "write", false), 0)
		legacyDecCap.Header.Decision.ValidityCapSeconds = 15
		assertR1Refused(t, "decision cap on legacy exec", legacyDecCap)

		// Non-preset and cross-kind caps refused.
		for _, badCap := range []int{-15, 10, 45, 900, 3600} {
			badExecVote := makePickupR1(t, "write", true)
			badExecVote.Header.Votes = []Vote{{Operator: "op", Decision: VoteApprove, TS: t0, Authn: "telegram", ValidityCapSeconds: badCap}}
			assertR1Refused(t, fmt.Sprintf("exec vote cap=%d", badCap), badExecVote)

			badExecDec := approveR1(makePickupR1(t, "write", true), 0)
			badExecDec.Header.Decision.ValidityCapSeconds = badCap
			assertR1Refused(t, fmt.Sprintf("exec decision cap=%d", badCap), badExecDec)
		}
		for _, badCap := range []int{-900, 15, 120, 1800, 86400} {
			badGrantVote := makePickupR1(t, "grant-all", false)
			badGrantVote.Header.Votes = []Vote{{Operator: "op", Decision: VoteApprove, TS: t0, Authn: "telegram", ValidityCapSeconds: badCap}}
			assertR1Refused(t, fmt.Sprintf("grant vote cap=%d", badCap), badGrantVote)

			badGrantDec := approveR1(makePickupR1(t, "grant-all", false), 0)
			badGrantDec.Header.Decision.ValidityCapSeconds = badCap
			assertR1Refused(t, fmt.Sprintf("grant decision cap=%d", badCap), badGrantDec)
		}

		// Decision cap on non-approved decisions refused.
		for _, status := range []ApprovalStatus{ApprovalDenied, ApprovalCanceled, ApprovalExpired, ApprovalError} {
			badDec := makePickupR1(t, "write", true)
			badDec.Header.Decision = &Decision{
				Status: status, DecidedAt: t0, DecidedBy: "op", Epoch: epochA,
				AssistBound: AssistBound{State: AssistNotApplicable}, ValidityCapSeconds: 15,
			}
			assertR1Refused(t, fmt.Sprintf("decision cap on %s", status), badDec)
		}
	})

	t.Run("revoked_at valid on approved execution kinds and refused on non-approved", func(t *testing.T) {
		revokedAt := t0.Add(20 * time.Second)
		for _, tc := range []struct {
			name   string
			pickup bool
		}{
			{"write", false},
			{"write", true},
			{"transfer", false},
			{"transfer", true},
			{"grant-all", false},
		} {
			rec := approveR1(makePickupR1(t, tc.name, tc.pickup), 0)
			rec.Header.RevokedAt = &revokedAt
			b := assertR1RoundTrip(t, rec, `"revoked_at":"`+revokedAt.Format(time.RFC3339Nano)+`"`)
			assertR1RoundTrip(t, Shed(rec), `"revoked_at":"`+revokedAt.Format(time.RFC3339Nano)+`"`)

			// Strict decode refuses revoked_at:null.
			nullRev := bytes.Replace(b, []byte(`,"revoked_at":"`+revokedAt.Format(time.RFC3339Nano)+`"`), []byte(`,"revoked_at":null`), 1)
			if _, err := DecodeR1(nullRev); codeOf(err) != CodeRecordCorrupt {
				t.Fatalf("%s pickup=%v: DecodeR1 accepted revoked_at:null: %v", tc.name, tc.pickup, err)
			}
		}

		// Pending record (Decision == nil) with revoked_at MUST be refused.
		for _, tc := range []struct {
			name   string
			pickup bool
		}{
			{"write", false},
			{"write", true},
			{"transfer", true},
			{"grant-all", false},
		} {
			pending := makePickupR1(t, tc.name, tc.pickup)
			pending.Header.RevokedAt = &revokedAt
			if _, err := EncodeR1(pending); codeOf(err) != CodeInvalidRequest {
				t.Logf("pending %s pickup=%v revoked_at: EncodeR1 = %v, want invalid_request", tc.name, tc.pickup, err)
				t.Fatal("MUTATION-EFFECT revoked-at-allowed-on-pending")
			}
			rawPending, err := json.Marshal(pending)
			if err != nil {
				t.Fatalf("pending %s pickup=%v marshal: %v", tc.name, tc.pickup, err)
			}
			if _, err := DecodeR1(rawPending); codeOf(err) != CodeRecordCorrupt {
				t.Logf("pending %s pickup=%v revoked_at: DecodeR1 = %v, want record_corrupt", tc.name, tc.pickup, err)
				t.Fatal("MUTATION-EFFECT revoked-at-allowed-on-pending")
			}
		}

		// Non-approved terminal decisions with revoked_at MUST be refused.
		for _, status := range []ApprovalStatus{ApprovalDenied, ApprovalCanceled, ApprovalExpired, ApprovalError} {
			nonApproved := makePickupR1(t, "write", true)
			nonApproved.Header.Decision = &Decision{
				Status: status, DecidedAt: t0, DecidedBy: "op", Epoch: epochA,
				AssistBound: AssistBound{State: AssistNotApplicable},
			}
			nonApproved.Header.RevokedAt = &revokedAt
			assertR1Refused(t, fmt.Sprintf("%s with revoked_at", status), nonApproved)
		}
	})
}

// TestFullyGrownRecordWithinR1Reservation verifies SA-9 / SLC-8: a fully grown
// record (with every v0.4 mutable field filled, including ValidityCapSeconds on
// all VoteCap votes, Decision.ValidityCapSeconds, MintSlot.At, RevokedAt and
// MintAtPickup) encodes within R1Reservation, and a record one byte over its
// R1Reservation is refused.
func TestFullyGrownRecordWithinR1Reservation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		frozen R1
	}{
		{"pickup-write-n1", makePickupR1(t, "write", true)},
		{"pickup-transfer-n1", makePickupR1(t, "transfer", true)},
		{"grant-n1", makePickupR1(t, "grant-all", false)},
	}
	for k, v := range worstR1s(t) {
		cases = append(cases, struct {
			name   string
			frozen R1
		}{"worst-" + k, v})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reservation := R1Reservation(tc.frozen)
			// Verify cached-delta R1Reservation equals marshaled grownR1 byte-for-byte.
			grownBound, err := json.Marshal(grownR1(tc.frozen))
			if err != nil {
				t.Fatal(err)
			}
			if reservation != len(grownBound) {
				t.Fatalf("R1Reservation = %d, want len(json.Marshal(grownR1)) = %d", reservation, len(grownBound))
			}

			g := grown(t, tc.frozen)
			if len(g.Header.Votes) != VoteCap(tc.frozen) {
				t.Fatalf("grown votes = %d, want VoteCap %d", len(g.Header.Votes), VoteCap(tc.frozen))
			}
			for i, v := range g.Header.Votes {
				if v.ValidityCapSeconds == 0 {
					t.Fatalf("votes[%d] missing ValidityCapSeconds", i)
				}
			}
			if g.Header.Decision == nil || g.Header.Decision.ValidityCapSeconds == 0 {
				t.Fatal("grown decision missing ValidityCapSeconds")
			}
			if g.Header.RevokedAt == nil {
				t.Fatal("grown record missing RevokedAt")
			}
			if tc.frozen.Header.PickupSeconds > 0 && (g.Header.Mint == nil || g.Header.Mint.At == nil) {
				t.Fatal("grown pickup record missing MintSlot.At")
			}

			b, err := EncodeR1(g)
			if err != nil {
				t.Logf("EncodeR1(grown): %v", err)
				if codeOf(err) == CodeRequestTooLarge || strings.Contains(err.Error(), "R1Reservation") {
					t.Fatal("MUTATION-EFFECT grown-omits-vote-caps")
				}
				t.FailNow()
			}
			if len(b) > reservation {
				t.Logf("grown record encoded to %d bytes, exceeding R1Reservation %d", len(b), reservation)
				t.Fatal("MUTATION-EFFECT grown-omits-vote-caps")
			}
			if got := R1Reservation(g); got != reservation {
				t.Fatalf("R1Reservation drifted from %d at freeze to %d grown", reservation, got)
			}
			if _, err := DecodeR1(b); err != nil {
				t.Fatalf("DecodeR1(grown): %v", err)
			}

			// Exactly at R1Reservation passes; one byte over R1Reservation is refused.
			if err := checkR1Size(g, reservation); err != nil {
				t.Fatalf("checkR1Size at R1Reservation (%d): %v", reservation, err)
			}
			if err := checkR1Size(g, reservation+1); codeOf(err) != CodeRecordCorrupt {
				t.Fatalf("checkR1Size at R1Reservation+1 (%d): got %v, want record_corrupt", reservation+1, err)
			}
			if err := checkR1Size(g, reservation+1); err == nil || !strings.Contains(err.Msg, "R1Reservation") {
				t.Fatalf("checkR1Size refusal message = %v, want R1Reservation", err)
			}
		})
	}
}
