package approvalwire_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
)

func pickupWriteDraft(t testing.TB) approvalplan.ApprovalDraft {
	t.Helper()
	d := draft(t, "write")
	d.MintAtPickup = true
	return d
}

func pickupClaimResponse(capSeconds int) approvalwire.Response {
	decided := t0.Add(20 * time.Second)
	signedAt := t0.Add(50 * time.Second)
	r := ok()
	r.Claim = &approvalwire.ClaimAnswer{
		Status:             approvalplan.ClaimSignatures,
		DecidedAt:          &decided,
		Signatures:         []string{signature, signature},
		SignedAt:           &signedAt,
		ValidityCapSeconds: capSeconds,
	}
	return r
}

func revokedClaimResponse() approvalwire.Response {
	r := ok()
	r.Claim = &approvalwire.ClaimAnswer{
		Status: approvalplan.ClaimMaterializationError,
		Reason: approvalplan.MintReasonRevoked,
	}
	return r
}

// TestSLCGoldenFixturesRoundTrip pins the local and hosted v0.4 fixtures
// (claim-signatures-pickup, claim-materialization-revoked, submit-draft-pickup)
// and verifies byte-identical round-trips on both planes.
func TestSLCGoldenFixturesRoundTrip(t *testing.T) {
	t.Run("submit-draft-pickup", func(t *testing.T) {
		d := pickupWriteDraft(t)

		localReq := approvalwire.SubmitRequest{
			ApprovalProto: approvalwire.Proto,
			Kind:          approvalwire.KindSubmit,
			Draft:         d,
		}
		localLine := mustLocalRequest(t, localReq)
		golden(t, "local/request-submit-draft-pickup.json", localLine)
		if !bytes.Contains(localLine, []byte(`"mint_at_pickup":true`)) {
			t.Fatalf("local pickup submit missing mint_at_pickup: %s", localLine)
		}
		gotLocal, err := approvalwire.DecodeLocalRequest(localLine)
		if err != nil {
			t.Fatalf("DecodeLocalRequest: %v", err)
		}
		if !reflect.DeepEqual(gotLocal, localReq) {
			t.Fatalf("local decoded %#v; want %#v", gotLocal, localReq)
		}
		againLocal, err := approvalwire.MarshalLocalRequest(gotLocal)
		if err != nil || !bytes.Equal(againLocal, localLine) {
			t.Fatalf("local round-trip drifted: err=%v", err)
		}

		hostedReq := approvalwire.HostedSubmitBody{
			ApprovalProto: approvalwire.Proto,
			RequesterSub:  sub,
			Draft:         d,
		}
		hostedBody, err := approvalwire.MarshalHostedBody(hostedReq)
		if err != nil {
			t.Fatalf("MarshalHostedBody: %v", err)
		}
		golden(t, "hosted/body-submit-draft-pickup.json", hostedBody)
		if !bytes.Contains(hostedBody, []byte(`"mint_at_pickup":true`)) {
			t.Fatalf("hosted pickup submit missing mint_at_pickup: %s", hostedBody)
		}
		gotHosted, err := approvalwire.DecodeHostedBody(approvalwire.KindSubmit, hostedBody)
		if err != nil {
			t.Fatalf("DecodeHostedBody: %v", err)
		}
		if !reflect.DeepEqual(gotHosted, hostedReq) {
			t.Fatalf("hosted decoded %#v; want %#v", gotHosted, hostedReq)
		}
		againHosted, err := approvalwire.MarshalHostedBody(gotHosted)
		if err != nil || !bytes.Equal(againHosted, hostedBody) {
			t.Fatalf("hosted round-trip drifted: err=%v", err)
		}

		// Non-canonical explicit false is refused by strict canonical decoding.
		badLocal := bytes.Replace(localLine, []byte(`"mint_at_pickup":true`), []byte(`"mint_at_pickup":false`), 1)
		var ce *approvalplan.CodeError
		if _, err := approvalwire.DecodeLocalRequest(badLocal); !errors.As(err, &ce) || ce.Code != approvalplan.CodeInvalidRequest {
			t.Errorf("local mint_at_pickup:false: %v; want invalid_request", err)
		}
		badHosted := bytes.Replace(hostedBody, []byte(`"mint_at_pickup":true`), []byte(`"mint_at_pickup":false`), 1)
		if _, err := approvalwire.DecodeHostedBody(approvalwire.KindSubmit, badHosted); !errors.As(err, &ce) || ce.Code != approvalplan.CodeInvalidRequest {
			t.Errorf("hosted mint_at_pickup:false: %v; want invalid_request", err)
		}
	})

	responseFixtures := []struct {
		name string
		resp approvalwire.Response
	}{
		{"claim-signatures-pickup", pickupClaimResponse(15)},
		{"claim-materialization-revoked", revokedClaimResponse()},
	}
	for _, tc := range responseFixtures {
		t.Run(tc.name, func(t *testing.T) {
			localLine, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, tc.resp)
			if err != nil {
				t.Fatalf("MarshalLocalResponse: %v", err)
			}
			golden(t, "local/response-"+tc.name+".json", localLine)
			gotLocal, err := approvalwire.DecodeLocalResponse(approvalwire.KindClaim, localLine)
			if err != nil {
				t.Fatalf("DecodeLocalResponse: %v", err)
			}
			if !reflect.DeepEqual(gotLocal, tc.resp) {
				t.Fatalf("local decoded %#v; want %#v", gotLocal, tc.resp)
			}
			againLocal, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, gotLocal)
			if err != nil || !bytes.Equal(againLocal, localLine) {
				t.Fatalf("local round-trip drifted: err=%v", err)
			}

			status, hostedBody, err := approvalwire.MarshalHostedResponse(approvalwire.KindClaim, tc.resp)
			if err != nil || status != http.StatusOK {
				t.Fatalf("MarshalHostedResponse: status=%d err=%v", status, err)
			}
			golden(t, "hosted/response-"+tc.name+".json", hostedBody)
			if !bytes.Equal(append(bytes.Clone(hostedBody), '\n'), localLine) {
				t.Fatalf("hosted response body differs from local frame")
			}
			gotHosted, err := approvalwire.ClassifyHostedResponse(approvalwire.KindClaim, status, "application/json", hostedBody)
			if err != nil {
				t.Fatalf("ClassifyHostedResponse: %v", err)
			}
			if !reflect.DeepEqual(gotHosted, tc.resp) {
				t.Fatalf("hosted decoded %#v; want %#v", gotHosted, tc.resp)
			}
			status2, againHosted, err := approvalwire.MarshalHostedResponse(approvalwire.KindClaim, gotHosted)
			if err != nil || status2 != http.StatusOK || !bytes.Equal(againHosted, hostedBody) {
				t.Fatalf("hosted round-trip drifted: status=%d err=%v", status2, err)
			}

			for _, banned := range []string{"executor_claim_token_hash", "claim_token_hash", "draft_hash"} {
				if bytes.Contains(localLine, []byte(banned)) {
					t.Errorf("%s carries %s", tc.name, banned)
				}
			}
		})
	}
}

// TestSLCDraftAndPlanPassThrough verifies that MintAtPickup passes through both
// local and hosted submit frames into FreezeDraft and alters plan_hash, and
// also passes through for transfer drafts.
func TestSLCDraftAndPlanPassThrough(t *testing.T) {
	legacyDraft := draft(t, "write")
	pickupDraft := pickupWriteDraft(t)

	freeze := func(d approvalplan.ApprovalDraft) (approvalplan.ApprovalPlanV1, string) {
		t.Helper()
		p, err := approvalplan.FreezeDraft(d, approvalplan.FreezeInputs{
			RequesterPrincipal: sub,
			Now:                t0,
			Validity:           approvalplan.ValidityDefault,
		})
		if err != nil {
			t.Fatalf("FreezeDraft: %v", err)
		}
		h, err := approvalplan.PlanHash(p)
		if err != nil {
			t.Fatalf("PlanHash: %v", err)
		}
		return p, h
	}

	legacyPlan, legacyHash := freeze(legacyDraft)
	if legacyPlan.MintAtPickup {
		t.Fatal("legacy plan unexpectedly has MintAtPickup=true")
	}

	// Local round-trip into FreezeDraft.
	localLine := mustLocalRequest(t, approvalwire.SubmitRequest{
		ApprovalProto: approvalwire.Proto, Kind: approvalwire.KindSubmit, Draft: pickupDraft,
	})
	decLocal, err := approvalwire.DecodeLocalRequest(localLine)
	if err != nil {
		t.Fatalf("DecodeLocalRequest: %v", err)
	}
	localPlan, localHash := freeze(decLocal.(approvalwire.SubmitRequest).Draft)
	if !localPlan.MintAtPickup {
		t.Fatal("local decoded pickup draft did not freeze with MintAtPickup=true")
	}
	if localHash == legacyHash {
		t.Fatal("plan_hash did not change for pickup draft")
	}

	// Hosted round-trip into FreezeDraft.
	hostedBody, err := approvalwire.MarshalHostedBody(approvalwire.HostedSubmitBody{
		ApprovalProto: approvalwire.Proto, RequesterSub: sub, Draft: pickupDraft,
	})
	if err != nil {
		t.Fatalf("MarshalHostedBody: %v", err)
	}
	decHosted, err := approvalwire.DecodeHostedBody(approvalwire.KindSubmit, hostedBody)
	if err != nil {
		t.Fatalf("DecodeHostedBody: %v", err)
	}
	hostedPlan, hostedHash := freeze(decHosted.(approvalwire.HostedSubmitBody).Draft)
	if !hostedPlan.MintAtPickup || hostedHash != localHash {
		t.Fatalf("hosted plan mismatch: MintAtPickup=%v hash=%s want=%s", hostedPlan.MintAtPickup, hostedHash, localHash)
	}

	// Transfer draft with MintAtPickup also round-trips on local and hosted.
	xfer := draft(t, "transfer")
	xfer.MintAtPickup = true
	xferLocal := mustLocalRequest(t, approvalwire.SubmitRequest{
		ApprovalProto: approvalwire.Proto, Kind: approvalwire.KindSubmit, Draft: xfer,
	})
	gotXferLocal, err := approvalwire.DecodeLocalRequest(xferLocal)
	if err != nil || !gotXferLocal.(approvalwire.SubmitRequest).Draft.MintAtPickup {
		t.Fatalf("transfer local round-trip: err=%v got=%#v", err, gotXferLocal)
	}
	xferHosted, err := approvalwire.MarshalHostedBody(approvalwire.HostedSubmitBody{
		ApprovalProto: approvalwire.Proto, RequesterSub: sub, Draft: xfer,
	})
	if err != nil {
		t.Fatalf("transfer hosted marshal: %v", err)
	}
	gotXferHosted, err := approvalwire.DecodeHostedBody(approvalwire.KindSubmit, xferHosted)
	if err != nil || !gotXferHosted.(approvalwire.HostedSubmitBody).Draft.MintAtPickup {
		t.Fatalf("transfer hosted round-trip: err=%v got=%#v", err, gotXferHosted)
	}
}

// TestSLCPickupClaimSignaturesRoundTrip checks uncapped pickup answers, every
// execution cap preset, legacy omitempty absence, and worst-case frame sizing.
func TestSLCPickupClaimSignaturesRoundTrip(t *testing.T) {
	// Uncapped pickup: signed_at present, validity_cap_seconds omitted.
	uncapped := pickupClaimResponse(0)
	localLine, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, uncapped)
	if err != nil {
		t.Fatalf("uncapped MarshalLocalResponse: %v", err)
	}
	if !bytes.Contains(localLine, []byte(`"signed_at":"2026-10-15T09:30:50Z"`)) {
		t.Fatalf("uncapped pickup missing signed_at: %s", localLine)
	}
	if bytes.Contains(localLine, []byte(`"validity_cap_seconds"`)) {
		t.Fatalf("uncapped pickup encoded validity_cap_seconds: %s", localLine)
	}
	gotLocal, err := approvalwire.DecodeLocalResponse(approvalwire.KindClaim, localLine)
	if err != nil || !reflect.DeepEqual(gotLocal, uncapped) {
		t.Fatalf("uncapped local decode: err=%v got=%#v", err, gotLocal)
	}
	status, hostedBody, err := approvalwire.MarshalHostedResponse(approvalwire.KindClaim, uncapped)
	if err != nil || status != http.StatusOK {
		t.Fatalf("uncapped MarshalHostedResponse: status=%d err=%v", status, err)
	}
	gotHosted, err := approvalwire.ClassifyHostedResponse(approvalwire.KindClaim, status, "application/json", hostedBody)
	if err != nil || !reflect.DeepEqual(gotHosted, uncapped) {
		t.Fatalf("uncapped hosted decode: err=%v got=%#v", err, gotHosted)
	}

	// Every valid execution preset round-trips identically on both planes.
	for _, preset := range approvalplan.ValidityCapPresetsExec {
		resp := pickupClaimResponse(preset)
		line, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, resp)
		if err != nil {
			t.Fatalf("preset %d local marshal: %v", preset, err)
		}
		dec, err := approvalwire.DecodeLocalResponse(approvalwire.KindClaim, line)
		if err != nil || !reflect.DeepEqual(dec, resp) {
			t.Fatalf("preset %d local decode: err=%v got=%#v", preset, err, dec)
		}
		st, body, err := approvalwire.MarshalHostedResponse(approvalwire.KindClaim, resp)
		if err != nil || st != http.StatusOK {
			t.Fatalf("preset %d hosted marshal: status=%d err=%v", preset, st, err)
		}
		hdec, err := approvalwire.ClassifyHostedResponse(approvalwire.KindClaim, st, "application/json", body)
		if err != nil || !reflect.DeepEqual(hdec, resp) {
			t.Fatalf("preset %d hosted decode: err=%v got=%#v", preset, err, hdec)
		}
	}

	// Legacy ClaimAnswer omits both signed_at and validity_cap_seconds.
	legacyLine, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, localResponses()["claim-signatures"].resp)
	if err != nil {
		t.Fatalf("legacy marshal: %v", err)
	}
	if bytes.Contains(legacyLine, []byte("signed_at")) || bytes.Contains(legacyLine, []byte("validity_cap_seconds")) {
		t.Fatalf("legacy claim response carries v0.4 fields: %s", legacyLine)
	}

	// Worst-case pickup ClaimAnswer with MaxSteps signatures still fits MaxFrameBytes.
	perStep := approvalplan.MaxTotalBytes / approvalplan.MaxSteps
	payload := 6*perStep + 6*approvalplan.MaxFingerprintBytes + 256
	sig := "SSHGATE_SIG:" + strings.Repeat("A", 86) + ":" + strings.Repeat("B", 4*((payload+2)/3))
	sigs := make([]string, approvalplan.MaxSteps)
	for i := range sigs {
		sigs[i] = sig
	}
	decided, signedAt := t0, t0.Add(30*time.Second)
	worst := ok()
	worst.Claim = &approvalwire.ClaimAnswer{
		Status:             approvalplan.ClaimSignatures,
		DecidedAt:          &decided,
		Signatures:         sigs,
		SignedAt:           &signedAt,
		ValidityCapSeconds: 120,
	}
	if _, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, worst); err != nil {
		t.Fatalf("worst-case pickup ClaimAnswer exceeded frame limit: %v", err)
	}
}

// assertInvalidClaimAnswer verifies that an invalid ClaimAnswer is refused by
// MarshalLocalResponse, MarshalHostedResponse, DecodeLocalResponse, and
// ClassifyHostedResponse.
func assertInvalidClaimAnswer(t *testing.T, resp approvalwire.Response) {
	t.Helper()
	if _, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, resp); err == nil {
		t.Errorf("MarshalLocalResponse accepted invalid claim answer: %+v", resp.Claim)
	}
	if _, _, err := approvalwire.MarshalHostedResponse(approvalwire.KindClaim, resp); err == nil {
		t.Errorf("MarshalHostedResponse accepted invalid claim answer: %+v", resp.Claim)
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	_, decErr := approvalwire.DecodeLocalResponse(approvalwire.KindClaim, append(bytes.Clone(raw), '\n'))
	var we *approvalwire.WireError
	if decErr == nil || errors.As(decErr, &we) || errors.Is(decErr, approvalwire.ErrSignerIncompatible) {
		t.Errorf("DecodeLocalResponse accepted or misclassified invalid claim answer: %v", decErr)
	}
	_, hostErr := approvalwire.ClassifyHostedResponse(approvalwire.KindClaim, http.StatusOK, "application/json", raw)
	if !errors.Is(hostErr, approvalwire.ErrTransport) {
		t.Errorf("ClassifyHostedResponse = %v; want ErrTransport for malformed envelope", hostErr)
	}
}

// TestSLCClaimSignedAtRefusedOnNonSignatures proves that signed_at is refused
// on every non-signatures claim status on both local and hosted planes.
// Kills the S5 mutant that drops the signed_at-only-with-signatures check.
func TestSLCClaimSignedAtRefusedOnNonSignatures(t *testing.T) {
	signedAt := t0.Add(50 * time.Second)
	cases := []struct {
		name  string
		claim approvalwire.ClaimAnswer
	}{
		{"not_ready", approvalwire.ClaimAnswer{Status: approvalplan.ClaimNotReady, SignedAt: &signedAt}},
		{"denied", approvalwire.ClaimAnswer{Status: approvalplan.ClaimDenied, SignedAt: &signedAt}},
		{"canceled", approvalwire.ClaimAnswer{Status: approvalplan.ClaimCanceled, SignedAt: &signedAt}},
		{"expired", approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired, SignedAt: &signedAt}},
		{"error", approvalwire.ClaimAnswer{Status: approvalplan.ClaimError, SignedAt: &signedAt}},
		{"execution_reported", approvalwire.ClaimAnswer{Status: approvalplan.ClaimExecutionReported, Class: approvalplan.ClassSucceeded, SignedAt: &signedAt}},
		{"materialization_error_grant", approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonGrantNotLive, SignedAt: &signedAt}},
		{"materialization_error_revoked", approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonRevoked, SignedAt: &signedAt}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ok()
			c := tc.claim
			resp.Claim = &c
			if _, err := approvalwire.MarshalLocalResponse(approvalwire.KindClaim, resp); err == nil {
				t.Logf("MarshalLocalResponse accepted signed_at on %s", tc.name)
				t.Fatal("MUTATION-EFFECT wire-signed-at-non-signatures")
			}
			assertInvalidClaimAnswer(t, resp)
		})
	}
}

// TestSLCClaimSignedAtInvalidStampRefused refuses zero and non-UTC signed_at
// timestamps even on status=signatures.
func TestSLCClaimSignedAtInvalidStampRefused(t *testing.T) {
	decided := t0.Add(20 * time.Second)
	zero := time.Time{}
	nonUTC := time.Date(2026, 10, 15, 15, 0, 50, 0, time.FixedZone("UTC+5:30", 5*3600+30*60))

	for _, tc := range []struct {
		name string
		at   time.Time
	}{
		{"zero", zero},
		{"non_utc", nonUTC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := tc.at
			resp := ok()
			resp.Claim = &approvalwire.ClaimAnswer{
				Status:     approvalplan.ClaimSignatures,
				DecidedAt:  &decided,
				Signatures: []string{signature},
				SignedAt:   &at,
			}
			assertInvalidClaimAnswer(t, resp)
		})
	}
}

// TestSLCClaimValidityCapRefused refuses non-preset caps (including negatives
// and grant presets), caps without signed_at, and caps on non-signatures
// statuses.
func TestSLCClaimValidityCapRefused(t *testing.T) {
	nonPresets := []int{-15, -1, 1, 14, 16, 45, 90, 180, 300, 900, 3600, 14400}
	for _, capSec := range nonPresets {
		t.Run(fmt.Sprintf("non_preset_%d", capSec), func(t *testing.T) {
			assertInvalidClaimAnswer(t, pickupClaimResponse(capSec))
		})
	}

	t.Run("cap_without_signed_at", func(t *testing.T) {
		decided := t0.Add(20 * time.Second)
		resp := ok()
		resp.Claim = &approvalwire.ClaimAnswer{
			Status:             approvalplan.ClaimSignatures,
			DecidedAt:          &decided,
			Signatures:         []string{signature},
			ValidityCapSeconds: 15,
		}
		assertInvalidClaimAnswer(t, resp)
	})

	nonSigCases := []struct {
		name  string
		claim approvalwire.ClaimAnswer
	}{
		{"not_ready", approvalwire.ClaimAnswer{Status: approvalplan.ClaimNotReady, ValidityCapSeconds: 15}},
		{"denied", approvalwire.ClaimAnswer{Status: approvalplan.ClaimDenied, ValidityCapSeconds: 15}},
		{"canceled", approvalwire.ClaimAnswer{Status: approvalplan.ClaimCanceled, ValidityCapSeconds: 15}},
		{"expired", approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired, ValidityCapSeconds: 15}},
		{"error", approvalwire.ClaimAnswer{Status: approvalplan.ClaimError, ValidityCapSeconds: 15}},
		{"execution_reported", approvalwire.ClaimAnswer{Status: approvalplan.ClaimExecutionReported, Class: approvalplan.ClassSucceeded, ValidityCapSeconds: 15}},
		{"materialization_error", approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonRevoked, ValidityCapSeconds: 15}},
	}
	for _, tc := range nonSigCases {
		t.Run("non_sig_"+tc.name, func(t *testing.T) {
			resp := ok()
			c := tc.claim
			resp.Claim = &c
			assertInvalidClaimAnswer(t, resp)
		})
	}
}

// TestSLCMintReasonRevokedChecks ensures revoked is accepted only on
// materialization_error, while window_closed and unknown reasons stay refused.
func TestSLCMintReasonRevokedChecks(t *testing.T) {
	decided := t0.Add(20 * time.Second)
	cases := []struct {
		name  string
		claim approvalwire.ClaimAnswer
	}{
		{"revoked_on_signatures", approvalwire.ClaimAnswer{Status: approvalplan.ClaimSignatures, Reason: approvalplan.MintReasonRevoked, DecidedAt: &decided, Signatures: []string{signature}}},
		{"revoked_on_expired", approvalwire.ClaimAnswer{Status: approvalplan.ClaimExpired, Reason: approvalplan.MintReasonRevoked}},
		{"revoked_on_not_ready", approvalwire.ClaimAnswer{Status: approvalplan.ClaimNotReady, Reason: approvalplan.MintReasonRevoked}},
		{"window_closed_on_materialization_error", approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: approvalplan.MintReasonWindowClosed}},
		{"unknown_reason", approvalwire.ClaimAnswer{Status: approvalplan.ClaimMaterializationError, Reason: "revoked_later"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ok()
			c := tc.claim
			resp.Claim = &c
			assertInvalidClaimAnswer(t, resp)
		})
	}
}
