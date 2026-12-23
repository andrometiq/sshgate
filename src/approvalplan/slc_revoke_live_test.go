package approvalplan_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestRevokeGrantLiveAndEventBytes(t *testing.T) {
	t.Parallel()

	t.Run("empty By produces byte-identical revoked event", func(t *testing.T) {
		r := newRig(t)
		grantKey := r.grant(st.ID(1), st.PrincipalA, time.Hour)
		// Submit a grant-covered write before revoking the grant.
		coveredKey := submitPickupJob(t, r, st.ID(2), ap.CoordinatorExecutor, st.Write("systemctl restart app", 60))
		r.s.FlushPass()

		beforeSeq := r.rec(grantKey).Header.OutboxSeq
		ans := r.apply(grantKey, ap.Revoke{})
		if ans.Code != "" || ans.Reason != "" || !ans.Changed {
			t.Fatalf("revoke grant with empty By: %+v", ans)
		}

		rec := r.rec(grantKey)
		if rec.Header.RevokedAt == nil || !rec.Header.RevokedAt.Equal(r.clock.Wall) {
			t.Fatalf("revoked_at = %v, want %v", rec.Header.RevokedAt, r.clock.Wall)
		}
		if len(rec.Header.Outbox) != 1 {
			t.Fatalf("outbox len = %d, want 1 (%+v)", len(rec.Header.Outbox), rec.Header.Outbox)
		}
		gotEvt := rec.Header.Outbox[0]
		if gotEvt.Operator != "" {
			t.Logf("Revoke{} set operator %q, want empty", gotEvt.Operator)
			t.Fatal("MUTATION-EFFECT revoke-sets-operator-when-empty")
		}
		wantEvt := ap.OutboxEvent{Seq: beforeSeq + 1, Kind: ap.EventRevoked}
		gotJSON := mustJSON(t, gotEvt)
		wantJSON := mustJSON(t, wantEvt)
		if gotJSON != wantJSON {
			t.Fatalf("Revoke{} event JSON = %s, want byte-identical %s", gotJSON, wantJSON)
		}

		// Class of revoked grant is settled even if grantLive were stale-true.
		if cls := ap.Class(rec, r.now(), r.s.Settings, true); cls != ap.ClassSettled {
			t.Fatalf("revoked grant class = %s, want settled", cls)
		}
		// Unclaimed grant-decided record stops at Claim with grant_not_live.
		claimAns := r.claim(coveredKey, st.ID(2))
		if claimAns.Claim != ap.ClaimMaterializationError || claimAns.Reason != ap.MintReasonGrantNotLive {
			t.Fatalf("claim on grant-covered write after grant revoke = %+v, want materialization_error{grant_not_live}", claimAns)
		}
	})

	t.Run("non-empty By records Operator on revoked event", func(t *testing.T) {
		for _, by := range []string{"telegram:42", "ops@example.com"} {
			t.Run(by, func(t *testing.T) {
				r := newRig(t)
				grantKey := r.grant(st.ID(1), st.PrincipalA, time.Hour)
				r.s.FlushPass()
				beforeSeq := r.rec(grantKey).Header.OutboxSeq

				ans := r.apply(grantKey, ap.Revoke{By: by})
				if ans.Code != "" || ans.Reason != "" || !ans.Changed {
					t.Fatalf("revoke grant By=%q: %+v", by, ans)
				}
				rec := r.rec(grantKey)
				if len(rec.Header.Outbox) != 1 {
					t.Fatalf("outbox len = %d, want 1", len(rec.Header.Outbox))
				}
				gotEvt := rec.Header.Outbox[0]
				wantEvt := ap.OutboxEvent{Seq: beforeSeq + 1, Kind: ap.EventRevoked, Operator: by}
				if mustJSON(t, gotEvt) != mustJSON(t, wantEvt) {
					t.Fatalf("event = %s, want %s", mustJSON(t, gotEvt), mustJSON(t, wantEvt))
				}
			})
		}
	})
}

func TestRevokeApprovedExecutionUnclaimed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		pickup   bool
		transfer bool
		by       string
	}{
		{name: "pickup command_job with operator", pickup: true, by: "telegram:42"},
		{name: "legacy command_job with operator", pickup: false, by: "ops@example.com"},
		{name: "pickup transfer with operator", pickup: true, transfer: true, by: "telegram:42"},
		{name: "legacy transfer empty By", pickup: false, transfer: true, by: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			var key string
			id := st.ID(1)
			var xferDigests *ap.XferDigests
			if tc.transfer {
				var d ap.XferDigests
				key, d = submitTransfer(t, r, id, tc.pickup)
				xferDigests = &d
			} else if tc.pickup {
				key = submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("systemctl restart nginx", 60))
			} else {
				key = r.submit(id, ap.CoordinatorExecutor, st.Write("systemctl restart nginx", 60))
			}
			r.approve(key)
			beforeSeq := r.rec(key).Header.OutboxSeq

			ans := r.apply(key, ap.Revoke{By: tc.by})
			if ans.Code != "" || ans.Reason != "" || !ans.Changed {
				t.Fatalf("revoke unclaimed: %+v", ans)
			}

			rec := r.rec(key)
			if rec.Header.RevokedAt == nil || !rec.Header.RevokedAt.Equal(r.clock.Wall) {
				t.Fatalf("revoked_at = %v, want %v", rec.Header.RevokedAt, r.clock.Wall)
			}
			if rec.Header.Mint == nil || rec.Header.Mint.State != ap.MintError || rec.Header.Mint.Reason != ap.MintReasonRevoked {
				t.Logf("mint = %+v, want {State:error Reason:revoked}", rec.Header.Mint)
				t.Fatal("MUTATION-EFFECT revoke-unclaimed-no-mint-error")
			}
			if len(rec.Header.Outbox) != 2 {
				t.Fatalf("outbox len = %d, want 2 (%+v)", len(rec.Header.Outbox), rec.Header.Outbox)
			}
			revEvt := rec.Header.Outbox[0]
			mintEvt := rec.Header.Outbox[1]
			wantRev := ap.OutboxEvent{Seq: beforeSeq + 1, Kind: ap.EventRevoked, Operator: tc.by}
			wantMint := ap.OutboxEvent{Seq: beforeSeq + 2, Kind: ap.EventMint, Detail: ap.MintReasonRevoked}
			if mustJSON(t, revEvt) != mustJSON(t, wantRev) {
				t.Fatalf("revoked event = %s, want %s", mustJSON(t, revEvt), mustJSON(t, wantRev))
			}
			if mustJSON(t, mintEvt) != mustJSON(t, wantMint) {
				t.Fatalf("mint event = %s, want %s", mustJSON(t, mintEvt), mustJSON(t, wantMint))
			}

			// Class must be settled immediately.
			if cls := ap.Class(rec, r.now(), r.s.Settings, false); cls != ap.ClassSettled {
				t.Fatalf("unclaimed revoked class = %s, want settled", cls)
			}
			sum := r.view(key)
			if sum.Class != ap.ClassSettled || sum.ExecutionStatus != ap.ExecutionNotExecutable || sum.NotExecutableReason != ap.MintReasonRevoked {
				t.Fatalf("view after unclaimed revoke = %+v", sum)
			}

			// Round-trip codec check for MintReasonRevoked + RevokedAt.
			encoded, err := ap.EncodeR1(rec)
			if err != nil {
				t.Fatalf("EncodeR1 revoked unclaimed: %v", err)
			}
			if _, err := ap.DecodeR1(encoded); err != nil {
				t.Fatalf("DecodeR1 revoked unclaimed: %v", err)
			}

			// Claim after unclaimed revoke answers materialization_error{revoked}.
			in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, XferDigests: xferDigests}
			afterClaim, claimAns := ap.Apply(&rec, ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}, r.now(), in)
			if claimAns.Claim != ap.ClaimMaterializationError || claimAns.Reason != ap.MintReasonRevoked || len(claimAns.Signatures) != 0 || claimAns.Changed {
				t.Fatalf("claim after unclaimed revoke = %+v (changed=%v), want materialization_error{revoked}", claimAns, claimAns.Changed)
			}
			if afterClaim.Header.ClaimCount != 0 {
				t.Fatalf("claim_count = %d, want 0", afterClaim.Header.ClaimCount)
			}

			// Replaying Revoke on the revoked record is a no-op returning not_live.
			again := r.apply(key, ap.Revoke{By: tc.by})
			if again.Code != "" || again.Reason != "not_live" || again.Changed {
				t.Fatalf("second revoke = %+v, want not_live unchanged", again)
			}
		})
	}
}

func TestRevokeApprovedExecutionClaimedBytesHeld(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		pickup   bool
		transfer bool
		by       string
	}{
		{name: "pickup command_job claimed", pickup: true, by: "telegram:42"},
		{name: "legacy command_job claimed", pickup: false, by: "ops@example.com"},
		{name: "pickup transfer claimed", pickup: true, transfer: true, by: "telegram:42"},
		{name: "legacy transfer claimed empty By", pickup: false, transfer: true, by: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			id := st.ID(1)
			var key string
			if tc.transfer {
				var d ap.XferDigests
				key, d = submitTransfer(t, r, id, tc.pickup)
				r.approve(key)
				r.clock.Advance(10 * time.Second)
				rec := r.rec(key)
				in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, XferDigests: &d}
				_, probe := ap.Apply(&rec, ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}, r.now(), in)
				if !probe.MintRequired || probe.MintSpec == nil {
					t.Fatalf("probe claim transfer: %+v", probe)
				}
				in.Minted = []string{st.Sig(id, 0, 1), st.Sig(id, 1, 1)}
				in.MintSpec = probe.MintSpec
				claimed, ans := ap.Apply(&rec, ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}, r.now(), in)
				if ans.Claim != ap.ClaimSignatures || !ans.Changed {
					t.Fatalf("claim transfer: %+v", ans)
				}
				if err := st.CheckTransition(&rec, claimed, r.now()); err != nil {
					t.Fatalf("claim transition: %v", err)
				}
				r.s.Store[key] = claimed
			} else {
				if tc.pickup {
					key = submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("systemctl restart nginx", 60))
				} else {
					key = r.submit(id, ap.CoordinatorExecutor, st.Write("systemctl restart nginx", 60))
				}
				r.approve(key)
				r.clock.Advance(10 * time.Second)
				if claimAns := r.claim(key, id); claimAns.Claim != ap.ClaimSignatures {
					t.Fatalf("first claim: %+v", claimAns)
				}
			}

			r.s.FlushPass()
			beforeSeq := r.rec(key).Header.OutboxSeq
			if len(r.rec(key).Payload.Signatures) == 0 {
				t.Fatal("expected signatures to be held before revoke")
			}

			ans := r.apply(key, ap.Revoke{By: tc.by})
			if ans.Code != "" || ans.Reason != "" || !ans.Changed {
				t.Fatalf("revoke claimed: %+v", ans)
			}

			rec := r.rec(key)
			if rec.Header.RevokedAt == nil || !rec.Header.RevokedAt.Equal(r.clock.Wall) {
				t.Fatalf("revoked_at = %v, want %v", rec.Header.RevokedAt, r.clock.Wall)
			}
			if rec.Header.Mint == nil || rec.Header.Mint.State != ap.MintSignatures {
				t.Fatalf("mint slot overwritten: %+v", rec.Header.Mint)
			}
			if len(rec.Payload.Signatures) != 0 {
				t.Logf("signatures not erased: %v", rec.Payload.Signatures)
				t.Fatal("MUTATION-EFFECT revoke-claimed-no-erase")
			}
			if len(rec.Header.Outbox) != 2 {
				t.Fatalf("outbox len = %d, want 2 (%+v)", len(rec.Header.Outbox), rec.Header.Outbox)
			}
			wantRev := ap.OutboxEvent{Seq: beforeSeq + 1, Kind: ap.EventRevoked, Operator: tc.by}
			wantErase := ap.OutboxEvent{Seq: beforeSeq + 2, Kind: ap.EventErase}
			if mustJSON(t, rec.Header.Outbox[0]) != mustJSON(t, wantRev) {
				t.Fatalf("revoked event = %s, want %s", mustJSON(t, rec.Header.Outbox[0]), mustJSON(t, wantRev))
			}
			if mustJSON(t, rec.Header.Outbox[1]) != mustJSON(t, wantErase) {
				t.Fatalf("erase event = %s, want %s", mustJSON(t, rec.Header.Outbox[1]), mustJSON(t, wantErase))
			}

			// Class must be awaiting_report while before the report horizon.
			if cls := ap.Class(rec, r.now(), r.s.Settings, false); cls != ap.ClassAwaitingReport {
				t.Fatalf("claimed revoked class = %s, want awaiting_report", cls)
			}
			// Repeat Claim answers expired and returns no signatures.
			repeatAns := r.claim(key, id)
			if repeatAns.Claim != ap.ClaimExpired || len(repeatAns.Signatures) != 0 {
				t.Fatalf("repeat claim after claimed revoke = %+v, want expired", repeatAns)
			}

			// Second Revoke answers not_live and changes nothing.
			again := r.apply(key, ap.Revoke{By: tc.by})
			if again.Code != "" || again.Reason != "not_live" || again.Changed {
				t.Fatalf("second revoke on claimed record = %+v, want not_live", again)
			}

			// Once past report horizon, class transitions from awaiting_report to settled.
			lastEnd, ok := ap.LastEnd(rec)
			if !ok {
				t.Fatal("LastEnd returned ok=false")
			}
			atHorizon := ap.Now{Wall: lastEnd.Add(r.s.Settings.ReportHorizon)}
			if cls := ap.Class(rec, atHorizon, r.s.Settings, false); cls != ap.ClassSettled {
				t.Fatalf("claimed revoked class at report horizon = %s, want settled", cls)
			}
			// A final report is still accepted before or after horizon and settles the record.
			if repAns := r.s.Report(key, st.Token(id), reportOf(ap.StepSucceeded)); repAns.Code != "" {
				t.Fatalf("report after claimed revoke: %+v", repAns)
			}
			if cls := ap.Class(r.rec(key), r.now(), r.s.Settings, false); cls != ap.ClassSettled {
				t.Fatalf("class after final report = %s, want settled", cls)
			}
		})
	}
}

func TestRevokeNonLiveAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("pending command_job and grant answer not_live", func(t *testing.T) {
		r := newRig(t)
		jobKey := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(2), "web-1", time.Hour, r.clock.Wall))
		grantKey := ap.RecordKey(st.PrincipalA, st.ID(2))

		for _, key := range []string{jobKey, grantKey} {
			ans := r.apply(key, ap.Revoke{By: st.Operator})
			if ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
				t.Fatalf("revoke pending %s: %+v", key, ans)
			}
			if r.rec(key).Header.RevokedAt != nil {
				t.Fatalf("pending %s got revoked_at", key)
			}
		}
	})

	t.Run("denied canceled expired error answer not_live", func(t *testing.T) {
		r := newRig(t)
		// Denied
		deniedKey := r.submit(st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.AssistArrives(deniedKey, false)
		r.s.Reconcile(deniedKey)
		r.s.Tap(deniedKey, ap.VoteDeny, st.Operator, true)

		// Canceled
		canceledKey := r.submit(st.ID(2), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.Cancel(canceledKey)

		// Error (live notification failure)
		errKey := r.submit(st.ID(3), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.TG.Fail = true
		r.s.Reconcile(errKey)
		r.s.TG.Fail = false

		// Expired
		expKey := r.submit(st.ID(4), ap.CoordinatorExecutor, st.Write("w", 60))
		r.clock.Advance(r.s.Validity + time.Second)
		for _, key := range []string{deniedKey, canceledKey, errKey, expKey} {
			r.apply(key, ap.Tick{})
		}

		for name, key := range map[string]string{
			"denied": deniedKey, "canceled": canceledKey, "error": errKey, "expired": expKey,
		} {
			ans := r.apply(key, ap.Revoke{By: st.Operator})
			if ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
				t.Fatalf("revoke %s: %+v", name, ans)
			}
			if r.rec(key).Header.RevokedAt != nil {
				t.Fatalf("%s got revoked_at", name)
			}
		}
	})

	t.Run("mint error records and shed grants answer not_live", func(t *testing.T) {
		r := newRig(t)
		// grant_not_live
		grantKey := r.grant(st.ID(1), st.PrincipalA, time.Hour)
		coveredKey := submitPickupJob(t, r, st.ID(2), ap.CoordinatorExecutor, st.Write("w", 60))
		r.s.FlushPass()
		r.s.RevokeAlias("web-1")
		if a := r.claim(coveredKey, st.ID(2)); a.Claim != ap.ClaimMaterializationError || a.Reason != ap.MintReasonGrantNotLive {
			t.Fatalf("expected grant_not_live, got %+v", a)
		}
		if ans := r.apply(coveredKey, ap.Revoke{By: st.Operator}); ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
			t.Fatalf("revoke grant_not_live: %+v", ans)
		}

		// Shed grant (revoked + flushed + shed)
		r.s.FlushPass()
		if ans := r.apply(grantKey, ap.ShedRecord{Pressure: true}); !ans.Changed {
			t.Fatalf("shed grant: %+v", ans)
		}
		if ans := r.apply(grantKey, ap.Revoke{By: st.Operator}); ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
			t.Fatalf("revoke shed grant: %+v", ans)
		}
	})

	t.Run("final-reported execution records answer not_live", func(t *testing.T) {
		for _, claimed := range []bool{false, true} {
			name := "unclaimed_negative_report"
			if claimed {
				name = "claimed_reported"
			}
			t.Run(name, func(t *testing.T) {
				r := newRig(t)
				id := st.ID(1)
				key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("w", 60))
				r.approve(key)
				body := negativeReport(1)
				if claimed {
					r.claim(key, id)
					body = reportOf(ap.StepSucceeded)
				}
				if a := r.s.Report(key, st.Token(id), body); a.Code != "" {
					t.Fatalf("report: %+v", a)
				}
				ans := r.apply(key, ap.Revoke{By: st.Operator})
				if ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
					t.Fatalf("revoke reported (%s): %+v", name, ans)
				}
				if r.rec(key).Header.RevokedAt != nil {
					t.Fatalf("reported (%s) got revoked_at", name)
				}
			})
		}
	})

	t.Run("window_closed and erased-by-clock records answer not_live", func(t *testing.T) {
		r := newRig(t)
		unclaimedKey := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.approve(unclaimedKey)

		claimedKey := submitPickupJob(t, r, st.ID(2), ap.CoordinatorExecutor, st.Write("w", 60))
		r.approve(claimedKey)
		r.claim(claimedKey, st.ID(2))

		// Advance past pickup_end and claimed window_end, apply Clock.
		r.clock.Advance(61 * time.Second)
		r.apply(unclaimedKey, ap.Tick{})
		r.apply(claimedKey, ap.Tick{})

		for name, key := range map[string]string{"window_closed": unclaimedKey, "erased": claimedKey} {
			ans := r.apply(key, ap.Revoke{By: st.Operator})
			if ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
				t.Fatalf("revoke %s: %+v", name, ans)
			}
			if r.rec(key).Header.RevokedAt != nil {
				t.Fatalf("%s got revoked_at", name)
			}
		}
	})

	t.Run("grant from prior epoch answers not_live", func(t *testing.T) {
		r := newRig(t)
		grantKey := r.grant(st.ID(1), st.PrincipalA, time.Hour)
		r.s.NewEpoch()
		ans := r.apply(grantKey, ap.Revoke{By: st.Operator})
		if ans.Code != "" || ans.Reason != "not_live" || ans.Changed {
			t.Fatalf("revoke prior-epoch grant: %+v", ans)
		}
		if r.rec(grantKey).Header.RevokedAt != nil {
			t.Fatal("prior-epoch grant got revoked_at")
		}
	})

	t.Run("invalid By rejected with invalid_request", func(t *testing.T) {
		r := newRig(t)
		key := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.approve(key)
		for _, badBy := range []string{"bad operator", "bad\n", "-leading", strings.Repeat("a", ap.MaxOperatorIDBytes+1)} {
			ans := r.apply(key, ap.Revoke{By: badBy})
			if ans.Code != ap.CodeInvalidRequest || ans.Changed {
				t.Fatalf("Revoke{By:%q} = %+v, want invalid_request unchanged", badBy, ans)
			}
		}
		if r.rec(key).Header.RevokedAt != nil || r.rec(key).Header.Mint != nil {
			t.Fatal("invalid By mutated record")
		}
	})

	t.Run("backward clock step never refuses execution revoke (SA-1 rule 3.1)", func(t *testing.T) {
		r := newRig(t)
		unclaimedKey := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
		r.approve(unclaimedKey)

		claimedKey := submitPickupJob(t, r, st.ID(2), ap.CoordinatorExecutor, st.Write("w", 60))
		r.approve(claimedKey)
		r.claim(claimedKey, st.ID(2))

		r.clock.StepWall(-time.Hour)

		ans1 := r.apply(unclaimedKey, ap.Revoke{By: st.Operator})
		if ans1.Code != "" || ans1.Reason != "" || !ans1.Changed || r.rec(unclaimedKey).Header.Mint.Reason != ap.MintReasonRevoked {
			t.Fatalf("unclaimed revoke after step back: %+v", ans1)
		}
		ans2 := r.apply(claimedKey, ap.Revoke{By: st.Operator})
		if ans2.Code != "" || ans2.Reason != "" || !ans2.Changed || len(r.rec(claimedKey).Payload.Signatures) != 0 {
			t.Fatalf("claimed revoke after step back: %+v", ans2)
		}
	})
}

func TestLiveEntryEachState(t *testing.T) {
	t.Parallel()

	t.Run("awaiting_pickup command_job with cap and hosted vs local handle", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(1)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor,
			st.StepSpec{Route: ap.RouteSignedWrite, Command: "systemctl restart app", TTL: 60, Alias: "web-1"},
			st.StepSpec{Route: ap.RouteSignedWrite, Command: "systemctl status app", TTL: 60, Alias: "db-1"},
			st.StepSpec{Route: ap.RouteUnsignedRead, Command: "uptime", Alias: "web-1"},
		)
		r.s.AssistArrives(key, false)
		r.s.Reconcile(key)
		if ans := r.s.TapWithCap(key, ap.VoteApprove, st.Operator, 15, true); ans.Code != "" || ans.Noise {
			t.Fatalf("approve with cap: %+v", ans)
		}
		decidedAt := r.rec(key).Header.Decision.DecidedAt
		r.clock.Advance(12 * time.Second)

		rec := r.rec(key)
		live, ok := ap.LiveEntry(rec, r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false for awaiting_pickup")
		}
		wantHandle := ap.RecordHandle(ap.RecordKey(st.PrincipalA, id))
		if live.RecordHandle != wantHandle || !ap.ValidRecordHandle(live.RecordHandle) {
			t.Fatalf("record_handle = %q, want %q", live.RecordHandle, wantHandle)
		}
		if live.Kind != ap.KindCommandJob {
			t.Fatalf("kind = %s, want command_job", live.Kind)
		}
		if mustJSON(t, live.Aliases) != `["web-1","db-1"]` {
			t.Fatalf("aliases = %v, want [web-1 db-1]", live.Aliases)
		}
		if live.Headline != "systemctl restart app" {
			t.Fatalf("headline = %q, want %q", live.Headline, "systemctl restart app")
		}
		if live.ValidityCapSeconds != 15 {
			t.Fatalf("validity_cap_seconds = %d, want 15", live.ValidityCapSeconds)
		}
		if live.DecidedBy != st.Operator || !live.DecidedAt.Equal(decidedAt) {
			t.Fatalf("decided = (%q, %v), want (%q, %v)", live.DecidedBy, live.DecidedAt, st.Operator, decidedAt)
		}
		if live.State != ap.LiveAwaitingPickup || !live.State.Valid() {
			t.Fatalf("state = %q, want awaiting_pickup", live.State)
		}
		wantEnd := decidedAt.Add(ap.PickupWindowSeconds * time.Second)
		if !live.ExpiresAt.Equal(wantEnd) || live.TimeLeft != 48*time.Second || live.TimeLeftSeconds != 48 {
			t.Fatalf("expiry = (%v, %v, %d), want (%v, 48s, 48)", live.ExpiresAt, live.TimeLeft, live.TimeLeftSeconds, wantEnd)
		}
		if live.GateSkewNote {
			t.Fatal("awaiting_pickup should not set GateSkewNote")
		}

		// Hosted settings derive the hosted record handle.
		hostedSettings := r.s.Settings
		hostedSettings.Hosted = true
		hostedLive, ok := ap.LiveEntry(rec, r.now(), hostedSettings, false)
		if !ok {
			t.Fatal("LiveEntry hosted returned ok=false")
		}
		wantHostedHandle := ap.RecordHandle(ap.HostedRecordKey(st.PrincipalA, "", id))
		if hostedLive.RecordHandle != wantHostedHandle || hostedLive.RecordHandle == wantHandle {
			t.Fatalf("hosted record_handle = %q, want %q", hostedLive.RecordHandle, wantHostedHandle)
		}
	})

	t.Run("awaiting_claim legacy command_job uses first_end claim_end", func(t *testing.T) {
		r := newRig(t)
		key := r.submit(st.ID(1), ap.CoordinatorExecutor, st.Write("cmd-fast", 20), st.Write("cmd-slow", 60))
		decidedAt := r.approve(key)
		r.clock.Advance(5 * time.Second)

		live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false for awaiting_claim")
		}
		if live.State != ap.LiveAwaitingClaim {
			t.Fatalf("state = %q, want awaiting_claim", live.State)
		}
		wantEnd := decidedAt.Add(20 * time.Second)
		if !live.ExpiresAt.Equal(wantEnd) || live.TimeLeft != 15*time.Second || live.TimeLeftSeconds != 15 {
			t.Fatalf("expiry = (%v, %v, %d), want (%v, 15s, 15)", live.ExpiresAt, live.TimeLeft, live.TimeLeftSeconds, wantEnd)
		}
		if live.GateSkewNote {
			t.Fatal("awaiting_claim should not set GateSkewNote")
		}
		if live.Headline != "cmd-fast" {
			t.Fatalf("headline = %q, want cmd-fast", live.Headline)
		}
	})

	t.Run("signed bytes held uses last_end and sets GateSkewNote", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(1)
		key := submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("cmd-1", 20), st.Write("cmd-2", 60))
		r.s.AssistArrives(key, false)
		r.s.Reconcile(key)
		if ans := r.s.TapWithCap(key, ap.VoteApprove, st.Operator, 30, true); ans.Code != "" || ans.Noise {
			t.Fatalf("approve with cap 30: %+v", ans)
		}
		r.s.FlushPass()
		r.clock.Advance(25 * time.Second)
		if ans := r.claim(key, id); ans.Claim != ap.ClaimSignatures {
			t.Fatalf("claim: %+v", ans)
		}
		mintedAt := *r.rec(key).Header.Mint.At
		r.clock.Advance(7 * time.Second)

		live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false for signed")
		}
		if live.State != ap.LiveSigned {
			t.Fatalf("state = %q, want signed", live.State)
		}
		// Effective TTLs are [20, 30], so last_end = minted_at + 30 s.
		wantEnd := mintedAt.Add(30 * time.Second)
		if !live.ExpiresAt.Equal(wantEnd) || live.TimeLeft != 23*time.Second || live.TimeLeftSeconds != 23 {
			t.Fatalf("signed expiry = (%v, %v, %d), want (%v, 23s, 23)", live.ExpiresAt, live.TimeLeft, live.TimeLeftSeconds, wantEnd)
		}
		if !live.GateSkewNote {
			t.Fatal("signed state must set GateSkewNote")
		}
		if live.ValidityCapSeconds != 30 {
			t.Fatalf("validity_cap_seconds = %d, want 30", live.ValidityCapSeconds)
		}
	})

	t.Run("transfer awaiting_pickup and signed", func(t *testing.T) {
		r := newRig(t)
		id := st.ID(1)
		key, digests := submitTransfer(t, r, id, true)
		decidedAt := r.approve(key)
		r.clock.Advance(10 * time.Second)

		live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry transfer awaiting_pickup returned ok=false")
		}
		if live.Kind != ap.KindTransfer || live.State != ap.LiveAwaitingPickup {
			t.Fatalf("transfer live = %+v", live)
		}
		if mustJSON(t, live.Aliases) != `["web-1","db-1"]` {
			t.Fatalf("transfer aliases = %v, want [web-1 db-1]", live.Aliases)
		}
		if live.Headline != "web-1:/etc/app/src.key -> db-1:/etc/app/dst.key" {
			t.Fatalf("transfer headline = %q", live.Headline)
		}
		if live.TimeLeft != 50*time.Second || !live.ExpiresAt.Equal(decidedAt.Add(60*time.Second)) {
			t.Fatalf("transfer pickup time left = %v, expires = %v", live.TimeLeft, live.ExpiresAt)
		}

		// Claim transfer and verify signed state.
		rec := r.rec(key)
		in := ap.Inputs{Epoch: r.s.Epoch, Settings: r.s.Settings, XferDigests: &digests}
		_, probe := ap.Apply(&rec, ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}, r.now(), in)
		in.Minted = []string{st.Sig(id, 0, 1), st.Sig(id, 1, 1)}
		in.MintSpec = probe.MintSpec
		claimed, claimAns := ap.Apply(&rec, ap.Claim{Token: st.Token(id), PlanHash: rec.Header.PlanHash}, r.now(), in)
		if claimAns.Claim != ap.ClaimSignatures {
			t.Fatalf("claim transfer: %+v", claimAns)
		}
		r.clock.Advance(20 * time.Second)
		signedLive, ok := ap.LiveEntry(claimed, r.now(), r.s.Settings, false)
		if !ok || signedLive.State != ap.LiveSigned || !signedLive.GateSkewNote {
			t.Fatalf("transfer signed live = %+v (ok=%v)", signedLive, ok)
		}
		if signedLive.TimeLeft != 280*time.Second {
			t.Fatalf("transfer signed time left = %v, want 280s", signedLive.TimeLeft)
		}
	})

	t.Run("grant live uncapped and capped, scope all and commands", func(t *testing.T) {
		r := newRig(t)
		// 4 h grant capped to 1 h, scope commands.
		r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(1), "web-1", 4*time.Hour, r.clock.Wall, "systemctl restart worker", "systemctl status worker"))
		kCmds := ap.RecordKey(st.PrincipalA, st.ID(1))
		r.s.AssistArrives(kCmds, false)
		r.s.Reconcile(kCmds)
		if ans := r.s.TapWithCap(kCmds, ap.VoteApprove, st.Operator, 3600, true); ans.Code != "" || ans.Noise {
			t.Fatalf("approve capped grant: %+v", ans)
		}
		decidedAt := r.rec(kCmds).Header.Decision.DecidedAt

		// Uncapped scope-all grant.
		kAll := r.grant(st.ID(2), st.PrincipalA, 2*time.Hour)

		r.clock.Advance(10 * time.Minute)

		liveCmds, ok := ap.LiveEntry(r.rec(kCmds), r.now(), r.s.Settings, true)
		if !ok {
			t.Fatal("LiveEntry returned ok=false for live capped grant")
		}
		if liveCmds.State != ap.LiveGrant || liveCmds.Kind != ap.KindStandingGrant || liveCmds.GateSkewNote {
			t.Fatalf("grant live = %+v", liveCmds)
		}
		if mustJSON(t, liveCmds.Aliases) != `["web-1"]` {
			t.Fatalf("grant aliases = %v", liveCmds.Aliases)
		}
		if liveCmds.Headline != "scope: commands (2): systemctl restart worker" {
			t.Fatalf("grant headline = %q", liveCmds.Headline)
		}
		if liveCmds.ValidityCapSeconds != 3600 {
			t.Fatalf("grant cap = %d, want 3600", liveCmds.ValidityCapSeconds)
		}
		wantExp := decidedAt.Add(time.Hour)
		if !liveCmds.ExpiresAt.Equal(wantExp) || liveCmds.TimeLeft != 50*time.Minute || liveCmds.TimeLeftSeconds != 3000 {
			t.Fatalf("grant expiry = (%v, %v, %d), want (%v, 50m, 3000)", liveCmds.ExpiresAt, liveCmds.TimeLeft, liveCmds.TimeLeftSeconds, wantExp)
		}

		// When grantLive projection is false, LiveEntry excludes the grant.
		if _, ok := ap.LiveEntry(r.rec(kCmds), r.now(), r.s.Settings, false); ok {
			t.Fatal("LiveEntry listed grant when grantLive=false")
		}

		liveAll, ok := ap.LiveEntry(r.rec(kAll), r.now(), r.s.Settings, true)
		if !ok || liveAll.Headline != "scope: all" || liveAll.ValidityCapSeconds != 0 {
			t.Fatalf("scope-all grant live = %+v (ok=%v)", liveAll, ok)
		}
	})

	t.Run("in_process_sync pickup respects sync_claim_deadline in awaiting_pickup", func(t *testing.T) {
		r := newRig(t)
		key := submitPickupJob(t, r, st.ID(1), ap.CoordinatorInProcessSync, st.Write("w", 60))
		createdAt := r.rec(key).Header.CreatedAt
		r.clock.Advance(280 * time.Second)
		r.approve(key)
		// pickup_end = created + 340s, SyncClaimDeadline = created + 310s -> claim_end = created + 310s.
		r.clock.Advance(10 * time.Second)
		live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false)
		if !ok || live.State != ap.LiveAwaitingPickup {
			t.Fatalf("sync pickup live = %+v (ok=%v)", live, ok)
		}
		wantEnd := createdAt.Add(ap.SyncClaimWindow)
		if !live.ExpiresAt.Equal(wantEnd) || live.TimeLeft != 20*time.Second || live.TimeLeftSeconds != 20 {
			t.Fatalf("sync pickup expiry = (%v, %v, %d), want (%v, 20s, 20)", live.ExpiresAt, live.TimeLeft, live.TimeLeftSeconds, wantEnd)
		}
	})
}

func TestLiveEntryExclusions(t *testing.T) {
	t.Parallel()
	r := newRig(t)

	// 1. Pending command_job and pending grant.
	pendingJob := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("w", 60))
	r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(2), "web-1", time.Hour, r.clock.Wall))
	pendingGrant := ap.RecordKey(st.PrincipalA, st.ID(2))

	// 2. Denied.
	denied := submitPickupJob(t, r, st.ID(3), ap.CoordinatorExecutor, st.Write("w", 60))
	r.s.AssistArrives(denied, false)
	r.s.Reconcile(denied)
	r.s.Tap(denied, ap.VoteDeny, st.Operator, true)

	// 3. Canceled.
	canceled := submitPickupJob(t, r, st.ID(4), ap.CoordinatorExecutor, st.Write("w", 60))
	r.s.Cancel(canceled)

	// 4. Final-reported (claimed and negative-reported).
	reported := submitPickupJob(t, r, st.ID(5), ap.CoordinatorExecutor, st.Write("w", 60))
	r.approve(reported)
	r.claim(reported, st.ID(5))
	if a := r.s.Report(reported, st.Token(st.ID(5)), reportOf(ap.StepSucceeded)); a.Code != "" {
		t.Fatalf("report: %+v", a)
	}

	// 5. Revoked unclaimed execution record.
	revokedUnclaimed := submitPickupJob(t, r, st.ID(6), ap.CoordinatorExecutor, st.Write("w", 60))
	r.approve(revokedUnclaimed)
	r.apply(revokedUnclaimed, ap.Revoke{By: st.Operator})

	// 6. Revoked claimed execution record.
	revokedClaimed := submitPickupJob(t, r, st.ID(7), ap.CoordinatorExecutor, st.Write("w", 60))
	r.approve(revokedClaimed)
	r.claim(revokedClaimed, st.ID(7))
	r.apply(revokedClaimed, ap.Revoke{By: st.Operator})

	// 7. Revoked grant.
	revokedGrant := r.grant(st.ID(8), st.PrincipalA, time.Hour)
	r.apply(revokedGrant, ap.Revoke{By: st.Operator})

	// 8. Expired pending record.
	expiredPending := submitPickupJob(t, r, st.ID(9), ap.CoordinatorExecutor, st.Write("w", 60))
	r.clock.Advance(r.s.Validity + time.Second)
	r.apply(expiredPending, ap.Tick{})

	excluded := []struct {
		name      string
		key       string
		grantLive bool
	}{
		{"pending_job", pendingJob, false},
		{"pending_grant", pendingGrant, true},
		{"denied", denied, false},
		{"canceled", canceled, false},
		{"final_reported", reported, false},
		{"revoked_unclaimed", revokedUnclaimed, false},
		{"revoked_claimed", revokedClaimed, false},
		{"revoked_grant", revokedGrant, true},
		{"expired_pending", expiredPending, false},
	}
	for _, tc := range excluded {
		t.Run(tc.name, func(t *testing.T) {
			if live, ok := ap.LiveEntry(r.rec(tc.key), r.now(), r.s.Settings, tc.grantLive); ok {
				t.Logf("LiveEntry listed %s record: %+v", tc.name, live)
				if tc.name == "pending_job" || tc.name == "pending_grant" {
					t.Fatal("MUTATION-EFFECT liveentry-lists-pending")
				}
				t.FailNow()
			}
		})
	}
}

func TestLiveEntryExcludesPastClaimEndAfterPureClock(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		pickup  bool
		claimed bool
		advance time.Duration
	}{
		{name: "unclaimed pickup past pickup_end", pickup: true, claimed: false, advance: 60 * time.Second},
		{name: "unclaimed legacy past first_end", pickup: false, claimed: false, advance: 60 * time.Second},
		{name: "claimed pickup past last_end", pickup: true, claimed: true, advance: 60 * time.Second},
		{name: "claimed legacy past last_end", pickup: false, claimed: true, advance: 60 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			id := st.ID(1)
			var key string
			if tc.pickup {
				key = submitPickupJob(t, r, id, ap.CoordinatorExecutor, st.Write("w", 60))
			} else {
				key = r.submit(id, ap.CoordinatorExecutor, st.Write("w", 60))
			}
			r.approve(key)
			if tc.claimed {
				if ans := r.claim(key, id); ans.Claim != ap.ClaimSignatures {
					t.Fatalf("claim: %+v", ans)
				}
			}

			// Advance past claim_end WITHOUT committing Clock to the store.
			r.clock.Advance(tc.advance)
			storedBefore := mustJSON(t, r.rec(key))

			// Precondition: caller applies pure Clock in memory without committing.
			clocked, events := ap.Clock(r.rec(key), r.now(), r.s.Epoch)
			if len(events) == 0 {
				t.Fatal("expected pure Clock to produce closure event past claim_end")
			}
			if live, ok := ap.LiveEntry(clocked, r.now(), r.s.Settings, false); ok {
				t.Fatalf("LiveEntry listed record past claim_end after pure Clock: %+v", live)
			}
			// Pure Clock + LiveEntry must not have mutated the stored record.
			if got := mustJSON(t, r.rec(key)); got != storedBefore {
				t.Fatal("pure Clock/LiveEntry mutated original stored record")
			}
		})
	}
}

func TestLiveEntryHeadlineRedactionAndBounds(t *testing.T) {
	t.Parallel()

	t.Run("prefers redacted ReviewSnapshot over raw ExactCommand", func(t *testing.T) {
		r := newRig(t)
		key := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write("curl -H 'Bearer SUPER_SECRET_TOKEN_123' https://api.example.net", 60))
		r.approve(key)
		rec := r.rec(key)
		// Attach a ReviewSnapshot whose command hides the secret span.
		snap := map[string]any{
			"steps": []any{
				map[string]any{
					"command": map[string]any{
						"segments": []any{
							map[string]any{"text": "curl -H 'Bearer "},
							map[string]any{"hidden": 22, "rule_ids": []string{"bearer"}},
							map[string]any{"text": "' https://api.example.net"},
						},
					},
				},
			},
		}
		rawSnap, err := json.Marshal(snap)
		if err != nil {
			t.Fatal(err)
		}
		rec.Payload.ReviewSnapshot = rawSnap

		live, ok := ap.LiveEntry(rec, r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false")
		}
		if strings.Contains(live.Headline, "SUPER_SECRET_TOKEN_123") {
			t.Fatalf("headline leaked raw secret: %q", live.Headline)
		}
		want := "curl -H 'Bearer " + ap.HiddenMarker(22, []string{"bearer"}) + "' https://api.example.net"
		if live.Headline != want {
			t.Fatalf("headline = %q, want %q", live.Headline, want)
		}
	})

	t.Run("bounds long commands without splitting escapes or markers", func(t *testing.T) {
		r := newRig(t)
		longCmd := strings.Repeat("a", 115) + "\n" + "more-text-beyond-bound"
		key := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write(longCmd, 60))
		r.approve(key)
		rec := r.rec(key)

		live, ok := ap.LiveEntry(rec, r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false")
		}
		if len(live.Headline) > ap.MaxLiveHeadlineBytes {
			t.Fatalf("headline len = %d > %d: %q", len(live.Headline), ap.MaxLiveHeadlineBytes, live.Headline)
		}
		if !strings.HasSuffix(live.Headline, "...") {
			t.Fatalf("truncated headline missing ellipsis: %q", live.Headline)
		}
		if strings.ContainsAny(live.Headline, "\n\r") {
			t.Fatalf("headline contains raw newline: %q", live.Headline)
		}
		// Must not cut inside the \x0a escape sequence.
		if strings.Contains(live.Headline, `\x0...`) || strings.HasSuffix(live.Headline, `\...`) || strings.HasSuffix(live.Headline, `\x...`) {
			t.Fatalf("headline split escape token: %q", live.Headline)
		}
	})

	t.Run("escapes spoofed renderer glyphs in fallback path", func(t *testing.T) {
		r := newRig(t)
		cmd := "echo " + ap.GlyphHiddenOpen + "fake" + ap.GlyphHiddenClose
		key := submitPickupJob(t, r, st.ID(1), ap.CoordinatorExecutor, st.Write(cmd, 60))
		r.approve(key)

		live, ok := ap.LiveEntry(r.rec(key), r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry returned ok=false")
		}
		if strings.Contains(live.Headline, ap.GlyphHiddenOpen) || strings.Contains(live.Headline, ap.GlyphHiddenClose) {
			t.Fatalf("fallback headline kept unescaped renderer glyphs: %q", live.Headline)
		}
	})

	t.Run("redacts transfer paths and grant commands from ReviewSnapshot", func(t *testing.T) {
		r := newRig(t)
		tKey, _ := submitTransfer(t, r, st.ID(1), true)
		r.approve(tKey)
		tRec := r.rec(tKey)
		tSnap, err := json.Marshal(map[string]any{
			"transfer": map[string]any{
				"source":      map[string]any{"path": map[string]any{"segments": []any{map[string]any{"text": "/etc/"}, map[string]any{"hidden": 8, "rule_ids": []string{"secret"}}}}},
				"destination": map[string]any{"path": map[string]any{"segments": []any{map[string]any{"text": "/srv/dst"}}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		tRec.Payload.ReviewSnapshot = tSnap
		tLive, ok := ap.LiveEntry(tRec, r.now(), r.s.Settings, false)
		if !ok {
			t.Fatal("LiveEntry transfer returned ok=false")
		}
		wantTransfer := "web-1:/etc/" + ap.HiddenMarker(8, []string{"secret"}) + " -> db-1:/srv/dst"
		if tLive.Headline != wantTransfer {
			t.Fatalf("transfer redacted headline = %q, want %q", tLive.Headline, wantTransfer)
		}

		r.s.Submit(st.PrincipalA, st.GrantDraft(st.ID(2), "web-1", time.Hour, r.clock.Wall, "cmd SECRET_VAL"))
		gKey := ap.RecordKey(st.PrincipalA, st.ID(2))
		r.approve(gKey)
		gRec := r.rec(gKey)
		gSnap, err := json.Marshal(map[string]any{
			"grant": map[string]any{
				"scope": "commands",
				"commands": []any{
					map[string]any{"segments": []any{map[string]any{"text": "cmd "}, map[string]any{"hidden": 10, "rule_ids": []string{"tok"}}}},
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		gRec.Payload.ReviewSnapshot = gSnap
		gLive, ok := ap.LiveEntry(gRec, r.now(), r.s.Settings, true)
		if !ok {
			t.Fatal("LiveEntry grant returned ok=false")
		}
		if strings.Contains(gLive.Headline, "SECRET_VAL") {
			t.Fatalf("grant headline leaked raw secret: %q", gLive.Headline)
		}
		wantGrant := "scope: commands: cmd " + ap.HiddenMarker(10, []string{"tok"})
		if gLive.Headline != wantGrant {
			t.Fatalf("grant redacted headline = %q, want %q", gLive.Headline, wantGrant)
		}
	})
}
