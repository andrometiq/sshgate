package sqlitestore

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/policystore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	"github.com/karthikeyan5/sshgate/src/policy"
	"github.com/karthikeyan5/sshgate/src/policyauthority"
	"github.com/karthikeyan5/sshgate/src/policywire"
)

func TestMigration10PendingIndexAndClearLockout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "m10.db")
	db := lockoutDB(t, path, "alice")

	// Seed both pending (decision_status IS NULL) and settled rows so SQLite's
	// planner exercises the partial covering index realistically.
	for i := 0; i < 40; i++ {
		var dec any
		if i%2 == 0 {
			dec = "approved"
		}
		_, err := db.db.ExecContext(ctx, `INSERT INTO approvals_v2 (
			client_id, sub_principal, request_id, record_json,
			decision_status, decided_at, mint_state, mint_error_reason,
			last_window_end, claim_count, final_class, audited_complete,
			shed, payload_bytes, submit_not_after, created_at,
			request_expires_at, view_status, class, next_due_at, record_handle
		) VALUES (?, '', ?, ?, ?, NULL, 'none', NULL, NULL, 0, NULL, 1, 0, 2, ?, ?, ?, 'pending', 'pending', ?, ?)`,
			"alice", fmt.Sprintf("a2_%022d", i), []byte("{}"), dec,
			int64(2000+i), int64(1000+i), int64(2000+i), int64(2000+i), fmt.Sprintf("hdl%09d", i))
		if err != nil {
			t.Fatalf("seed row %d: %v", i, err)
		}
	}

	checkPlan := func(label, q string, args ...any) {
		t.Helper()
		rows, err := db.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatalf("EXPLAIN (%s): %v", label, err)
		}
		defer rows.Close()
		var details []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatalf("scan plan (%s): %v", label, err)
			}
			details = append(details, detail)
		}
		joined := strings.Join(details, "\n")
		if !strings.Contains(joined, "idx_approvals_v2_pending") {
			t.Fatalf("EXPLAIN (%s) did not use idx_approvals_v2_pending:\n%s", label, joined)
		}
		if strings.Contains(joined, "USE TEMP B-TREE") {
			t.Fatalf("EXPLAIN (%s) required temp B-tree sort:\n%s", label, joined)
		}
		if strings.Contains(joined, "SCAN approvals_v2") && !strings.Contains(joined, "USING INDEX idx_approvals_v2_pending") {
			t.Fatalf("EXPLAIN (%s) fell back to table scan:\n%s", label, joined)
		}
	}

	checkPlan("first-page",
		selectV2+` WHERE decision_status IS NULL ORDER BY created_at,client_id,sub_principal,request_id LIMIT ?`,
		10)
	checkPlan("cursor-page",
		selectV2+` WHERE decision_status IS NULL AND (created_at,client_id,sub_principal,request_id) > (?,?,?,?) ORDER BY created_at,client_id,sub_principal,request_id LIMIT ?`,
		int64(1005), "alice", "", fmt.Sprintf("a2_%022d", 5), 10)

	// ClearTOTPLockout must remain compatible with schema v10.
	emptyBucket(t, db, "alice", store.TOTPClassSignIn, lockoutT0)
	cleared, err := db.ClearTOTPLockout(ctx, "alice")
	if err != nil || cleared != 1 {
		t.Fatalf("ClearTOTPLockout on schema v10 = (%d, %v); want (1, nil)", cleared, err)
	}
}

func TestScanPolicyLedgerModeSingleConnMemory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// :memory: enforces SetMaxOpenConns(1); nested QueryRowContext while rows or
	// headRows is still open deadlocks until verifyCtx expires.
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })

	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID, err := policy.SignerKeyID(public)
	if err != nil {
		t.Fatal(err)
	}
	config := testPolicyConfig("machine", 1, false)
	digest, err := policystore.ConfigDigest(config)
	if err != nil {
		t.Fatal(err)
	}
	binding := policystore.AuthorityBinding{
		AuthorityID:                           authorityID("a"),
		ArchiveID:                             config.ArchiveID,
		AccountingVersion:                     policystore.AccountingVersion,
		ConfigDigest:                          digest,
		SignerKeyID:                           keyID,
		SignerPublicKey:                       public,
		MaxRejectionReservedBytesPerPrincipal: config.MaxRejectionReservedBytesPerPrincipal,
		Config:                                config,
	}
	pstore := database.PolicyStore()
	if err := pstore.BindAuthority(ctx, binding); err != nil {
		t.Fatalf("BindAuthority: %v", err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO users(id,username,role,created_at) VALUES('voter','voter','operator',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO totp_secrets(user_id,secret,created_at) VALUES('voter','secret',1)`); err != nil {
		t.Fatal(err)
	}

	host := "SHA256:" + strings.Repeat("A", 43)
	manifest := policy.BaseManifest{
		Schema: policy.SchemaV1, Host: host, Epoch: 1,
		MissAction: policy.MissActionAsk, Growth: policy.GrowthSignToAdd, Revision: 1,
	}
	payload, err := policy.MarshalBaseManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	wireReq, err := policywire.NewRequest(requestID("1"), host, keyID, payload, "", true)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := policywire.MarshalRequest(wireReq)
	if err != nil {
		t.Fatal(err)
	}
	payloadSHA, _, err := policywire.PayloadDigests(payload)
	if err != nil {
		t.Fatal(err)
	}
	tuple := policyauthority.RequestTuple{
		RequestID: wireReq.RequestID, Purpose: policywire.Purpose, HostKeyFP: host,
		ExpectedSignerKeyID: keyID, PayloadSHA256: payloadSHA, Bootstrap: true,
	}
	now := time.Unix(1000, 0).UTC()
	begin, err := pstore.Begin(ctx, policystore.BeginInput{
		Key:   policystore.Key{Principal: "machine", RequestID: wireReq.RequestID},
		Tuple: tuple, CanonicalRequest: canonical, Payload: payload, AuthorityID: authorityID("a"),
		ReviewID: reviewID("1"), RequesterPrincipal: "machine", SignerKeyID: keyID, SignerPublicKey: public,
		ReviewJSON: []byte(`{"summary":"bootstrap"}`), ReviewRenderedBytes: 23, ReviewItemCount: 1,
		ReviewRendererVersion: config.ReviewRendererVersion, ReviewRulesDigest: config.ReviewRulesDigest, Now: now,
	})
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	req := begin.Request
	req, err = pstore.MarkSubmissionAudited(ctx, req.Key(), req.StateVersion)
	if err != nil {
		t.Fatal(err)
	}
	req, err = pstore.ActivateSubmission(ctx, req.Key(), req.StateVersion, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	vote, err := pstore.PrepareVote(ctx, policystore.VoteInput{
		ReviewID: req.ReviewID, Operator: "voter", Decision: policystore.DecisionApprove,
		AuthnMethod: policystore.AuthnSession, Now: now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pstore.PublishVoteAudit(ctx, req.Key(), "voter", vote.Vote.AuditStateVersion); err != nil {
		t.Fatal(err)
	}
	lease, err := pstore.ClaimApproval(ctx, req.Key(), vote.Vote.AuditStateVersion, "worker", now.Add(3*time.Second), 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pstore.MarkPreMintAudited(ctx, lease); err != nil {
		t.Fatal(err)
	}
	envelope, err := policy.SignBaseManifest(private, manifest)
	if err != nil {
		t.Fatal(err)
	}
	req, err = pstore.PersistMaterialized(ctx, lease, envelope, now.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	req, err = pstore.MarkResultAudited(ctx, req.Key(), req.StateVersion)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pstore.PublishApproved(ctx, req.Key(), req.StateVersion, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}

	// Both policy_requests and policy_heads are now populated; VerifyAuthorityBinding
	// exercises scanPolicyLedgerMode on the single-connection :memory: DB.
	verifyCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := pstore.VerifyAuthorityBinding(verifyCtx); err != nil {
		t.Fatalf("VerifyAuthorityBinding on single-conn :memory: DB failed: %v", err)
	}
}
