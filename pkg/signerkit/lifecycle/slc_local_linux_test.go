//go:build linux

package lifecycle

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

func TestRevokeRecordAfterClaimErasesBytesInFile(t *testing.T) {
	t.Parallel()
	e, clock, store, dir := fileEngineFixture(t)
	const sigToken = "SSHGATE_SIG_v1_unique_erase_probe_bytes_9f8e7d6c5b4a"
	e.config.Minter = mintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
		return []string{sigToken}, nil
	})

	sum := submitPickupJobAs(t, e, st.PrincipalA, 1, st.Write("touch /tmp/erase-test", 60))
	voteApproveFor(t, e, st.PrincipalA, 1, 30)
	flushKey(t, e, st.PrincipalA, 1)

	clock.Advance(25 * time.Second)
	claimAt := clock.Wall().Truncate(time.Second)
	ans, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, sum))
	if err != nil || ans.Claim != ap.ClaimSignatures || len(ans.Signatures) != 1 {
		t.Fatalf("claim: %+v %v", ans, err)
	}

	key := ap.RecordKey(st.PrincipalA, st.ID(1))
	filePath := filepath.Join(dir, key)
	beforeBytes, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read persisted record before revoke: %v", err)
	}
	if !bytes.Contains(beforeBytes, []byte(sigToken)) {
		t.Fatalf("expected signature bytes in persisted file before revoke")
	}

	res, err := e.RevokeRecord(sum.RecordHandle, st.Admin)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Revoked || res.NotLive || res.Effect != RevokeEffectSignerCopyErased || !res.SignedAt.Equal(claimAt) || !res.ExpiresAt.Equal(claimAt.Add(30*time.Second)) {
		t.Fatalf("RevokeRecord = %+v, want erased signedAt=%v expiresAt=%v", res, claimAt, claimAt.Add(30*time.Second))
	}

	afterBytes, err := os.ReadFile(filePath)
	if err != nil {
		t.Fatalf("read persisted record after revoke: %v", err)
	}
	if bytes.Contains(afterBytes, []byte(sigToken)) {
		t.Fatalf("signature bytes still present in persisted file after RevokeRecord")
	}

	rec, err := store.Load(key)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Header.RevokedAt == nil || len(rec.Payload.Signatures) != 0 {
		t.Fatalf("loaded record after revoke still has signatures or missing revoked_at: %+v", rec.Header)
	}
	if got := ap.Class(rec, e.now(), ap.LocalSettings, false); got != ap.ClassAwaitingReport {
		t.Fatalf("class after claimed revoke = %s, want %s", got, ap.ClassAwaitingReport)
	}
	if repeat, err := e.Claim(context.Background(), st.PrincipalA, st.ID(1), claimOf(1, sum)); err != nil || repeat.Claim != ap.ClaimExpired || len(repeat.Signatures) != 0 {
		t.Fatalf("repeat claim after revoke = %+v %v", repeat, err)
	}
}
