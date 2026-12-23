package hosted_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

const keysetAdd = "SSHGATE_KEYSET seq=0 from=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA= " +
	"to=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=,QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A="

func TestHostedV1NeverSignsKeyset(t *testing.T) {
	t.Parallel()
	eng, db, _ := engineFixture(t)
	ctx := context.Background()
	for id, cmds := range map[string][]cmdJSON{
		"alone":  {{Server: "prod", Cmd: keysetAdd, TTLSeconds: 120}},
		"batch":  {{Server: "prod", Cmd: "uptime", TTLSeconds: 120}, {Server: "prod", Cmd: keysetAdd, TTLSeconds: 120}},
		"status": {{Server: "prod", Cmd: "SSHGATE_KEYSET_STATUS", TTLSeconds: 120}},
	} {
		seedRequest(t, db, id, 1, cmds...)
		out, err := eng.SubmitVote(ctx, id, "alice", store.DecisionApprove, "webauthn", hosted.ApprovalPolicy{})
		if err == nil || out.Decision == hosted.DecisionApproved {
			t.Errorf("%s: the approving vote answered %+v, %v", id, out, err)
		}
		got, err := db.GetByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status == store.StatusApproved || bytes.Contains(got.Signatures, []byte("SSHGATE_SIG")) {
			t.Errorf("%s: status %q, signatures %s", id, got.Status, got.Signatures)
		}
	}
	// The control request is signed.
	seedRequest(t, db, "ordinary", 1, cmdJSON{Server: "prod", Cmd: "uptime", TTLSeconds: 120})
	if out, err := eng.SubmitVote(ctx, "ordinary", "alice", store.DecisionApprove, "webauthn", hosted.ApprovalPolicy{}); err != nil || out.Decision != hosted.DecisionApproved {
		t.Fatalf("control vote: %+v, %v", out, err)
	}
}
