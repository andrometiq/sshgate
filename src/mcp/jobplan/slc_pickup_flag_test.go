package jobplan

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// TestDraftBuilderSetsMintAtPickupByKind verifies that v0.4 S11 sets
// MintAtPickup=true for every execution-applicable draft kind (command_job and
// transfer) and leaves MintAtPickup=false for standing_grant.
func TestDraftBuilderSetsMintAtPickupByKind(t *testing.T) {
	t.Parallel()
	options, target := draftFixture()
	display := approvalplan.TrustedDisplay{
		StagedBasename: "gate",
		StagedVersion:  "v1",
		RunningVersion: "v0",
		Size:           123,
	}
	dest := target
	dest.ServerAlias = "destination"
	dest.TrustedHostFingerprint = "SHA256:" + strings.Repeat("B", 43)

	grantOptions := options
	grantOptions.Coordinator = ""
	grantOptions.ClaimTokenHash = ""

	cases := []struct {
		name       string
		wantPickup bool
		build      func() (approvalplan.ApprovalDraft, error)
	}{
		{
			name:       "run write",
			wantPickup: true,
			build:      func() (approvalplan.ApprovalDraft, error) { return BuildRun(options, target, "touch /tmp/file", false) },
		},
		{
			name:       "run reveal",
			wantPickup: true,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildRun(options, target, "cat /etc/hostname", true)
			},
		},
		{
			name:       "batch",
			wantPickup: true,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildBatch(options, target, []string{"cat /etc/hostname", "touch /tmp/file"}, nil)
			},
		},
		{
			name:       "revoke",
			wantPickup: true,
			build:      func() (approvalplan.ApprovalDraft, error) { return BuildRevoke(options, target) },
		},
		{
			name:       "update",
			wantPickup: true,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildUpdate(options, target, strings.Repeat("c", 64), display)
			},
		},
		{
			name:       "transfer",
			wantPickup: true,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildTransfer(options, target, "/source", dest, "/destination", "")
			},
		},
		{
			name:       "grant all",
			wantPickup: false,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildGrant(grantOptions, target, approvalplan.GrantScopeAll, nil, 3600)
			},
		},
		{
			name:       "grant commands",
			wantPickup: false,
			build: func() (approvalplan.ApprovalDraft, error) {
				return BuildGrant(grantOptions, target, approvalplan.GrantScopeCommands, []string{"touch /tmp/file"}, 3600)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d, err := tc.build()
			if err != nil {
				t.Fatalf("build %s: %v", tc.name, err)
			}
			if d.MintAtPickup != tc.wantPickup {
				t.Logf("mint_at_pickup: %s built MintAtPickup=%v, want %v", tc.name, d.MintAtPickup, tc.wantPickup)
				t.Fatal("MUTATION-EFFECT draft-builder-never-sets-flag")
			}
		})
	}
}
