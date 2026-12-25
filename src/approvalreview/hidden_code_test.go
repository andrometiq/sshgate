package approvalreview

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/policyreview"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// TestHiddenCodeRefusedOnEveryCard sends the commands of redact's table through
// every card that shows one. A refused command names the field, a shown one hides
// just its values.
func TestHiddenCodeRefusedOnEveryCard(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../redact/testdata/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Refused []string
		Shown   []struct{ Command, Shown string }
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Refused) < 17 || len(cases.Shown) < 10 {
		t.Fatalf("%d refused and %d shown commands: %v", len(cases.Refused), len(cases.Shown), err)
	}
	cards := []struct {
		name, field string
		build       func(cmd string) (ReviewSnapshot, error)
	}{
		{"v2 batch", "steps[1].exact_command", func(cmd string) (ReviewSnapshot, error) {
			return BuildSnapshot(withSteps(t, signed("true"), signed(cmd)), saltPointer(), testRules)
		}},
		{"v2 grant", "exact_allowed_commands[1]", func(cmd string) (ReviewSnapshot, error) {
			plan := loadPlan(t, "grant-commands")
			grant := *plan.StandingGrant
			grant.Commands = []string{"true", cmd}
			plan.StandingGrant = &grant
			return BuildSnapshot(plan, saltPointer(), testRules)
		}},
		{"v1 sign", "commands[0].cmd", func(cmd string) (ReviewSnapshot, error) {
			input := networkInput()
			input.Command, input.CommandSHA256 = cmd, sha256Hex(cmd)
			return BuildPreparedSignSnapshot("00112233445566778899aabbccddeeff", []approvalplan.LegacySignInput{input}, preparedMeta(), nil, saltPointer(), testRules)
		}},
		{"v1 grant", "commands[1]", func(cmd string) (ReviewSnapshot, error) {
			req := legacyBase()
			req.Grant = &LegacyGrant{Alias: "web-1", Scope: "commands", Commands: []string{"true", cmd}, Duration: time.Hour}
			return BuildLegacySnapshot(req, saltPointer(), testRules)
		}},
	}
	for _, card := range cards {
		for _, cmd := range cases.Refused {
			_, err := card.build(cmd)
			if !errors.Is(err, redact.ErrHiddenCode) {
				t.Fatalf("MUTATION-EFFECT hidden-code-shown\n%s accepts %q: %v", card.name, cmd, err)
			}
			assertRefusalField(t, err, card.field)
			if hidden := (*redact.HiddenCodeError)(nil); !errors.As(err, &hidden) || hidden.Field != card.field {
				t.Fatalf("MUTATION-EFFECT hidden-code-field\n%s: %v", card.name, err)
			}
		}
		for _, tc := range cases.Shown {
			snap, err := card.build(tc.Command)
			if err != nil {
				t.Errorf("%s refuses %q: %v", card.name, tc.Command, err)
				continue
			}
			var d Display
			if snap.Grant != nil {
				d = snap.Grant.Commands[1]
			} else {
				d = snap.Steps[len(snap.Steps)-1].Command
			}
			var got strings.Builder
			for _, seg := range d.Segments {
				got.WriteString(seg.Text + strings.Repeat("*", seg.Hidden))
			}
			if want := policyreview.EscapeBytes([]byte(tc.Shown)); got.String() != want || strings.Count(want, "*") < d.HiddenBytes {
				t.Errorf("%s: %q\nshown %s\nwant  %s", card.name, tc.Command, &got, want)
			}
			for _, text := range render(t, snap, readyAssist()).texts() {
				if strings.Contains(text, "hunter") {
					t.Errorf("%s: %q shows its secret", card.name, tc.Command)
				}
			}
		}
	}
}

// A path is no shell code, but the file must be plain to see.
func TestTransferPathHidesNoSlash(t *testing.T) {
	t.Parallel()
	for path, ok := range map[string]bool{
		"/etc/app/key": true, "/srv/key=hunter2secret": true,
		"/srv/key=aaaa/../../etc/shadow": false, "/srv/password=aaaa/x": false,
	} {
		for _, source := range []bool{true, false} {
			plan := loadPlan(t, "transfer")
			transfer := *plan.Transfer
			plan.Transfer = &transfer
			req := legacyBase()
			req.Transfer = &LegacyTransfer{SourceLabel: "a", SourceFingerprint: fpWeb, SourcePath: "/a", DestLabel: "b", DestFingerprint: fpWeb, DestPath: "/b"}
			fields := [2]string{"source.path", "source_path"}
			if source {
				transfer.Source.Path, req.Transfer.SourcePath = path, path
			} else {
				transfer.Destination.Path, req.Transfer.DestPath = path, path
				fields = [2]string{"destination.path", "dest_path"}
			}
			_, v2 := BuildSnapshot(plan, saltPointer(), testRules)
			_, v1 := BuildLegacySnapshot(req, saltPointer(), testRules)
			for i, err := range []error{v2, v1} {
				if ok && err != nil {
					t.Errorf("%s: %v", path, err)
				}
				if !ok {
					if !errors.Is(err, redact.ErrHiddenPath) {
						t.Fatalf("MUTATION-EFFECT hidden-slash-shown\n%s: %v", path, err)
					}
					assertRefusalField(t, err, fields[i])
				}
			}
		}
	}
}
