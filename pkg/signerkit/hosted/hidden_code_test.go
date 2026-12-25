package hosted

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// The hosted signer refuses a command whose hidden part could run: on the v2 card,
// in the input of the AI advice and at /v1/sign. A v1 row from before that keeps
// its place in the lists, but its display has failed, so nobody can approve it.
func TestHostedSignerRefusesHiddenCode(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../../src/redact/testdata/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Refused []string
		Shown   []struct{ Command string }
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Refused) == 0 || len(cases.Shown) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	if raw, err = os.ReadFile("../../../src/approvalplan/testdata/plans/write.json"); err != nil {
		t.Fatal(err)
	}
	var plan approvalplan.ApprovalPlanV1
	if err := json.Unmarshal(raw, &plan); err != nil {
		t.Fatal(err)
	}
	_, db, _ := approvalEngineFixture(t, false)
	s := NewServer("secret", db, log.New(io.Discard, "", 0))
	s.MachineClientID = "client"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close() })
	s.Signer = core

	each := func(cmd string) (v2, advice error, status int, answer string, row uiRequestSummary) {
		step := &plan.CommandJob.Steps[0]
		sum := sha256.Sum256([]byte(cmd))
		step.ExactCommand, step.CommandSHA256 = cmd, hex.EncodeToString(sum[:])
		snapshot, v2 := BuildApprovalSnapshot(plan)
		if v2 == nil {
			_, v2 = approvalreview.BuildView(snapshot, approvalreview.Assist{State: approvalplan.AssistPreparing})
		}
		_, advice = hostedAssistInputBuilder{}.BuildAssistInput(plan)
		commands := []signRequestCmd{{Server: "test", Cmd: "true", TTLSeconds: 60}, {Server: "test", Cmd: cmd, TTLSeconds: 60}}
		body, err := json.Marshal(map[string]any{"client_id": "client", "commands": commands})
		if err != nil {
			t.Fatal(err)
		}
		s.machineSubmitLimit.count = 0 // more cases than a client may send in a minute
		response := approvalHTTPRequest(s, http.MethodPost, "/v1/sign", body)
		if response.Code == http.StatusAccepted { // there are more cases than the queue holds
			var accepted signAcceptedResponse
			if err := json.Unmarshal(response.Body.Bytes(), &accepted); err != nil {
				t.Fatal(err)
			}
			if done, _, err := db.CancelLegacy(context.Background(), accepted.RequestID, time.Now(), "test"); !done || err != nil {
				t.Fatalf("cancel: %v %v", done, err)
			}
		}
		stored, err := json.Marshal(commands)
		if err != nil {
			t.Fatal(err)
		}
		return v2, advice, response.Code, response.Body.String(), summarizeWithSalt(&store.Request{Commands: stored}, [32]byte{1})
	}
	for _, cmd := range cases.Refused {
		v2, advice, status, answer, row := each(cmd)
		if !errors.Is(v2, redact.ErrHiddenCode) || advice == nil {
			t.Errorf("%q: v2 %v, advice %v", cmd, v2, advice)
		}
		if status != http.StatusBadRequest || !strings.Contains(answer, "commands[1].cmd: ") || !strings.Contains(answer, "put the secret in a file") {
			t.Fatalf("MUTATION-EFFECT hidden-code-v1-intake\n%q: %d %s", cmd, status, answer)
		}
		if !row.DisplayFailed || !strings.Contains(row.CommandDetails[1].Cmd, redact.MarkerPrefix) {
			t.Fatalf("MUTATION-EFFECT hidden-code-v1-row\n%q: %+v", cmd, row)
		}
	}
	for _, tc := range cases.Shown {
		v2, advice, status, answer, row := each(tc.Command)
		if v2 != nil || advice != nil || status != http.StatusAccepted || row.DisplayFailed || strings.Contains(row.CommandDetails[1].Cmd, "hunter") {
			t.Errorf("%q: v2 %v, advice %v, v1 %d %s, row %+v", tc.Command, v2, advice, status, answer, row)
		}
	}
}

// The answer over HTTP names the command, not only the code.
func TestHostedAnswerNamesHiddenCode(t *testing.T) {
	t.Parallel()
	_, db, clock := approvalEngineFixture(t, false)
	e, err := NewApprovalV2Engine(ApprovalV2Config{Store: db, Clock: clock, Freezer: &approvalTestFreezer{}, SnapshotBuilder: ordinarySnapshot{}})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer("secret", db, log.New(io.Discard, "", 0))
	s.MachineClientID = "client"
	if err := s.AttachApprovals(e); err != nil {
		t.Fatal(err)
	}
	draft := approvalDraft(1)
	step := &draft.CommandJob.Steps[0]
	step.ExactCommand = `APP_TOKEN="$(reboot)" true`
	sum := sha256.Sum256([]byte(step.ExactCommand))
	step.CommandSHA256 = hex.EncodeToString(sum[:])
	w := approvalHTTPRequest(s, http.MethodPost, aw.HostedRoot, approvalHTTPBody(t, aw.HostedSubmitBody{ApprovalProto: 1, Draft: draft}))
	_, err = aw.ClassifyHostedResponse(aw.KindSubmit, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
	var refused *aw.WireError
	if !errors.As(err, &refused) || refused.Code != approvalplan.CodeRequestUnrenderable || !strings.Contains(refused.Message, "steps[0].exact_command") {
		t.Fatalf("the agent reads %d %s: %v", w.Code, w.Body, err)
	}
}
