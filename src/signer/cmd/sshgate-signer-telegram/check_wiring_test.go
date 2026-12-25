//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// The AI check of a grant can take 15 s, whatever timeout_sec says for the cards.
func TestExplainerWaitsForAChecksAnswer(t *testing.T) {
	key := writeKeyFile(t, "test-key")
	for _, seconds := range []int{0, 2, 30} {
		provider, err := buildExplainer(explainerConfig{Enabled: true, Endpoint: "https://provider.example/v1/chat/completions", Model: "test-model", APIKeyPath: key, TimeoutSec: seconds})
		if err != nil {
			t.Fatal(err)
		}
		if got := provider.(*assist.OpenAI).HTTPClient.Timeout; got != ap.CheckTimeout {
			t.Fatalf("MUTATION-EFFECT provider-cut-short\ntimeout_sec %d: the HTTP limit is %v, want %v", seconds, got, ap.CheckTimeout)
		}
	}
}

// Only a signer with a provider takes a grant with standing instructions.
func TestInstructionsNeedAnExplainer(t *testing.T) {
	for _, explainer := range []bool{false, true} {
		m := newMatrix(t, matrixOptions{explainer: explainer})
		m.restart()
		request := m.fixture("request-submit-grant.json", 1)
		grant := *request.Draft.StandingGrant
		grant.Instructions = "Only restart nginx."
		if grant.ResolvedUser == "" {
			grant.ResolvedUser = "deploy"
		}
		request.Draft.StandingGrant = &grant
		response := approvalCall(t, m.socket, m.encode(request))
		if accepted := strings.Contains(response, `"ok":true`); accepted != explainer {
			t.Fatalf("MUTATION-EFFECT instructions-and-provider\nwith a provider %v: %s", explainer, response)
		}
		if !explainer && !strings.Contains(response, ap.RefusalNoAICheck+": ") {
			t.Fatalf("refused with %s", response)
		}
	}
}
