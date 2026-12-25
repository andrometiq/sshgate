package signerkit

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// A forwarded ask belongs to the login that asked, as a forwarded submit does.
func TestAskThroughAForwarder(t *testing.T) {
	t.Parallel()
	d, _ := newRotation(t)
	for _, k := range []struct{ request, answer, kind, path string }{
		{"ask", "ask-waiting", aw.KindAsk, "/ask"},
		{"cancel-ask", "ask-canceled", aw.KindCancelAsk, "/a2_AAAAAAAAAAAAAAAAAAAAAA/cancel"},
	} {
		frame := bytes.TrimSpace(approvalFixture(t, "local/request-"+k.request+".json"))
		answer := bytes.TrimSpace(approvalFixture(t, "local/response-"+k.answer+".json"))
		notFound := ap.CodeSignerIncompatible
		if k.kind == aw.KindCancelAsk {
			notFound = ap.CodeNotFound
		}
		for name, c := range map[string]struct {
			status int
			body   []byte
			code   ap.Code
		}{
			"answered":      {http.StatusOK, answer, ""},
			"older server":  {http.StatusNotFound, approvalFixture(t, "hosted/response-not-found.json"), notFound},
			"before v2":     {http.StatusNotFound, []byte(`{"error":"not found"}`), ap.CodeSignerIncompatible},
			"revoked":       {http.StatusUnauthorized, []byte(`{"error":"unauthorized"}`), ap.CodeNotFound},
			"server down":   {http.StatusBadGateway, []byte("bad gateway"), ap.CodeLifecycleUnavailable},
			"another shape": {http.StatusOK, []byte(`{"approval_proto":1,"ok":true}`), ap.CodeLifecycleUnavailable},
		} {
			t.Run(k.request+"/"+name, func(t *testing.T) {
				var sent []string
				service, _ := signingKeysService(t, d, forwardTo(func(w http.ResponseWriter, r *http.Request) {
					data, _ := io.ReadAll(r.Body)
					var body struct {
						Sub string `json:"requester_sub"`
					}
					_ = json.Unmarshal(data, &body)
					sent = append(sent, r.Method+" "+r.URL.Path+" "+body.Sub)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(c.status)
					_, _ = w.Write(bytes.TrimSpace(c.body))
				}))
				got := hostedFrame(t, service, &PeerCredentials{UID: 1234}, frame)
				if name == "revoked" && !strings.Contains(string(got), string(ap.CodeNotFound)) {
					t.Fatalf("MUTATION-EFFECT revoked-looks-like-down\n%s", got)
				}
				approvalResponse(t, k.kind, got, c.code)
				if want := "POST " + aw.HostedRoot + k.path + " local-uid:1234"; len(sent) != 1 || sent[0] != want {
					t.Fatalf("MUTATION-EFFECT forwarded-ask-loses-its-login\nsent %q, want %q", sent, want)
				}
				if c.code == "" && !bytes.Equal(bytes.TrimSpace(got), answer) {
					t.Fatalf("got %s, want %s", got, answer)
				}
			})
		}

		// Without a server list a signer can't answer, and says so like an older one.
		local, _ := signingKeysService(t, d, nil)
		if got := hostedFrame(t, local, &signingKeysPeer, frame); !strings.Contains(string(got), "unsupported kind") {
			t.Fatalf("got %s", got)
		}
	}
}
