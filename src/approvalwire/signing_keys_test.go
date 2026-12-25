package approvalwire_test

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
)

func keyOf(fill string, size int) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(fill, size)))
}

func signingKeysAnswer(keys approvalwire.SigningKeys) approvalwire.Response {
	r := ok()
	r.SigningKeys = &keys
	return r
}

// TestSigningKeysAnswerIsStrict: neither side sends or accepts anything but
// public keys in the answer.
func TestSigningKeysAnswerIsStrict(t *testing.T) {
	a, b := keyOf("a", 32), keyOf("b", 32)
	refused := map[string]approvalwire.Response{
		"no keys":           ok(),
		"no active":         signingKeysAnswer(approvalwire.SigningKeys{Other: b, OtherSlot: "old"}),
		"private key":       signingKeysAnswer(approvalwire.SigningKeys{Active: keyOf("a", 64)}),
		"other private key": signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: keyOf("b", 64), OtherSlot: "next"}),
		"path":              signingKeysAnswer(approvalwire.SigningKeys{Active: "/var/lib/sshgate/gate.key"}),
		"path as slot":      signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: b, OtherSlot: "/var/lib/sshgate/gate.key.old"}),
		"not canonical":     signingKeysAnswer(approvalwire.SigningKeys{Active: strings.TrimSuffix(a, "=")}),
		"line break":        signingKeysAnswer(approvalwire.SigningKeys{Active: a[:8] + "\n" + a[8:]}),
		"one key twice":     signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: a, OtherSlot: "old"}),
		"other, no slot":    signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: b}),
		"slot, no other":    signingKeysAnswer(approvalwire.SigningKeys{Active: a, OtherSlot: "old"}),
		"private, no other": signingKeysAnswer(approvalwire.SigningKeys{Active: a, OtherPrivate: true}),
		"restart and other": signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: b, OtherSlot: "old", Restart: true}),
		"unusable, other":   signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: b, OtherSlot: "old", Unusable: true}),
		"unusable, restart": signingKeysAnswer(approvalwire.SigningKeys{Active: a, Restart: true, Unusable: true}),
	}
	good := signingKeysAnswer(approvalwire.SigningKeys{Active: a, Other: b, OtherSlot: "next", OtherPrivate: true})
	summary := pendingSummary(idOne)
	withSummary := good
	withSummary.Summary = &summary
	refused["summary"] = withSummary
	refusalWithKeys := refusal(approvalplan.CodeBusy)
	refusalWithKeys.SigningKeys = good.SigningKeys
	refused["refusal"] = refusalWithKeys
	for name, resp := range refused {
		if line, err := approvalwire.MarshalLocalResponse(approvalwire.KindSigningKeys, resp); err == nil {
			t.Errorf("%s: sent %s", name, line)
		}
		if _, body, err := approvalwire.MarshalHostedResponse(approvalwire.KindSigningKeys, resp); err == nil {
			t.Errorf("%s: sent %s", name, body)
		}
	}
	if _, err := approvalwire.MarshalLocalResponse(approvalwire.KindSigningKeys, good); err != nil {
		t.Fatal(err)
	}

	// The same answers from the other side.
	keys := `"signing_keys":{"active":"` + a + `"}`
	for name, tc := range map[string]struct{ kind, line string }{
		"refusal":     {approvalwire.KindSigningKeys, `{"approval_proto":1,"ok":false,"error":{"code":"busy","message":"busy"},` + keys + `}`},
		"other kind":  {approvalwire.KindReport, `{"approval_proto":1,"ok":true,` + keys + `}`},
		"private key": {approvalwire.KindSigningKeys, `{"approval_proto":1,"ok":true,"signing_keys":{"active":"` + keyOf("a", 64) + `"}}`},
		"extra field": {approvalwire.KindSigningKeys, `{"approval_proto":1,"ok":true,"signing_keys":{"active":"` + a + `","path":"/x"}}`},
		"no keys":     {approvalwire.KindSigningKeys, `{"approval_proto":1,"ok":true}`},
	} {
		resp, err := approvalwire.DecodeLocalResponse(tc.kind, []byte(tc.line+"\n"))
		var refused *approvalwire.WireError
		if err == nil || errors.As(err, &refused) || resp.SigningKeys != nil {
			t.Errorf("%s: %+v, %v; want a malformed answer", name, resp, err)
		}
	}
	if _, err := approvalwire.DecodeLocalResponse(approvalwire.KindSigningKeys, []byte(`{"approval_proto":1,"ok":true,`+keys+"}\n")); err != nil {
		t.Fatal(err)
	}
}

// TestSigningKeysOldHostedServer: only the kinds that came after the plane read
// a not_found envelope as an older server, and only that code.
func TestSigningKeysOldHostedServer(t *testing.T) {
	for _, kind := range approvalwire.Kinds {
		for _, code := range approvalplan.AllCodes {
			if code == approvalplan.CodeSignerIncompatible {
				continue // a local frame only
			}
			status, body, err := approvalwire.MarshalHostedResponse(kind, refusal(code))
			if err != nil {
				t.Fatal(err)
			}
			_, err = approvalwire.ClassifyHostedResponse(kind, status, "application/json", body)
			later := kind == approvalwire.KindSigningKeys || kind == approvalwire.KindServerLookup || kind == approvalwire.KindServerReport || kind == approvalwire.KindReadLease || kind == approvalwire.KindAsk
			old := later && status == http.StatusNotFound
			if errors.Is(err, approvalwire.ErrSignerIncompatible) != old {
				t.Errorf("MUTATION-EFFECT older-signer-misread\n%s answered %s: %v", kind, code, err)
			}
		}
	}
}
