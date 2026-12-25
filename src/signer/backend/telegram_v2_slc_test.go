package backend

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/assist"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	lt "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle/lifecycletest"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

type slcStubMinter struct{}

func (slcStubMinter) Mint(_ context.Context, _ ap.ApprovalPlanV1, spec ap.MintSpec) ([]string, error) {
	out := make([]string, len(spec.TTLs))
	for i := range out {
		out[i] = fmt.Sprintf("sig-%d-%d", i, spec.At.Unix())
	}
	return out, nil
}

type slcFixture struct {
	*callbackFixture
	cmdAudit *commandAudit
}

func newSLCFixture(t *testing.T, change ...func(*lc.Config)) *slcFixture {
	t.Helper()
	notifier, api, _ := legacyNotifierFixture(t)
	backend := notifier.backend
	backend.logger = log.New(io.Discard, "", 0)
	backend.notifications = make(chan func(), 256)
	cmdAudit := &commandAudit{}
	backend.CommandAudit = cmdAudit
	if err := backend.chatStore.Save(42); err != nil {
		t.Fatal(err)
	}
	clock := elapsedtest.NewFake(st.T0)
	store := &lc.MemStore{}
	fault := &lt.FaultStore{Store: store}
	audit := &callbackAudit{}
	config := lc.Config{
		Store:           fault,
		Clock:           clock,
		Freezer:         approvalTestFreezer{},
		SnapshotBuilder: approvalTestSnapshotter{},
		Notifier:        backend,
		Minter:          slcStubMinter{},
		AuditWriter:     audit,
	}
	for _, c := range change {
		c(&config)
	}
	engine, err := lc.New(config)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := lc.NewLegacyService(lc.LegacyConfig{Clock: clock, LegacyNotifier: notifier, AuditWriter: audit})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &callbackRuntime{engine: engine, legacy: legacy, snapshots: lc.NewSnapshots()}
	if err := backend.AttachApprovalCallbacks(runtime, notifier); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.CloseApprovalCallbacks(); engine.Close(); legacy.Close() })
	return &slcFixture{
		callbackFixture: &callbackFixture{fault, audit, backend, api, engine, store, clock, runtime},
		cmdAudit:        cmdAudit,
	}
}

func slcPickupJobDraft(id int, now time.Time, specs ...st.StepSpec) ap.ApprovalDraft {
	if len(specs) == 0 {
		specs = []st.StepSpec{st.Write("systemctl reload nginx", 60)}
	}
	draft := st.JobDraft(st.ID(id), ap.CoordinatorExecutor, now, specs...)
	draft.MintAtPickup = true
	for i := range draft.CommandJob.Steps {
		step := &draft.CommandJob.Steps[i]
		step.Target.TrustedHostFingerprint = "SHA256:" + strings.Repeat("A", 43)
		step.RegistryEntryDigest = step.Target.Digest()
	}
	return draft
}

func slcLegacyJobDraft(id int, now time.Time, specs ...st.StepSpec) ap.ApprovalDraft {
	draft := slcPickupJobDraft(id, now, specs...)
	draft.MintAtPickup = false
	return draft
}

func slcGrantDraft(id int, alias string, dur time.Duration, now time.Time) ap.ApprovalDraft {
	draft := st.GrantDraft(st.ID(id), alias, dur, now)
	target := st.Route(alias)
	target.TrustedHostFingerprint = "SHA256:" + strings.Repeat("A", 43)
	draft.StandingGrant.TrustedHostFingerprint, draft.StandingGrant.RegistryEntryDigest = target.TrustedHostFingerprint, target.Digest()
	return draft
}

func slcLoadPlan(t *testing.T, name string) ap.ApprovalPlanV1 {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "approvalplan", "testdata", "plans", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var p ap.ApprovalPlanV1
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return p
}

func slcTestSalt() [32]byte {
	var s [32]byte
	for i := range s {
		s[i] = byte(0xa0 + i)
	}
	return s
}

func slcReadyAssist() *ap.AssistResult {
	return &ap.AssistResult{
		Alignment: ap.AlignmentAligned,
		Summary:   "Restarts the service named in the reason.",
		Effects:   []string{"Restarts nginx; open connections drop."},
		Concerns: []ap.Concern{
			{Severity: ap.SeverityInfo, Text: "Brief downtime."},
			{Severity: ap.SeverityHigh, Text: "No config test before the restart."},
		},
		Model:         "test-model",
		PromptVersion: "assist-v1",
		InputDigest:   strings.Repeat("ab", 32),
		GeneratedAt:   time.Date(2026, 10, 15, 9, 30, 0, 0, time.UTC),
	}
}

type decodedKeyboard struct {
	Rows [][]struct {
		Text string `json:"text"`
		Data string `json:"callback_data"`
	} `json:"inline_keyboard"`
}

func decodeMarkup(t *testing.T, raw string) decodedKeyboard {
	t.Helper()
	var kb decodedKeyboard
	if err := json.Unmarshal([]byte(raw), &kb); err != nil {
		t.Fatalf("unmarshal reply_markup %q: %v", raw, err)
	}
	return kb
}

func TestSLCCallbackParsers(t *testing.T) {
	t.Parallel()
	const (
		card12 = "abcdefghijkl"
		rec16  = "abcdefghijklmnop"
		chal16 = "0123456789abcdef"
	)

	voteCases := []struct {
		name     string
		data     string
		wantOK   bool
		decision string
		preset   int
	}{
		{"approve uncapped", "v:a:" + card12 + ":" + chal16, true, ap.VoteApprove, -1},
		{"deny", "v:d:" + card12 + ":" + chal16, true, ap.VoteDeny, -1},
		{"approve cap preset 0", "v:a0:" + card12 + ":" + chal16, true, ap.VoteApprove, 0},
		{"approve cap preset 1", "v:a1:" + card12 + ":" + chal16, true, ap.VoteApprove, 1},
		{"approve cap preset 2", "v:a2:" + card12 + ":" + chal16, true, ap.VoteApprove, 2},
		{"approve cap preset 3", "v:a3:" + card12 + ":" + chal16, true, ap.VoteApprove, 3},
		{"preset 4 refused", "v:a4:" + card12 + ":" + chal16, false, "", -1},
		{"leading zero a00 refused", "v:a00:" + card12 + ":" + chal16, false, "", -1},
		{"negative preset refused", "v:a-1:" + card12 + ":" + chal16, false, "", -1},
		{"capped deny refused", "v:d0:" + card12 + ":" + chal16, false, "", -1},
		{"65-byte callback refused", "v:a:" + card12 + ":" + chal16 + ":" + strings.Repeat("a", 31), false, "", -1},
		{"revoke callback refused by vote parser", "v:k:" + card12 + ":" + rec16 + ":" + chal16, false, "", -1},
	}
	for _, tc := range voteCases {
		t.Run("vote/"+tc.name, func(t *testing.T) {
			if tc.name == "65-byte callback refused" && len(tc.data) != 65 {
				t.Fatalf("fixture len = %d, want 65", len(tc.data))
			}
			dec, preset, handle, chal, ok := parseApprovalVoteCallback(tc.data)
			if ok != tc.wantOK {
				t.Fatalf("parseApprovalVoteCallback(%q) ok=%v, want %v", tc.data, ok, tc.wantOK)
			}
			if ok {
				if preset != tc.preset {
					t.Logf("parsed (%q, %d, %q, %q), want (%q, %d, %q, %q)", dec, preset, handle, chal, tc.decision, tc.preset, card12, chal16)
					t.Fatal("MUTATION-EFFECT telegram-parser-a1-to-preset0")
				}
				if dec != tc.decision || handle != card12 || chal != chal16 {
					t.Fatalf("parsed (%q, %d, %q, %q), want (%q, %d, %q, %q)", dec, preset, handle, chal, tc.decision, tc.preset, card12, chal16)
				}
			}
			dec2, handle2, chal2, ok2 := parseApprovalCallback(tc.data)
			if ok2 != tc.wantOK || (ok2 && (dec2 != tc.decision || handle2 != card12 || chal2 != chal16)) {
				t.Fatalf("parseApprovalCallback(%q) = (%q, %q, %q, %v)", tc.data, dec2, handle2, chal2, ok2)
			}
		})
	}

	revokeCases := []struct {
		name   string
		data   string
		wantOK bool
	}{
		{"valid 50-byte v:k", "v:k:" + card12 + ":" + rec16 + ":" + chal16, true},
		{"12-char record handle refused", "v:k:" + card12 + ":" + card12 + ":" + chal16, false},
		{"16-char snapshot ID refused", "v:k:" + rec16 + ":" + rec16 + ":" + chal16, false},
		{"missing challenge refused", "v:k:" + card12 + ":" + rec16, false},
		{"bad challenge hex refused", "v:k:" + card12 + ":" + rec16 + ":0123456789abcdeg", false},
		{"65-byte v:k refused", "v:k:" + card12 + ":" + rec16 + ":" + chal16 + strings.Repeat("a", 15), false},
		{"v:a refused by revoke parser", "v:a:" + card12 + ":" + chal16, false},
	}
	for _, tc := range revokeCases {
		t.Run("revoke/"+tc.name, func(t *testing.T) {
			if tc.name == "valid 50-byte v:k" && len(tc.data) != 50 {
				t.Fatalf("valid v:k len = %d, want 50", len(tc.data))
			}
			if tc.name == "65-byte v:k refused" && len(tc.data) != 65 {
				t.Fatalf("fixture len = %d, want 65", len(tc.data))
			}
			snapID, recHandle, chal, ok := parseRevokeCallback(tc.data)
			if ok != tc.wantOK {
				t.Fatalf("parseRevokeCallback(%q) ok=%v, want %v", tc.data, ok, tc.wantOK)
			}
			if ok && (snapID != card12 || recHandle != rec16 || chal != chal16) {
				t.Fatalf("parsed (%q, %q, %q)", snapID, recHandle, chal)
			}
		})
	}
}

func TestSLCLegacyCardByteIdenticalAndPickupCardContent(t *testing.T) {
	t.Parallel()
	const (
		cardHandle = "k7m2q3x4c5v6"
		challenge  = "0123456789abcdef"
	)

	// 1. Legacy write card is byte-identical to the frozen approvalreview golden
	// (with only the "Record:" headline and the account line prepended) and has
	// NO cap rows.
	writePlan := slcLoadPlan(t, "write")
	salt := slcTestSalt()
	snap, err := ar.BuildSnapshot(writePlan, &salt, redactrules.Combined())
	if err != nil {
		t.Fatal(err)
	}
	rawSnap, err := snap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	goldenBytes, err := os.ReadFile(filepath.Join("..", "..", "approvalreview", "testdata", "golden", "write.txt"))
	if err != nil {
		t.Fatal(err)
	}
	golden := string(goldenBytes)
	readyMarker := "=== decision card, ready ("
	start := strings.Index(golden, readyMarker)
	if start < 0 {
		t.Fatal("missing ready section in write.txt golden")
	}
	start = strings.Index(golden[start:], "\n") + start + 1
	end := strings.Index(golden[start:], "\n=== hosted view, ready")
	if end < 0 {
		t.Fatal("missing hosted section in write.txt golden")
	}
	wantGoldenCard := golden[start : start+end]
	recHandle := ap.RecordHandle(ap.RecordKey(writePlan.RequesterPrincipal, writePlan.RequestID))
	serverLine, rest, _ := strings.Cut(wantGoldenCard, "\n")
	wantLegacyText := serverLine + "\nRecord: " + recHandle + "\n" + ar.LineNoAccount + "\n" + rest

	legacyNote := lc.Notification{
		Snapshot:       rawSnap,
		Assist:         slcReadyAssist(),
		AssistState:    ap.AssistReady,
		Revision:       1,
		Handle:         cardHandle,
		PartsHandle:    cardHandle,
		Challenge:      challenge,
		PartMessageIDs: []int64{1},
		PickupSeconds:  0,
		MinEffTTL:      60,
	}
	gotLegacyText, legacyKB, err := approvalCard(legacyNote)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotLegacyText, "picks it up") {
		t.Logf("legacy card must not contain pickup text:\n%s", gotLegacyText)
		t.Fatal("MUTATION-EFFECT telegram-legacy-pickup-line")
	}
	if gotLegacyText != wantLegacyText {
		t.Fatalf("legacy card text drifted from golden fixture:\ngot:\n%s\nwant:\n%s", gotLegacyText, wantLegacyText)
	}
	if len(legacyKB.InlineKeyboard) != 2 {
		t.Logf("legacy card has unexpected keyboard rows (want the rows Approve and Deny, no cap rows): %+v", legacyKB.InlineKeyboard)
		t.Fatal("MUTATION-EFFECT telegram-legacy-cap-rows")
	}

	// Legacy transfer also gets no pickup line and no cap rows.
	xferPlan := slcLoadPlan(t, "transfer")
	salt2 := slcTestSalt()
	xferSnap, err := ar.BuildSnapshot(xferPlan, &salt2, redactrules.Combined())
	if err != nil {
		t.Fatal(err)
	}
	rawXfer, err := xferSnap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	legacyXferText, legacyXferKB, err := approvalCard(lc.Notification{
		Snapshot: rawXfer, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: cardHandle, PartsHandle: cardHandle, Challenge: challenge, PartMessageIDs: []int64{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyXferKB.InlineKeyboard) != 2 || strings.Contains(legacyXferText, "picks it up") {
		t.Fatalf("legacy transfer card gained pickup line or cap rows: rows=%d text=%s", len(legacyXferKB.InlineKeyboard), legacyXferText)
	}

	// 2. Pickup write card (60 s): pickup line immediately after "Record:" and cap rows (30 s, 15 s) on Revision==1.
	pickupNote := legacyNote
	pickupNote.PickupSeconds = ap.PickupWindowSeconds
	gotPickupText, pickupKB, err := approvalCard(pickupNote)
	if err != nil {
		t.Fatal(err)
	}
	wantPickupLine := "After you approve, nothing is signed until the agent picks it up (within 60 s). Each command's signature is then valid for 60 s."
	if !strings.HasPrefix(gotPickupText, serverLine+"\nRecord: "+recHandle+"\n"+wantPickupLine+"\n") {
		t.Fatalf("pickup line missing or misplaced:\n%s", gotPickupText)
	}
	if len(pickupKB.InlineKeyboard) != 4 {
		t.Fatalf("60s pickup card rows = %d, want 4 (Approve, Deny, 30s, 15s)", len(pickupKB.InlineKeyboard))
	}
	if len(pickupKB.InlineKeyboard[2]) != 1 || pickupKB.InlineKeyboard[2][0].Text != "Approve · valid 30 s" || *pickupKB.InlineKeyboard[2][0].CallbackData != "v:a1:"+cardHandle+":"+challenge {
		t.Fatalf("row 2 = %+v", pickupKB.InlineKeyboard[2])
	}
	if len(pickupKB.InlineKeyboard[3]) != 1 || pickupKB.InlineKeyboard[3][0].Text != "Approve · valid 15 s" || *pickupKB.InlineKeyboard[3][0].CallbackData != "v:a0:"+cardHandle+":"+challenge {
		t.Fatalf("row 3 = %+v", pickupKB.InlineKeyboard[3])
	}

	// Revision 0 (preparing) on pickup record offers NO approve and NO cap rows.
	prepPickup := pickupNote
	prepPickup.Revision = 0
	prepPickup.AssistState = ap.AssistPreparing
	prepPickup.Assist = nil
	_, prepKB, err := approvalCard(prepPickup)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepKB.InlineKeyboard) != 1 || len(prepKB.InlineKeyboard[0]) != 1 || *prepKB.InlineKeyboard[0][0].CallbackData != "v:d:"+cardHandle+":"+challenge {
		t.Fatalf("preparing pickup card must offer only Deny: %+v", prepKB.InlineKeyboard)
	}

	// 3. Mixed-TTL pickup job (15 s and 60 s): pickup line shows range "15–60 s".
	mixedDraft := slcPickupJobDraft(7, st.T0, st.Write("echo a", 15), st.Write("echo b", 60))
	mixedPlan := st.Freeze(mixedDraft, st.PrincipalA, st.T0, time.Hour)
	salt3 := slcTestSalt()
	mixedSnap, err := ar.BuildSnapshot(mixedPlan, &salt3, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawMixed, err := mixedSnap.Encode()
	if err != nil {
		t.Fatal(err)
	}
	mixedText, _, err := approvalCard(lc.Notification{
		Snapshot: rawMixed, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: cardHandle, PartsHandle: cardHandle, Challenge: challenge, PartMessageIDs: []int64{1},
		PickupSeconds: ap.PickupWindowSeconds, MinEffTTL: 15,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(mixedText, "Each command's signature is then valid for 15–60 s.") {
		t.Fatalf("mixed-TTL pickup card missing range:\n%s", mixedText)
	}
}

func TestSLCEveryBuiltCallbackFitsTelegram64ByteLimit(t *testing.T) {
	t.Parallel()
	const (
		cardHandle = "k7m2q3x4c5v6"
		challenge  = "0123456789abcdef"
	)
	checkButtons := func(t *testing.T, name string, kb tgbotapi.InlineKeyboardMarkup, wantRows int) {
		t.Helper()
		if len(kb.InlineKeyboard) != wantRows {
			t.Fatalf("%s: got %d rows, want %d", name, len(kb.InlineKeyboard), wantRows)
		}
		for r, row := range kb.InlineKeyboard {
			for c, btn := range row {
				if btn.CallbackData == nil {
					t.Fatalf("%s[%d][%d]: nil callback data", name, r, c)
				}
				data := *btn.CallbackData
				if len(data) > 64 {
					t.Fatalf("%s[%d][%d]: callback %q is %d bytes (> 64)", name, r, c, data, len(data))
				}
				if strings.HasPrefix(data, "v:k:") {
					if _, _, _, ok := parseRevokeCallback(data); !ok {
						t.Fatalf("%s: built revoke callback %q rejected by parser", name, data)
					}
				} else {
					if _, _, _, _, ok := parseApprovalVoteCallback(data); !ok {
						t.Fatalf("%s: built vote callback %q rejected by parser", name, data)
					}
				}
			}
		}
	}

	// 300 s transfer pickup: all 4 exec presets (120, 60, 30, 15) => 6 rows total.
	xferPlan := slcLoadPlan(t, "transfer")
	salt := slcTestSalt()
	xferSnap, err := ar.BuildSnapshot(xferPlan, &salt, redactrules.Combined())
	if err != nil {
		t.Fatal(err)
	}
	rawXfer, _ := xferSnap.Encode()
	_, xferKB, err := approvalCard(lc.Notification{
		Snapshot: rawXfer, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: cardHandle, PartsHandle: cardHandle, Challenge: challenge, PartMessageIDs: []int64{1},
		PickupSeconds: ap.PickupWindowSeconds, MinEffTTL: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	checkButtons(t, "pickup-transfer-300s", xferKB, 6)

	// 4 h grant: 2 cap rows ("Approve · 1 h", "Approve · 15 min") => 4 rows total.
	grantDraft4h := slcGrantDraft(2, "web-1", 4*time.Hour, st.T0)
	grantPlan4h := st.Freeze(grantDraft4h, st.PrincipalA, st.T0, time.Hour)
	salt2 := slcTestSalt()
	grantSnap4h, err := ar.BuildSnapshot(grantPlan4h, &salt2, nil)
	if err != nil {
		t.Fatal(err)
	}
	rawGrant4h, _ := grantSnap4h.Encode()
	_, grantKB4h, err := approvalCard(lc.Notification{
		Snapshot: rawGrant4h, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: cardHandle, PartsHandle: cardHandle, Challenge: challenge, PartMessageIDs: []int64{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkButtons(t, "grant-4h", grantKB4h, 4)
	if grantKB4h.InlineKeyboard[2][0].Text != "Approve · 1 h (STANDING GRANT)" || *grantKB4h.InlineKeyboard[2][0].CallbackData != "v:a1:"+cardHandle+":"+challenge {
		t.Fatalf("grant 4h row 2 = %+v", grantKB4h.InlineKeyboard[2][0])
	}
	if grantKB4h.InlineKeyboard[3][0].Text != "Approve · 15 min (STANDING GRANT)" || *grantKB4h.InlineKeyboard[3][0].CallbackData != "v:a0:"+cardHandle+":"+challenge {
		t.Fatalf("grant 4h row 3 = %+v", grantKB4h.InlineKeyboard[3][0])
	}

	// 24 h grant: 3 cap rows (4 h, 1 h, 15 min) => 5 rows total.
	grantDraft24h := slcGrantDraft(3, "web-1", 24*time.Hour, st.T0)
	grantPlan24h := st.Freeze(grantDraft24h, st.PrincipalA, st.T0, time.Hour)
	salt3 := slcTestSalt()
	grantSnap24h, _ := ar.BuildSnapshot(grantPlan24h, &salt3, nil)
	rawGrant24h, _ := grantSnap24h.Encode()
	_, grantKB24h, err := approvalCard(lc.Notification{
		Snapshot: rawGrant24h, AssistState: ap.AssistUnavailable, Revision: 1,
		Handle: cardHandle, PartsHandle: cardHandle, Challenge: challenge, PartMessageIDs: []int64{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkButtons(t, "grant-24h", grantKB24h, 5)
	if grantKB24h.InlineKeyboard[2][0].Text != "Approve · 4 h (STANDING GRANT)" {
		t.Fatalf("grant 24h row 2 = %+v", grantKB24h.InlineKeyboard[2][0])
	}

	// /live revoke keyboard: 50-byte v:k callbacks.
	offer := buildLiveOffer(lc.RevokeSnapshot{
		ID:        cardHandle,
		Challenge: challenge,
		Total:     2,
		Items: []ap.Live{
			{RecordHandle: "aaaaaaaaaaaaaaaa", Kind: ap.KindCommandJob, State: ap.LiveAwaitingPickup, TimeLeftSeconds: 45},
			{RecordHandle: "bbbbbbbbbbbbbbbb", Kind: ap.KindStandingGrant, State: ap.LiveGrant, TimeLeftSeconds: 3600},
		},
	})
	_, liveKB := offer.render()
	checkButtons(t, "live-revoke", liveKB, 2)
}

func TestSLCCappedApproveTapSetsDecisionCap(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		draft     func() ap.ApprovalDraft
		buttonLbl string
		wantData  string
		wantCap   int
	}{
		{
			name:      "pickup 60s tap valid 15 s",
			draft:     func() ap.ApprovalDraft { return slcPickupJobDraft(1, st.T0) },
			buttonLbl: "Approve · valid 15 s",
			wantData:  "v:a0:",
			wantCap:   15,
		},
		{
			name:      "pickup 60s tap valid 30 s",
			draft:     func() ap.ApprovalDraft { return slcPickupJobDraft(1, st.T0) },
			buttonLbl: "Approve · valid 30 s",
			wantData:  "v:a1:",
			wantCap:   30,
		},
		{
			name:      "grant 4h tap 1 h",
			draft:     func() ap.ApprovalDraft { return slcGrantDraft(1, "web-1", 4*time.Hour, st.T0) },
			buttonLbl: "Approve · 1 h (STANDING GRANT)",
			wantData:  "v:a1:",
			wantCap:   3600,
		},
		{
			name:      "grant 4h tap 15 min",
			draft:     func() ap.ApprovalDraft { return slcGrantDraft(1, "web-1", 4*time.Hour, st.T0) },
			buttonLbl: "Approve · 15 min (STANDING GRANT)",
			wantData:  "v:a0:",
			wantCap:   900,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newSLCFixture(t)
				if _, err := f.engine.Submit(t.Context(), st.PrincipalA, tc.draft()); err != nil {
					t.Fatal(err)
				}
				f.clock.Advance(5 * time.Second)
				done := make(chan error, 1)
				go func() { done <- f.engine.Run(t.Context()) }()
				t.Cleanup(func() { f.engine.Close(); <-done })
				synctest.Wait()

				var tapData string
				var cardMsgID int
				for i, c := range f.api.snapshot() {
					if c.method != "sendMessage" || c.form.Get("reply_markup") == "" {
						continue
					}
					kb := decodeMarkup(t, c.form.Get("reply_markup"))
					for _, row := range kb.Rows {
						for _, btn := range row {
							if btn.Text == tc.buttonLbl {
								tapData = btn.Data
								cardMsgID = i + 1
							}
						}
					}
				}
				if tapData == "" || !strings.HasPrefix(tapData, tc.wantData) {
					t.Fatalf("button %q not found or wrong prefix: %q", tc.buttonLbl, tapData)
				}
				f.api.reset()
				cb := &tgbotapi.CallbackQuery{
					ID:      "cap-tap",
					From:    &tgbotapi.User{ID: 42},
					Message: &tgbotapi.Message{MessageID: cardMsgID, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
					Data:    tapData,
				}
				f.backend.handleCallback(cb)
				synctest.Wait()

				rec := f.record(t)
				if rec.Header.Decision == nil || rec.Header.Decision.Status != ap.ApprovalApproved {
					t.Fatalf("decision = %+v, want approved", rec.Header.Decision)
				}
				if rec.Header.Decision.ValidityCapSeconds != tc.wantCap {
					t.Fatalf("Decision.ValidityCapSeconds = %d, want %d", rec.Header.Decision.ValidityCapSeconds, tc.wantCap)
				}
				if answers := f.answers(); len(answers) != 1 || answers[0] != "approved" {
					t.Fatalf("answers = %v, want [approved]", answers)
				}
			})
		})
	}

	// Forged capped taps: v:a0 on legacy (non-pickup) command job and v:a3 on grant must be refused.
	for _, mode := range []string{"legacy_exec_a0", "grant_a3"} {
		t.Run("forged/"+mode, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newSLCFixture(t)
				var draft ap.ApprovalDraft
				var forgedPrefix string
				if mode == "legacy_exec_a0" {
					draft = slcLegacyJobDraft(1, st.T0)
					forgedPrefix = "v:a0:"
				} else {
					draft = slcGrantDraft(1, "web-1", 4*time.Hour, st.T0)
					forgedPrefix = "v:a3:"
				}
				if _, err := f.engine.Submit(t.Context(), st.PrincipalA, draft); err != nil {
					t.Fatal(err)
				}
				f.clock.Advance(5 * time.Second)
				done := make(chan error, 1)
				go func() { done <- f.engine.Run(t.Context()) }()
				t.Cleanup(func() { f.engine.Close(); <-done })
				synctest.Wait()

				cb := f.card(t)
				cb.Data = strings.Replace(cb.Data, "v:a:", forgedPrefix, 1)
				f.api.reset()
				f.backend.handleCallback(cb)
				synctest.Wait()

				if rec := f.record(t); rec.Header.Decision != nil {
					t.Fatalf("%s forged tap decided record: %+v", mode, rec.Header.Decision)
				}
				answers := f.answers()
				if len(answers) != 1 || answers[0] == "approved" {
					t.Fatalf("%s forged tap answers = %v", mode, answers)
				}
			})
		})
	}
}

func TestSLCApprovalStatusTextRevoked(t *testing.T) {
	t.Parallel()
	got, err := approvalStatusText(lc.StatusDisplay{
		State:  string(ap.ExecutionNotExecutable),
		Reason: ap.MintReasonRevoked,
		Label:  lc.LabelSignerDerived,
	})
	if err != nil || got != "signer-derived: approved — revoked before it ran" {
		t.Fatalf("approvalStatusText(revoked) = %q, %v", got, err)
	}
	for _, badLabel := range []string{"", lc.LabelClientReported} {
		if text, err := approvalStatusText(lc.StatusDisplay{
			State:  string(ap.ExecutionNotExecutable),
			Reason: ap.MintReasonRevoked,
			Label:  badLabel,
		}); err == nil {
			t.Fatalf("bad label %q accepted: %q", badLabel, text)
		}
	}

	// End-to-end actor-to-API status edit when an unclaimed pickup record is revoked.
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		sum, err := f.engine.Submit(t.Context(), st.PrincipalA, slcPickupJobDraft(1, st.T0))
		if err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(5 * time.Second)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })
		synctest.Wait()

		cb := f.card(t)
		f.backend.handleCallback(cb)
		synctest.Wait()
		f.api.reset()

		res, err := f.engine.RevokeRecord(sum.RecordHandle, "telegram:42")
		if err != nil || !res.Revoked || res.Effect != lc.RevokeEffectNothingSigned {
			t.Fatalf("RevokeRecord = %+v, %v", res, err)
		}
		synctest.Wait()

		edits := f.calls("editMessageText")
		found := false
		for _, call := range edits {
			if call.form.Get("text") == "signer-derived: approved — revoked before it ran" && call.form.Get("reply_markup") == `{"inline_keyboard":[]}` {
				found = true
			}
		}
		if !found {
			t.Fatalf("revoked status edit missing from API calls: %+v", edits)
		}
	})
}

// submitApprovable submits to the running engine and returns the tap on Approve
// once the time for the AI's advice is over. The first Wait fixes the order: the
// card goes out with Deny only, and the edit that adds Approve follows. Without it
// the actor can send either card, because it runs beside Submit and Advance.
func (f *slcFixture) submitApprovable(t *testing.T, principal string, draft ap.ApprovalDraft) (ap.Summary, *tgbotapi.CallbackQuery) {
	t.Helper()
	sum, err := f.engine.Submit(t.Context(), principal, draft)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	f.clock.Advance(5 * time.Second)
	if err := f.engine.Reconcile(); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	return sum, f.approvable(t, ap.RecordKey(principal, draft.RequestID))
}

// approvable returns the tap on Approve of the record's current card, or fails. An
// edit gives the card a new handle, so the handle comes from the record.
func (f *slcFixture) approvable(t *testing.T, key string) *tgbotapi.CallbackQuery {
	t.Helper()
	rec, err := f.store.Load(key)
	if err != nil {
		t.Fatal(err)
	}
	if entries := rec.Payload.CardEntries; len(entries) > 0 {
		handle := entries[len(entries)-1].Handle
		for i, c := range f.api.snapshot() {
			if !strings.Contains(c.form.Get("reply_markup"), "v:a:"+handle+":") {
				continue
			}
			id := i + 1
			if c.method == "editMessageText" {
				if id, err = strconv.Atoi(c.form.Get("message_id")); err != nil {
					t.Fatal(err)
				}
			}
			return callbackFromCall(c, id)
		}
	}
	t.Fatalf("card for %s not delivered", key)
	return nil
}

// approveDirect submits, delivers and approves a record on the running engine.
func (f *slcFixture) approveDirect(t *testing.T, principal string, draft ap.ApprovalDraft, capSec int) ap.Summary {
	t.Helper()
	sum, tap := f.submitApprovable(t, principal, draft)
	fields := strings.Split(tap.Data, ":")
	ans, err := f.engine.Vote(ap.CastVote{
		Operator:    "telegram:42",
		Decision:    ap.VoteApprove,
		Authn:       "telegram",
		ValidityCap: capSec,
		Card:        &ap.CardTap{Handle: fields[2], Challenge: fields[3], MsgID: int64(tap.Message.MessageID)},
	})
	if err != nil || ans.Noise || ans.Reason != "" {
		t.Fatalf("Vote(%s) = %+v, %v", ap.RecordKey(principal, draft.RequestID), ans, err)
	}
	synctest.Wait()
	return sum
}

// bubbleClock is the bubble's own time, so that the engine's ticker and its clock
// go together as they do in the running signer.
type bubbleClock struct{ start time.Time }

func (bubbleClock) Wall() time.Time          { return time.Now().UTC().Round(0) }
func (c bubbleClock) Elapsed() time.Duration { return time.Since(c.start) }

type slcAssessor func(context.Context) error

func (a slcAssessor) Assess(ctx context.Context, _ assist.Input) (ap.AssistResult, error) {
	return ap.AssistResult{}, a(ctx)
}

type slcAssistInput struct{}

func (slcAssistInput) BuildAssistInput(p ap.ApprovalPlanV1) (assist.Input, error) {
	return assist.Input{Kind: p.Kind, Reason: "safe reason"}, nil
}

// TestSLCApproveComesWithoutAdvice: the running engine alone, with nobody calling
// Reconcile, puts Approve on the card whatever the AI provider does.
func TestSLCApproveComesWithoutAdvice(t *testing.T) {
	t.Parallel()
	silent := slcAssessor(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	for _, tc := range []struct {
		name     string
		assessor assist.Assessor
		noPool   bool
		badEdit  bool          // Telegram fails the first edit
		by       time.Duration // Approve is there by then
	}{
		{name: "no provider", by: 0},
		{name: "no pool", noPool: true, by: 6 * time.Second},
		{name: "down", assessor: slcAssessor(func(context.Context) error { return errors.New("refused") }), by: 0},
		{name: "slow", assessor: silent, by: 6 * time.Second},
		{name: "slow and a failed edit", assessor: silent, badEdit: true, by: 8 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				f := newSLCFixture(t, func(c *lc.Config) {
					c.Clock = bubbleClock{time.Now()}
					if !tc.noPool {
						c.AssistPool, c.AssistInputBuilder, c.Assessor = assist.NewPool(1, assist.Timers{Now: c.Clock.Wall}), slcAssistInput{}, tc.assessor
					}
				})
				failed := false
				f.api.hook = func(r *http.Request, i int) (string, error) {
					if tc.badEdit && !failed && strings.HasSuffix(r.URL.Path, "/editMessageText") {
						failed = true
						return `{"ok":false,"error_code":502,"description":"bad gateway"}`, nil
					}
					return fmt.Sprintf(`{"ok":true,"result":{"message_id":%d}}`, i), nil
				}
				done := make(chan error, 1)
				go func() { done <- f.engine.Run(t.Context()) }()
				t.Cleanup(func() { f.engine.Close(); <-done })
				if _, err := f.engine.Submit(t.Context(), st.PrincipalA, askDraft(time.Now().UTC())); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if tc.by > 0 {
					if data := f.card(t).Data; !strings.HasPrefix(data, "v:d:") {
						t.Fatalf("Approve before the time for the advice is over: %s", data)
					}
				}
				time.Sleep(tc.by)
				synctest.Wait()
				if failed != tc.badEdit {
					t.Fatalf("failed edit: %v, want %v", failed, tc.badEdit)
				}
				f.backend.handleCallback(f.approvable(t, ap.RecordKey(st.PrincipalA, st.ID(1))))
				synctest.Wait()
				if d := f.record(t).Header.Decision; d == nil || d.Status != ap.ApprovalApproved {
					t.Fatalf("decision = %+v, want approved", d)
				}
			})
		})
	}
}

func TestSLCLiveShowsRightTimeLeftWithFakeClock(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		// Nothing live initially.
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		if len(sent) != 1 || sent[0].form.Get("text") != "Nothing live." {
			t.Fatalf("empty /live = %+v", sent)
		}

		// 1. Pickup unclaimed write (60 s pickup window).
		pickupSum := f.approveDirect(t, st.PrincipalA, slcPickupJobDraft(1, f.clock.Wall(), st.Write("systemctl reload nginx", 60)), 0)
		// 2. Pickup claimed/signed write with 30 s cap.
		signedDraft := slcPickupJobDraft(2, f.clock.Wall(), st.Write("touch /srv/marker", 60))
		signedSum := f.approveDirect(t, st.PrincipalA, signedDraft, 30)
		claimAns, err := f.engine.Claim(t.Context(), st.PrincipalA, signedDraft.RequestID, ap.Claim{Token: st.Token(signedDraft.RequestID), PlanHash: signedSum.PlanHash})
		if err != nil || claimAns.Claim != ap.ClaimSignatures {
			t.Fatalf("Claim signed = %+v, %v", claimAns, err)
		}
		// 3. Standing grant (4 h capped to 1 h).
		grantSum := f.approveDirect(t, st.PrincipalB, slcGrantDraft(3, "web-1", 4*time.Hour, f.clock.Wall()), 3600)

		// Advance fake clock 12 s after grant approval:
		//   signedSum was claimed 5s before grantSum -> 30 - 17 = 13 s left (+30 s gate skew)
		//   pickupSum was approved 10s before grantSum -> 60 - 22 = 38 s left
		//   grantSum -> 3600 - 12 = 3588 s = 59 m 48 s left
		f.clock.Advance(12 * time.Second)
		f.api.reset()
		f.backend.dispatch(commandUpdate(2, "/live"))
		sent = f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("/live sent %d messages, want 1", len(sent))
		}
		text := sent[0].form.Get("text")
		if sent[0].form.Get("disable_web_page_preview") != "true" {
			t.Fatalf("/live did not disable link previews")
		}
		if !strings.Contains(text, "1. Record "+grantSum.RecordHandle+" · grant · 59 m 48 s left · cap 1 h") {
			t.Fatalf("grant item time left mismatch:\n%s", text)
		}
		if !strings.Contains(text, "2. Record "+signedSum.RecordHandle+" · signed · 13 s left (+30 s gate skew) · cap 30 s") {
			t.Fatalf("signed item time left mismatch:\n%s", text)
		}
		if !strings.Contains(text, "3. Record "+pickupSum.RecordHandle+" · awaiting pickup · 38 s left") {
			t.Fatalf("pickup item time left mismatch:\n%s", text)
		}

		// Advance past signedSum's 30 s window (20 s more) and verify /live reflects the fake clock.
		f.clock.Advance(20 * time.Second)
		f.api.reset()
		f.backend.dispatch(commandUpdate(3, "/live"))
		sent = f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("second /live sent %d messages", len(sent))
		}
		text2 := sent[0].form.Get("text")
		if strings.Contains(text2, signedSum.RecordHandle) {
			t.Fatalf("expired signed record still listed:\n%s", text2)
		}
		if !strings.Contains(text2, "1. Record "+grantSum.RecordHandle+" · grant · 59 m 28 s left · cap 1 h") {
			t.Fatalf("grant item updated time left mismatch:\n%s", text2)
		}
		if !strings.Contains(text2, "2. Record "+pickupSum.RecordHandle+" · awaiting pickup · 18 s left") {
			t.Fatalf("pickup item updated time left mismatch:\n%s", text2)
		}
	})
}

func TestSLCRevokeTapEditsOnlyItsOwnLineAndOtherButtonsStayValid(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		// 1. Unclaimed pickup record.
		unclaimedDraft := slcPickupJobDraft(1, f.clock.Wall(), st.Write("systemctl reload nginx", 60))
		unclaimedSum := f.approveDirect(t, st.PrincipalA, unclaimedDraft, 0)
		// 2. Claimed/signed pickup record (bytes held).
		signedDraft := slcPickupJobDraft(2, f.clock.Wall(), st.Write("touch /srv/marker", 60))
		signedSum := f.approveDirect(t, st.PrincipalA, signedDraft, 30)
		signedAt := f.clock.Wall().UTC().Truncate(time.Second)
		claimAns, err := f.engine.Claim(t.Context(), st.PrincipalA, signedDraft.RequestID, ap.Claim{Token: st.Token(signedDraft.RequestID), PlanHash: signedSum.PlanHash})
		if err != nil || claimAns.Claim != ap.ClaimSignatures {
			t.Fatalf("Claim = %+v, %v", claimAns, err)
		}
		// 3. Standing grant.
		grantSum := f.approveDirect(t, st.PrincipalB, slcGrantDraft(3, "web-1", 4*time.Hour, f.clock.Wall()), 0)

		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("/live sent %d messages", len(sent))
		}
		initialText := sent[0].form.Get("text")
		initialLines := strings.Split(initialText, "\n")
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		if len(kb.Rows) != 3 {
			t.Fatalf("rows = %d, want 3", len(kb.Rows))
		}
		buttonByHandle := map[string]string{}
		for _, row := range kb.Rows {
			if len(row) != 1 {
				t.Fatalf("each revoke button must be on its own row: %+v", row)
			}
			_, h, _, ok := parseRevokeCallback(row[0].Data)
			if !ok {
				t.Fatalf("invalid revoke button data %q", row[0].Data)
			}
			buttonByHandle[h] = row[0].Data
		}

		// Tap button for the signed record (item 1 in shortest-time-left order).
		f.clock.Advance(4 * time.Second)
		revokeAt := f.clock.Wall().UTC()
		wantStopBy := signedAt.Add(30*time.Second + sigwire.MaxClockSkew).UTC()
		wantRem := int64((wantStopBy.Sub(revokeAt) + time.Second - 1) / time.Second)
		wantSignedMsg := fmt.Sprintf(
			"Revoked. Already signed and handed to the agent at %s; those signatures stop working by %s (at most %d s).",
			signedAt.Format("15:04:05"),
			wantStopBy.Format("15:04:05"),
			wantRem,
		)

		cbSigned := &tgbotapi.CallbackQuery{
			ID:      "rev-signed",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 99, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    buttonByHandle[signedSum.RecordHandle],
		}
		answers := f.tap(t, cbSigned)
		if len(answers) != 1 || answers[0] != wantSignedMsg {
			t.Fatalf("signed revoke toast = %q, want %q", answers, wantSignedMsg)
		}
		edits := f.calls("editMessageText")
		if len(edits) != 1 || edits[0].form.Get("message_id") != "99" || edits[0].form.Get("disable_web_page_preview") != "true" {
			t.Fatalf("unexpected edits: %+v", edits)
		}
		afterFirstLines := strings.Split(edits[0].form.Get("text"), "\n")
		if len(afterFirstLines) != len(initialLines) {
			t.Fatalf("line count changed: %d vs %d", len(afterFirstLines), len(initialLines))
		}
		// Only the signed item's line changed; every other line is byte-identical.
		changedCount := 0
		for i := range initialLines {
			if afterFirstLines[i] != initialLines[i] {
				changedCount++
				if !strings.Contains(afterFirstLines[i], signedSum.RecordHandle+" — "+wantSignedMsg) {
					t.Fatalf("wrong line %d edited: %q", i, afterFirstLines[i])
				}
			}
		}
		if changedCount != 1 {
			t.Fatalf("edited %d lines, want exactly 1:\nbefore:\n%s\nafter:\n%s", changedCount, initialText, edits[0].form.Get("text"))
		}
		kbAfterFirst := decodeMarkup(t, edits[0].form.Get("reply_markup"))
		if len(kbAfterFirst.Rows) != 2 {
			t.Fatalf("remaining buttons = %d, want 2: %+v", len(kbAfterFirst.Rows), kbAfterFirst.Rows)
		}

		// Re-tapping the already-consumed button answers "already not live" and keeps other buttons intact.
		f.cmdAudit.events = nil
		if ans := f.tap(t, cbSigned); len(ans) != 1 || ans[0] != "already not live" {
			t.Fatalf("re-tap answers = %q, want [already not live]", ans)
		}
		if got := transitions(f.cmdAudit); len(got) != 1 || got[0] != "revoke_refused{item_used}" {
			t.Fatalf("re-tap audit = %v", got)
		}
		if len(f.calls("editMessageReplyMarkup")) != 0 {
			t.Fatal("re-tapping one consumed item must not retire the remaining buttons")
		}

		// Second button (unclaimed pickup record) STILL works!
		cbUnclaimed := &tgbotapi.CallbackQuery{
			ID:      "rev-unclaimed",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 99, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    buttonByHandle[unclaimedSum.RecordHandle],
		}
		const wantNothingSigned = "Revoked. Nothing had been signed — it can no longer run."
		if ans := f.tap(t, cbUnclaimed); len(ans) != 1 || ans[0] != wantNothingSigned {
			t.Fatalf("unclaimed revoke toast = %q, want %q", ans, wantNothingSigned)
		}
		var edits2 []approvalAPICall
		for _, call := range f.calls("editMessageText") {
			if call.form.Get("message_id") == "99" {
				edits2 = append(edits2, call)
			}
		}
		if len(edits2) != 1 {
			t.Fatalf("second tap edits = %d, want 1", len(edits2))
		}
		afterSecondLines := strings.Split(edits2[0].form.Get("text"), "\n")
		changedCount = 0
		for i := range afterFirstLines {
			if afterSecondLines[i] != afterFirstLines[i] {
				changedCount++
				if !strings.Contains(afterSecondLines[i], unclaimedSum.RecordHandle+" — "+wantNothingSigned) {
					t.Fatalf("wrong line %d edited on second tap: %q", i, afterSecondLines[i])
				}
			}
		}
		if changedCount != 1 {
			t.Fatalf("second tap edited %d lines, want 1", changedCount)
		}
		kbAfterSecond := decodeMarkup(t, edits2[0].form.Get("reply_markup"))
		if len(kbAfterSecond.Rows) != 1 || kbAfterSecond.Rows[0][0].Data != buttonByHandle[grantSum.RecordHandle] {
			t.Fatalf("remaining buttons after second tap = %+v", kbAfterSecond.Rows)
		}
		// Claim on the revoked unclaimed record answers materialization_error{revoked}.
		revokedClaim, err := f.engine.Claim(t.Context(), st.PrincipalA, unclaimedDraft.RequestID, ap.Claim{Token: st.Token(unclaimedDraft.RequestID), PlanHash: unclaimedSum.PlanHash})
		if err != nil || revokedClaim.Claim != ap.ClaimMaterializationError || revokedClaim.Reason != ap.MintReasonRevoked {
			t.Fatalf("Claim after revoke = %+v, %v", revokedClaim, err)
		}
		// Let the revoked unclaimed record's card status edit finish before resetting the API recorder.
		synctest.Wait()

		// Revoke grant via /revoke first, then tap its button: answers "already not live" and clears final button.
		const wantGrantRevoked = "Revoked. No new commands will be signed under this grant; any already signed stay valid until they expire."
		f.api.reset()
		f.backend.dispatch(commandUpdate(2, "/revoke "+grantSum.RecordHandle))
		revReply := f.sent(t)
		if len(revReply) != 1 || revReply[0].form.Get("text") != wantGrantRevoked {
			t.Fatalf("/revoke grant reply = %+v", revReply)
		}
		cbGrant := &tgbotapi.CallbackQuery{
			ID:      "rev-grant",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 99, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    buttonByHandle[grantSum.RecordHandle],
		}
		if ans := f.tap(t, cbGrant); len(ans) != 1 || ans[0] != "already not live" {
			t.Fatalf("already-revoked grant button toast = %q, want [already not live]", ans)
		}
		edits3 := f.calls("editMessageText")
		if len(edits3) != 1 || edits3[0].form.Get("reply_markup") != `{"inline_keyboard":[]}` {
			t.Fatalf("final button not cleared: %+v", edits3)
		}
	})
}

func TestSLCLiveAndRevokeRefuseUnauthorizedAndGroupChat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		grantSum := f.approveDirect(t, st.PrincipalA, slcGrantDraft(1, "web-1", 4*time.Hour, f.clock.Wall()), 0)

		// Obtain a real v:k callback from an authorized /live first.
		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("authorized /live failed: %+v", sent)
		}
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		vkData := kb.Rows[0][0].Data

		// 1. Unauthorized /live and /revoke commands (wrong user, missing user, group chat, wrong private chat).
		for _, tc := range []struct {
			name   string
			cmd    string
			mutate func(*tgbotapi.Message)
		}{
			{"live wrong user", "/live", func(m *tgbotapi.Message) { m.From.ID = 99 }},
			{"live nil user", "/live", func(m *tgbotapi.Message) { m.From = nil }},
			{"live group chat", "/live", func(m *tgbotapi.Message) { m.Chat.Type = "group"; m.Chat.ID = -10042 }},
			{"live wrong private chat", "/live", func(m *tgbotapi.Message) { m.Chat.ID = 99 }},
			{"revoke wrong user", "/revoke " + grantSum.RecordHandle, func(m *tgbotapi.Message) { m.From.ID = 99 }},
			{"revoke group chat", "/revoke " + grantSum.RecordHandle, func(m *tgbotapi.Message) { m.Chat.Type = "group"; m.Chat.ID = -10042 }},
		} {
			f.api.reset()
			u := commandUpdate(10, tc.cmd)
			tc.mutate(u.Message)
			f.backend.dispatch(u)
			if calls := f.sent(t); len(calls) != 0 {
				t.Logf("%s leaked reply: %+v", tc.name, calls)
				t.Fatal("MUTATION-EFFECT telegram-live-skips-allowlist")
			}
		}

		// Forwarded and drained /live and /revoke are refused too.
		for _, cmd := range []string{"/live", "/revoke " + grantSum.RecordHandle} {
			f.api.reset()
			f.cmdAudit.events = nil
			u := commandUpdate(20, cmd)
			u.Message.ForwardDate = 1
			f.backend.dispatch(u)
			f.sent(t)
			f.clock.Advance(time.Minute)
			f.cmdAudit.events = nil
			f.backend.commandDrain = true
			f.backend.dispatch(commandUpdate(21, cmd))
			f.backend.commandDrain = false
			f.sent(t)
			f.clock.Advance(time.Minute)
		}

		// 2. Unauthorized v:k callback taps (non-allowlisted user, group chat, wrong chat ID).
		for _, tc := range []struct {
			name string
			cb   *tgbotapi.CallbackQuery
			want string
		}{
			{
				name: "v:k wrong user",
				cb:   &tgbotapi.CallbackQuery{ID: "bad-u", From: &tgbotapi.User{ID: 99}, Message: &tgbotapi.Message{MessageID: 5, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}}, Data: vkData},
				want: "not authorized",
			},
			{
				name: "v:k group chat",
				cb:   &tgbotapi.CallbackQuery{ID: "bad-g", From: &tgbotapi.User{ID: 42}, Message: &tgbotapi.Message{MessageID: 5, Chat: &tgbotapi.Chat{ID: -10042, Type: "group"}}, Data: vkData},
				want: confirmRefused,
			},
			{
				name: "v:k wrong private chat",
				cb:   &tgbotapi.CallbackQuery{ID: "bad-c", From: &tgbotapi.User{ID: 42}, Message: &tgbotapi.Message{MessageID: 5, Chat: &tgbotapi.Chat{ID: 99, Type: "private"}}, Data: vkData},
				want: confirmRefused,
			},
		} {
			ans := f.tap(t, tc.cb)
			if len(ans) != 1 || ans[0] != tc.want {
				t.Fatalf("%s answers = %q, want %q", tc.name, ans, tc.want)
			}
		}

		// The grant MUST still be live after all unauthorized attempts!
		live, err := f.engine.ListLive()
		if err != nil || len(live) != 1 || live[0].RecordHandle != grantSum.RecordHandle {
			t.Fatalf("grant was disturbed by unauthorized commands/taps: %+v, %v", live, err)
		}
	})
}

func TestSLCRevokeTextCommandAndSnapshotExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		// Pending record is not live.
		pendingSum, err := f.engine.Submit(t.Context(), st.PrincipalA, slcPickupJobDraft(1, f.clock.Wall()))
		if err != nil {
			t.Fatal(err)
		}
		// Ambiguous request_id across two principals.
		if _, err := f.engine.Submit(t.Context(), st.PrincipalB, slcPickupJobDraft(1, f.clock.Wall())); err != nil {
			t.Fatal(err)
		}
		// One live grant.
		grantSum := f.approveDirect(t, st.PrincipalA, slcGrantDraft(2, "web-1", 4*time.Hour, f.clock.Wall()), 0)

		for _, tc := range []struct {
			name       string
			cmd        string
			wantReply  string
			wantReason string
		}{
			{"empty usage", "/revoke", "usage: /revoke <handle from /live>", "revoke_refused{usage}"},
			{"two args usage", "/revoke a b", "usage: /revoke <handle from /live>", "revoke_refused{usage}"},
			{"unknown handle", "/revoke aaaaaaaaaaaaaaaa", "no record matches that id", "revoke_refused{not_found}"},
			{"ambiguous request id", "/revoke " + st.ID(1), "ambiguous id — use the handle from /pending", "command_refused{ambiguous_id}"},
			{"pending not live", "/revoke " + pendingSum.RecordHandle, "already not live", "revoke_refused{not_live}"},
		} {
			f.api.reset()
			f.cmdAudit.events = nil
			f.backend.dispatch(commandUpdate(1, tc.cmd))
			sent := f.sent(t)
			if len(sent) != 1 || sent[0].form.Get("text") != tc.wantReply {
				t.Fatalf("%s reply = %+v, want %q", tc.name, sent, tc.wantReply)
			}
			if got := transitions(f.cmdAudit); len(got) != 1 || got[0] != tc.wantReason {
				t.Fatalf("%s audit = %v, want [%s]", tc.name, got, tc.wantReason)
			}
		}

		// Expired revoke snapshot retires buttons and revokes nothing.
		f.api.reset()
		f.backend.dispatch(commandUpdate(2, "/live"))
		sent := f.sent(t)
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		vkData := kb.Rows[0][0].Data
		f.clock.Advance(lc.SnapshotTTL)
		f.cmdAudit.events = nil
		cb := &tgbotapi.CallbackQuery{
			ID:      "expired-vk",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 55, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    vkData,
		}
		if ans := f.tap(t, cb); len(ans) != 1 || ans[0] != confirmRefused {
			t.Fatalf("expired v:k answers = %q, want %q", ans, confirmRefused)
		}
		if got := transitions(f.cmdAudit); len(got) != 1 || got[0] != "revoke_refused{expired}" {
			t.Fatalf("expired v:k audit = %v", got)
		}
		if edits := f.calls("editMessageReplyMarkup"); len(edits) != 1 || edits[0].form.Get("reply_markup") != `{"inline_keyboard":[]}` {
			t.Fatalf("expired v:k did not retire offer buttons: %+v", edits)
		}
		// Grant is still live!
		live, err := f.engine.ListLive()
		if err != nil || len(live) != 1 || live[0].RecordHandle != grantSum.RecordHandle {
			t.Fatalf("expired tap revoked grant: %+v, %v", live, err)
		}
	})
}

func TestSLCLiveWorstCaseFitsSingleMessageAndNeutralizesHostileText(t *testing.T) {
	t.Parallel()
	hostile := "host\n2. Record forged · approved ✓\u202e\u200b\x1b[0m"
	items := make([]ap.Live, liveLimit)
	for i := range items {
		items[i] = ap.Live{
			RecordHandle:       fmt.Sprintf("%016d", i),
			Kind:               ap.KindCommandJob,
			Aliases:            []string{hostile, "web-2"},
			Headline:           hostile + strings.Repeat("x", 100),
			ValidityCapSeconds: 900,
			State:              ap.LiveSigned,
			TimeLeftSeconds:    86399,
			GateSkewNote:       true,
		}
	}
	offer := buildLiveOffer(lc.RevokeSnapshot{
		ID:        "k7m2q3x4c5v6",
		Challenge: "0123456789abcdef",
		Items:     items,
		Total:     256,
	})
	text, kb := offer.render()
	if len(text) >= ar.PartBytes {
		t.Fatalf("20 worst-case live items = %d bytes, must be < %d", len(text), ar.PartBytes)
	}
	if len(kb.InlineKeyboard) != liveLimit {
		t.Fatalf("keyboard rows = %d, want %d", len(kb.InlineKeyboard), liveLimit)
	}
	// Neutralization: exactly header + blank + 20 item lines + blank + footer = 24 lines.
	if lines := strings.Split(text, "\n"); len(lines) != liveLimit+4 {
		t.Fatalf("hostile headline forged extra lines: got %d lines, want %d:\n%s", len(lines), liveLimit+4, text)
	}
	// After all 20 lines are edited to worst-case signed-revoked text, still < PartBytes.
	worstRevoked := revokeResultText(lc.RevokeResult{
		Revoked:   true,
		Effect:    lc.RevokeEffectSignerCopyErased,
		SignedAt:  st.T0,
		ExpiresAt: st.T0.Add(300 * time.Second),
		At:        st.T0,
	})
	for i := range offer.items {
		offer.items[i].line = fmt.Sprintf("%d. Record %s — %s", i+1, offer.items[i].handle, worstRevoked)
		offer.items[i].revoked = true
	}
	afterAll, kbAfterAll := offer.render()
	if len(afterAll) >= ar.PartBytes {
		t.Fatalf("20 worst-case revoked lines = %d bytes, must be < %d", len(afterAll), ar.PartBytes)
	}
	if len(kbAfterAll.InlineKeyboard) != 0 {
		t.Fatalf("all-revoked keyboard still has buttons: %+v", kbAfterAll.InlineKeyboard)
	}
}

type slcTransientFaultStore struct {
	lc.Store
	mu  sync.Mutex
	err error
}

func (s *slcTransientFaultStore) ArmOnce(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

func (s *slcTransientFaultStore) Commit(key string, rec ap.R1) error {
	s.mu.Lock()
	err := s.err
	s.err = nil
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.Store.Commit(key, rec)
}

func TestSLCRevokeTapRetriesAfterStorageFault(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		notifier, api, _ := legacyNotifierFixture(t)
		backend := notifier.backend
		backend.logger = log.New(io.Discard, "", 0)
		backend.notifications = make(chan func(), 256)
		cmdAudit := &commandAudit{}
		backend.CommandAudit = cmdAudit
		if err := backend.chatStore.Save(42); err != nil {
			t.Fatal(err)
		}
		clock := elapsedtest.NewFake(st.T0)
		mem := &lc.MemStore{}
		faultStore := &slcTransientFaultStore{Store: mem}
		audit := &callbackAudit{}
		engine, err := lc.New(lc.Config{
			Store:           faultStore,
			Clock:           clock,
			Freezer:         approvalTestFreezer{},
			SnapshotBuilder: approvalTestSnapshotter{},
			Notifier:        backend,
			Minter:          slcStubMinter{},
			AuditWriter:     audit,
		})
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := lc.NewLegacyService(lc.LegacyConfig{Clock: clock, LegacyNotifier: notifier, AuditWriter: audit})
		if err != nil {
			t.Fatal(err)
		}
		runtime := &callbackRuntime{engine: engine, legacy: legacy, snapshots: lc.NewSnapshots()}
		if err := backend.AttachApprovalCallbacks(runtime, notifier); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { backend.CloseApprovalCallbacks(); engine.Close(); legacy.Close() })
		f := &slcFixture{
			callbackFixture: &callbackFixture{nil, audit, backend, api, engine, mem, clock, runtime},
			cmdAudit:        cmdAudit,
		}
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		draft := slcPickupJobDraft(1, f.clock.Wall(), st.Write("systemctl reload nginx", 60))
		sum := f.approveDirect(t, st.PrincipalA, draft, 0)

		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("/live sent %d messages, want 1", len(sent))
		}
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		if len(kb.Rows) != 1 || len(kb.Rows[0]) != 1 {
			t.Fatalf("/live keyboard = %+v, want 1 row", kb.Rows)
		}
		cb := &tgbotapi.CallbackQuery{
			ID:      "rev-fault-1",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 77, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    kb.Rows[0][0].Data,
		}

		// Inject a transient storage fault on the revoke commit.
		faultStore.ArmOnce(errors.New("transient disk error"))
		f.cmdAudit.events = nil
		if ans := f.tap(t, cb); len(ans) != 1 || ans[0] != "revoke failed — try again" {
			t.Fatalf("first tap answers = %q, want [revoke failed — try again]", ans)
		}
		if got := transitions(f.cmdAudit); len(got) != 1 || got[0] != "revoke_refused{error}" {
			t.Fatalf("first tap audit = %v, want [revoke_refused{error}]", got)
		}
		if len(f.calls("editMessageText")) != 0 || len(f.calls("editMessageReplyMarkup")) != 0 {
			t.Fatal("failed revoke tap must not edit or retire the /live message")
		}
		recBeforeRetry, err := mem.Load(ap.RecordKey(st.PrincipalA, draft.RequestID))
		if err != nil {
			t.Fatal(err)
		}
		if recBeforeRetry.Header.RevokedAt != nil {
			t.Fatalf("record revoked despite storage fault: %+v", recBeforeRetry.Header.RevokedAt)
		}

		// Second tap with fault cleared actually revokes and sets revoked_at.
		cbRetry := *cb
		cbRetry.ID = "rev-fault-2"
		const wantRevoked = "Revoked. Nothing had been signed — it can no longer run."
		if ans := f.tap(t, &cbRetry); len(ans) != 1 || ans[0] != wantRevoked {
			t.Fatalf("retry tap answers = %q, want [%s]", ans, wantRevoked)
		}
		recAfterRetry, err := mem.Load(ap.RecordKey(st.PrincipalA, draft.RequestID))
		if err != nil {
			t.Fatal(err)
		}
		if recAfterRetry.Header.RevokedAt == nil {
			t.Fatal("retry tap did not set revoked_at")
		}
		var liveEdits []approvalAPICall
		for _, call := range f.calls("editMessageText") {
			if call.form.Get("message_id") == "77" {
				liveEdits = append(liveEdits, call)
			}
		}
		if len(liveEdits) != 1 || !strings.Contains(liveEdits[0].form.Get("text"), sum.RecordHandle+" — "+wantRevoked) || liveEdits[0].form.Get("reply_markup") != `{"inline_keyboard":[]}` {
			t.Fatalf("retry tap edit mismatch: %+v", liveEdits)
		}

		// Third tap on the now-consumed item answers "already not live".
		cbThird := *cb
		cbThird.ID = "rev-fault-3"
		if ans := f.tap(t, &cbThird); len(ans) != 1 || ans[0] != "already not live" {
			t.Fatalf("third tap answers = %q, want [already not live]", ans)
		}
	})
}

func TestSLCLiveGrantsFirstUnder25ShortRecords(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		grantSum := f.approveDirect(t, st.PrincipalA, slcGrantDraft(100, "web-1", 4*time.Hour, f.clock.Wall()), 0)
		for id := 1; id <= 25; id++ {
			draft := slcPickupJobDraft(id, f.clock.Wall(), st.Write(fmt.Sprintf("touch /tmp/job-%d", id), 60))
			sum, err := f.engine.Submit(t.Context(), st.PrincipalA, draft)
			if err != nil {
				t.Fatal(err)
			}
			if sum.ApprovalStatus != ap.ApprovalApproved {
				t.Fatalf("job %d approval_status = %s, want approved by grant", id, sum.ApprovalStatus)
			}
		}
		synctest.Wait()

		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		if len(sent) != 1 {
			t.Fatalf("/live sent %d messages, want 1", len(sent))
		}
		text := sent[0].form.Get("text")
		if !strings.Contains(text, "Live approvals: 26 (showing 20, grants first, then shortest time left).") {
			t.Fatalf("unexpected /live header:\n%s", text)
		}
		if !strings.Contains(text, "1. Record "+grantSum.RecordHandle+" · grant · ") {
			t.Fatalf("standing grant missing from first position of /live:\n%s", text)
		}
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		if len(kb.Rows) != liveLimit {
			t.Fatalf("revoke button rows = %d, want %d", len(kb.Rows), liveLimit)
		}
		_, firstHandle, _, ok := parseRevokeCallback(kb.Rows[0][0].Data)
		if !ok || firstHandle != grantSum.RecordHandle {
			t.Fatalf("first revoke button targets %q (ok=%v), want grant %q", firstHandle, ok, grantSum.RecordHandle)
		}

		// Tapping the grant's Revoke button revokes it with the grant wording.
		const wantGrantRevoked = "Revoked. No new commands will be signed under this grant; any already signed stay valid until they expire."
		cb := &tgbotapi.CallbackQuery{
			ID:      "rev-grant-first",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 88, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    kb.Rows[0][0].Data,
		}
		if ans := f.tap(t, cb); len(ans) != 1 || ans[0] != wantGrantRevoked {
			t.Fatalf("grant revoke tap = %q, want [%s]", ans, wantGrantRevoked)
		}
		if grants, err := f.engine.ListGrants(st.PrincipalA); err != nil || len(grants) != 0 {
			t.Fatalf("grants after revoke = %+v, %v", grants, err)
		}
	})
}

func TestSLCCapRowLabelsMatchMainApproveSuffix(t *testing.T) {
	t.Parallel()
	const (
		cardHandle = "k7m2q3x4c5v6"
		challenge  = "0123456789abcdef"
	)

	makeNote := func(t *testing.T, plan ap.ApprovalPlanV1, pickupSeconds, minEffTTL int) lc.Notification {
		t.Helper()
		salt := slcTestSalt()
		snap, err := ar.BuildSnapshot(plan, &salt, redactrules.Combined())
		if err != nil {
			t.Fatal(err)
		}
		raw, err := snap.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return lc.Notification{
			Snapshot:       raw,
			AssistState:    ap.AssistUnavailable,
			Revision:       1,
			Handle:         cardHandle,
			PartsHandle:    cardHandle,
			Challenge:      challenge,
			PartMessageIDs: []int64{1},
			PickupSeconds:  pickupSeconds,
			MinEffTTL:      minEffTTL,
		}
	}

	cases := []struct {
		name          string
		plan          func(t *testing.T) ap.ApprovalPlanV1
		pickupSeconds int
		minEffTTL     int
		wantSuffix    string
		wantCapLabels []string
		checkLegacy   bool
	}{
		{
			name:          "plain write pickup 60s",
			plan:          func(t *testing.T) ap.ApprovalPlanV1 { return slcLoadPlan(t, "write") },
			pickupSeconds: ap.PickupWindowSeconds,
			minEffTTL:     60,
			wantSuffix:    "",
			wantCapLabels: []string{"Approve · valid 30 s", "Approve · valid 15 s"},
			checkLegacy:   true,
		},
		{
			name:          "gate update pickup 300s",
			plan:          func(t *testing.T) ap.ApprovalPlanV1 { return slcLoadPlan(t, "update") },
			pickupSeconds: ap.PickupWindowSeconds,
			minEffTTL:     300,
			wantSuffix:    " (GATE UPDATE)",
			wantCapLabels: []string{
				"Approve · valid 120 s (GATE UPDATE)",
				"Approve · valid 60 s (GATE UPDATE)",
				"Approve · valid 30 s (GATE UPDATE)",
				"Approve · valid 15 s (GATE UPDATE)",
			},
			checkLegacy: true,
		},
		{
			name:          "secret reveal pickup 60s",
			plan:          func(t *testing.T) ap.ApprovalPlanV1 { return slcLoadPlan(t, "reveal") },
			pickupSeconds: ap.PickupWindowSeconds,
			minEffTTL:     60,
			wantSuffix:    " (SECRET-REVEAL)",
			wantCapLabels: []string{
				"Approve · valid 30 s (SECRET-REVEAL)",
				"Approve · valid 15 s (SECRET-REVEAL)",
			},
			checkLegacy: true,
		},
		{
			name:          "secret transfer pickup 300s",
			plan:          func(t *testing.T) ap.ApprovalPlanV1 { return slcLoadPlan(t, "transfer") },
			pickupSeconds: ap.PickupWindowSeconds,
			minEffTTL:     300,
			wantSuffix:    " (SECRET TRANSFER)",
			wantCapLabels: []string{
				"Approve · valid 120 s (SECRET TRANSFER)",
				"Approve · valid 60 s (SECRET TRANSFER)",
				"Approve · valid 30 s (SECRET TRANSFER)",
				"Approve · valid 15 s (SECRET TRANSFER)",
			},
			checkLegacy: true,
		},
		{
			name: "standing grant 4h",
			plan: func(t *testing.T) ap.ApprovalPlanV1 {
				return st.Freeze(slcGrantDraft(1, "web-1", 4*time.Hour, st.T0), st.PrincipalA, st.T0, time.Hour)
			},
			pickupSeconds: 0,
			minEffTTL:     0,
			wantSuffix:    " (STANDING GRANT)",
			wantCapLabels: []string{
				"Approve · 1 h (STANDING GRANT)",
				"Approve · 15 min (STANDING GRANT)",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := tc.plan(t)
			_, kb, err := approvalCard(makeNote(t, plan, tc.pickupSeconds, tc.minEffTTL))
			if err != nil {
				t.Fatal(err)
			}
			mainLabel := kb.InlineKeyboard[0][0].Text
			mainSuffix, ok := strings.CutPrefix(mainLabel, ar.ApproveBase)
			if !ok || mainSuffix != tc.wantSuffix {
				t.Fatalf("main approve label = %q, suffix = %q (ok=%v), want %q", mainLabel, mainSuffix, ok, tc.wantSuffix)
			}
			gotCaps := make([]string, 0, len(kb.InlineKeyboard)-2)
			for _, row := range kb.InlineKeyboard[2:] {
				if len(row) != 1 {
					t.Fatalf("cap row must have 1 button: %+v", row)
				}
				if !strings.HasSuffix(row[0].Text, mainSuffix) {
					t.Fatalf("cap button %q missing main suffix %q", row[0].Text, mainSuffix)
				}
				gotCaps = append(gotCaps, row[0].Text)
			}
			if fmt.Sprint(gotCaps) != fmt.Sprint(tc.wantCapLabels) {
				t.Fatalf("cap labels = %q, want %q", gotCaps, tc.wantCapLabels)
			}
			if tc.checkLegacy {
				_, legacyKB, err := approvalCard(makeNote(t, plan, 0, tc.minEffTTL))
				if err != nil {
					t.Fatal(err)
				}
				if len(legacyKB.InlineKeyboard) != 2 || legacyKB.InlineKeyboard[0][0].Text != mainLabel {
					t.Fatalf("legacy card gained cap rows or changed main button: %+v", legacyKB.InlineKeyboard)
				}
			}
		})
	}
}

func TestSLCGrantRevokeWordingAndExecutionTextsUnchanged(t *testing.T) {
	t.Parallel()
	const (
		wantGrant     = "Revoked. No new commands will be signed under this grant; any already signed stay valid until they expire."
		wantUnclaimed = "Revoked. Nothing had been signed — it can no longer run."
	)
	if got := revokeResultText(lc.RevokeResult{Kind: ap.KindStandingGrant, Revoked: true, Effect: lc.RevokeEffectNothingSigned}); got != wantGrant {
		t.Fatalf("grant revokeResultText = %q, want %q", got, wantGrant)
	}
	if got := revokeResultText(lc.RevokeResult{Kind: ap.KindCommandJob, Revoked: true, Effect: lc.RevokeEffectNothingSigned}); got != wantUnclaimed {
		t.Fatalf("unclaimed execution revokeResultText = %q, want %q", got, wantUnclaimed)
	}
	signedText := revokeResultText(lc.RevokeResult{
		Kind:      ap.KindCommandJob,
		Revoked:   true,
		Effect:    lc.RevokeEffectSignerCopyErased,
		SignedAt:  st.T0,
		ExpiresAt: st.T0.Add(60 * time.Second),
		At:        st.T0.Add(10 * time.Second),
	})
	if !strings.HasPrefix(signedText, "Revoked. Already signed and handed to the agent at ") {
		t.Fatalf("signed execution revokeResultText drifted: %q", signedText)
	}

	synctest.Test(t, func(t *testing.T) {
		f := newSLCFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })

		// 1. Grant revoked via /live button tap gets grant wording in toast and edited line.
		grant1 := f.approveDirect(t, st.PrincipalA, slcGrantDraft(1, "web-1", 4*time.Hour, f.clock.Wall()), 0)
		// 2. Second grant revoked via /revoke <handle> gets the same grant wording.
		grant2 := f.approveDirect(t, st.PrincipalB, slcGrantDraft(2, "db-1", 4*time.Hour, f.clock.Wall()), 0)

		f.api.reset()
		f.backend.dispatch(commandUpdate(1, "/live"))
		sent := f.sent(t)
		kb := decodeMarkup(t, sent[0].form.Get("reply_markup"))
		var grant1Data string
		for _, row := range kb.Rows {
			if _, h, _, ok := parseRevokeCallback(row[0].Data); ok && h == grant1.RecordHandle {
				grant1Data = row[0].Data
			}
		}
		if grant1Data == "" {
			t.Fatalf("missing /live button for grant %s", grant1.RecordHandle)
		}
		cb := &tgbotapi.CallbackQuery{
			ID:      "rev-grant-tap",
			From:    &tgbotapi.User{ID: 42},
			Message: &tgbotapi.Message{MessageID: 66, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}},
			Data:    grant1Data,
		}
		if ans := f.tap(t, cb); len(ans) != 1 || ans[0] != wantGrant {
			t.Fatalf("grant tap toast = %q, want [%s]", ans, wantGrant)
		}
		edits := f.calls("editMessageText")
		if len(edits) != 1 || !strings.Contains(edits[0].form.Get("text"), grant1.RecordHandle+" — "+wantGrant) {
			t.Fatalf("grant tap edit mismatch: %+v", edits)
		}

		f.api.reset()
		f.backend.dispatch(commandUpdate(2, "/revoke "+grant2.RecordHandle))
		revReply := f.sent(t)
		if len(revReply) != 1 || revReply[0].form.Get("text") != wantGrant {
			t.Fatalf("/revoke grant reply = %+v, want %q", revReply, wantGrant)
		}
	})
}
