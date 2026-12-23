//go:build linux

package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate"
)

const accountRefusal = "gate: signed payload account does not match this gate's account\n"

// Two accounts of one host trust the same key. A signature approved for one is
// refused on the other before the ledger records it, so it still runs once
// where it belongs.
func TestAccountMismatchRefusedBeforeLedger(t *testing.T) {
	dir, priv := ledgerHost(t)
	createLedger(t, dir)
	written := filepath.Join(dir, "written")
	line := signedLineV2(t, priv, freshPayload("echo ran >> "+written))

	for _, account := range []string{"root", "DEPLOY", testGateAccount + "@example.com"} {
		withEnv(t, "LOGNAME", account)
		code, out, stderr := runWith(t, line)
		if code != exitDataErr || out != "" || stderr != accountRefusal || exists(written) {
			t.Fatalf("MUTATION-EFFECT gate-accepts-another-accounts-signature\nas %s: exit %d stdout %q stderr %q ran %v", account, code, out, stderr, exists(written))
		}
		if used := ledgerRecords(t, dir); used != 0 {
			t.Fatalf("MUTATION-EFFECT gate-refused-account-spends-the-signature\nas %s: the refusal took %d ledger records", account, used)
		}
		lastAuditIsDenied(t, dir, line, exitDataErr)
	}

	withEnv(t, "LOGNAME", testGateAccount)
	if code, _, stderr := runWith(t, line); code != exitOK {
		t.Fatalf("as the approved account: exit %d stderr %q", code, stderr)
	}
	if code, _, stderr := runWith(t, line); code != exitDataErr || stderr != "gate: "+gate.ErrReplay.Error()+"\n" {
		t.Fatalf("second run: exit %d stderr %q, want a replay", code, stderr)
	}
	requireWritten(t, written, 1)
}

// A gate that cannot tell its account runs no v2 command.
func TestEmptyLognameRefusesV2(t *testing.T) {
	dir, priv := ledgerHost(t)
	createLedger(t, dir)
	written := filepath.Join(dir, "written")
	withEnv(t, "LOGNAME", "")
	code, out, stderr := runWith(t, signedLineV2(t, priv, freshPayload("echo ran >> "+written)))
	if code != exitDataErr || out != "" || stderr != accountRefusal || exists(written) || ledgerRecords(t, dir) != 0 {
		t.Fatalf("exit %d stdout %q stderr %q ran %v", code, out, stderr, exists(written))
	}
}

// v1 names no account, so update_gate and revoke_server keep working on a host
// whose account name SSHGate cannot match.
func TestV1IgnoresAccount(t *testing.T) {
	for _, account := range []string{"root", ""} {
		dir, priv := ledgerHost(t)
		written := filepath.Join(dir, "written")
		withEnv(t, "LOGNAME", account)
		if code, _, stderr := runWith(t, signedLine(t, priv, freshPayload("echo ran >> "+written))); code != exitOK {
			t.Fatalf("as %q: exit %d stderr %q", account, code, stderr)
		}
		requireWritten(t, written, 1)
	}
}

// A real gate, because only there does SSHGATE_JAIL clear the environment
// before it answers.
func TestProbesReportTheAccount(t *testing.T) {
	pub, _ := genKey(t)
	host := installGate(t, treeGateBytes(t), pub)
	for _, account := range []string{"ops", "user@example.com", `DOMAIN\user`, ""} {
		host.account = account
		for _, verb := range []string{"SSHGATE_JAIL", "SSHGATE_KEYSET_STATUS"} {
			code, stdout, stderr := host.run(t, verb, nil)
			var report struct {
				Account *string `json:"account"`
			}
			if err := json.Unmarshal([]byte(stdout), &report); code != exitOK || err != nil {
				t.Fatalf("%s: exit %d stdout %q stderr %q: %v", verb, code, stdout, stderr, err)
			}
			if report.Account == nil || *report.Account != account {
				t.Errorf("%s as %q reports %s", verb, account, stdout)
			}
		}
	}
}
