package jobplan

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/gate"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// The gate's receipt formats, pinned to its source by TestReceiptsAcceptRealGateOutput.
const (
	gateUpdateFormat = "SSHGATE_UPDATED sha256=%s size=%d rev=%s\n"
	gateXferFormat   = "SSHGATE_XFER_RECEIVED xfer=%s bytes=%d\n"
	gateKeysetFormat = "SSHGATE_KEYSET_OK seq=%d digest=%s\n"
)

type receiptParser func([]byte, bool) (ReceiptClass, Receipt)

var receiptParsers = map[string]struct {
	parse  receiptParser
	prefix string
}{
	"revoke": {ParseRevokeReceipt, "SSHGATE_REVOKED"},
	"update": {ParseUpdateReceipt, "SSHGATE_UPDATED"},
	"xfer":   {ParseXferReceipt, "SSHGATE_XFER_RECEIVED"},
	"keyset": {ParseKeysetReceipt, "SSHGATE_KEYSET_OK"},
}

var (
	sampleHash   = strings.Repeat("0123456789abcdef", 4)
	sampleXferID = "AbCdEfGhIjKlMnOpQr-_09" // 16 random bytes, base64url, as the signer mints it
)

// Every receipt format a gate has printed since 7084696 (the SSHGATE_ rename).
func TestReceiptsAcceptRealGateOutput(t *testing.T) {
	for _, lines := range []int{0, 3} {
		for _, removed := range []bool{true, false} {
			// doRevoke prints the line with fmt.Println.
			out := gate.FormatRevokeStdout(gate.RevokeResult{LinesRemoved: lines, GateDirRemoved: removed}) + "\n"
			want := Receipt{Lines: int64(lines), Dir: map[bool]string{true: "removed", false: "absent"}[removed]}
			assertReceipt(t, ParseRevokeReceipt, out, ReceiptOK, want)
		}
	}
	// rev= was a 12-character VCS revision or "unknown" before b6f2457, and is
	// the injected version or "unknown" since.
	for _, rev := range []string{"0123456789ab", "unknown", "v0.1.4"} {
		for _, size := range []int64{1, 64 << 20} {
			out := fmt.Sprintf(gateUpdateFormat, sampleHash, size, rev)
			assertReceipt(t, ParseUpdateReceipt, out, ReceiptOK, Receipt{SHA256: sampleHash, Size: size, Rev: rev})
		}
	}
	for _, n := range []int64{1, 8 << 20} { // the gate's plaintext cap
		out := fmt.Sprintf(gateXferFormat, sampleXferID, n)
		assertReceipt(t, ParseXferReceipt, out, ReceiptOK, Receipt{XferID: sampleXferID, Bytes: n})
	}
	for _, seq := range []int64{1, 1 << 53} { // the last is keyset.MaxSeq
		assertReceipt(t, ParseKeysetReceipt, fmt.Sprintf(gateKeysetFormat, seq, sampleHash), ReceiptOK, Receipt{Seq: seq, Digest: sampleHash})
	}
	// The samples above use the gate's own format literals, once each (P3-2).
	for file, format := range map[string]string{"update.go": gateUpdateFormat, "xfer.go": gateXferFormat, "keyset.go": gateKeysetFormat} {
		src, err := os.ReadFile(filepath.Join("..", "..", "gate", "cmd", "sshgate-gate", file))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(src), strconv.Quote(format)); n != 1 {
			t.Fatalf("%s holds %d copies of %s; want 1", file, n, strconv.Quote(format))
		}
	}
}

type receiptCase struct {
	name     string
	parse    receiptParser
	head     string
	overflow bool
	class    ReceiptClass
	want     Receipt
}

// receiptCases are the exact classes of design §1.4's edge cases; they also
// seed FuzzReceipts.
func receiptCases() []receiptCase {
	revoke, update, xfer := "SSHGATE_REVOKED dir=removed", "SSHGATE_UPDATED sha256="+sampleHash+" size=42 rev=v0.1.4", "SSHGATE_XFER_RECEIVED xfer="+sampleXferID+" bytes=42"
	updateOK := Receipt{SHA256: sampleHash, Size: 42, Rev: "v0.1.4"}
	keysetLine := "SSHGATE_KEYSET_OK seq=8 digest=" + sampleHash
	return []receiptCase{
		{"revoke/empty head", ParseRevokeReceipt, "", false, ReceiptMissing, Receipt{}},
		{"revoke/no prefix", ParseRevokeReceipt, "done\n", false, ReceiptMissing, Receipt{}},
		{"revoke/other verb's receipt", ParseRevokeReceipt, xfer + "\n", false, ReceiptMissing, Receipt{}},
		{"revoke/no trailing newline", ParseRevokeReceipt, revoke, false, ReceiptOK, Receipt{Dir: "removed"}},
		{"revoke/crlf", ParseRevokeReceipt, revoke + "\r\n", false, ReceiptOK, Receipt{Dir: "removed"}},
		{"revoke/two CRs", ParseRevokeReceipt, revoke + "\r\r\n", false, ReceiptMalformed, Receipt{}},
		{"revoke/other lines kept", ParseRevokeReceipt, "notice\n" + revoke + "\n\n", false, ReceiptOK, Receipt{Dir: "removed"}},
		{"revoke/a mid-line prefix is not a receipt line", ParseRevokeReceipt, "x SSHGATE_REVOKED\n" + revoke, false, ReceiptOK, Receipt{Dir: "removed"}},
		{"revoke/prefix mid-line", ParseRevokeReceipt, "note: " + revoke + "\n", false, ReceiptMalformed, Receipt{}},
		{"revoke/leading space", ParseRevokeReceipt, " " + revoke, false, ReceiptMalformed, Receipt{}},
		{"revoke/two receipt lines", ParseRevokeReceipt, revoke + "\n" + revoke + "\n", false, ReceiptMalformed, Receipt{}},
		{"revoke/extra token", ParseRevokeReceipt, revoke + " extra=1", false, ReceiptMalformed, Receipt{}},
		{"revoke/bare prefix", ParseRevokeReceipt, "SSHGATE_REVOKED\n", false, ReceiptMalformed, Receipt{}},
		{"revoke/glued prefix", ParseRevokeReceipt, "SSHGATE_REVOKEDX dir=removed", false, ReceiptMalformed, Receipt{}},
		{"revoke/lines=0", ParseRevokeReceipt, "SSHGATE_REVOKED lines=0 dir=removed", false, ReceiptMalformed, Receipt{}},
		{"revoke/lines=03", ParseRevokeReceipt, "SSHGATE_REVOKED lines=03 dir=removed", false, ReceiptMalformed, Receipt{}},
		{"revoke/lines after dir", ParseRevokeReceipt, "SSHGATE_REVOKED dir=removed lines=3", false, ReceiptMalformed, Receipt{}},
		{"revoke/lines 10 digits", ParseRevokeReceipt, "SSHGATE_REVOKED lines=9999999999 dir=absent", false, ReceiptOK, Receipt{Lines: 9999999999, Dir: "absent"}},
		{"revoke/lines 11 digits", ParseRevokeReceipt, "SSHGATE_REVOKED lines=10000000000 dir=absent", false, ReceiptMalformed, Receipt{}},
		{"revoke/unknown dir", ParseRevokeReceipt, "SSHGATE_REVOKED dir=kept", false, ReceiptMalformed, Receipt{}},
		{"revoke/overflow", ParseRevokeReceipt, revoke + "\n", true, ReceiptMalformed, Receipt{}},
		{"revoke/overflow without prefix", ParseRevokeReceipt, "", true, ReceiptMalformed, Receipt{}},

		{"update/empty head", ParseUpdateReceipt, "", false, ReceiptMissing, Receipt{}},
		{"update/ok", ParseUpdateReceipt, update + "\n", false, ReceiptOK, updateOK},
		{"update/crlf", ParseUpdateReceipt, update + "\r\n", false, ReceiptOK, updateOK},
		{"update/trailing tokens", ParseUpdateReceipt, update + " tier=rw next_key=a.b\n", false, ReceiptOK, updateOK},
		{"update/uppercase trailing key", ParseUpdateReceipt, update + " Tier=rw", false, ReceiptMalformed, Receipt{}},
		{"update/trailing space", ParseUpdateReceipt, update + " ", false, ReceiptMalformed, Receipt{}},
		{"update/uppercase hex", ParseUpdateReceipt, strings.Replace(update, sampleHash, strings.ToUpper(sampleHash), 1), false, ReceiptMalformed, Receipt{}},
		{"update/63-character hex", ParseUpdateReceipt, strings.Replace(update, sampleHash, sampleHash[1:], 1), false, ReceiptMalformed, Receipt{}},
		{"update/65-character hex", ParseUpdateReceipt, strings.Replace(update, sampleHash, sampleHash+"0", 1), false, ReceiptMalformed, Receipt{}},
		{"update/size=01", ParseUpdateReceipt, strings.Replace(update, "size=42", "size=01", 1), false, ReceiptMalformed, Receipt{}},
		{"update/size=-1", ParseUpdateReceipt, strings.Replace(update, "size=42", "size=-1", 1), false, ReceiptMalformed, Receipt{}},
		{"update/size=0", ParseUpdateReceipt, strings.Replace(update, "size=42", "size=0", 1), false, ReceiptMalformed, Receipt{}},
		{"update/size past int64", ParseUpdateReceipt, strings.Replace(update, "size=42", "size=99999999999999999999", 1), false, ReceiptMalformed, Receipt{}},
		{"update/missing size", ParseUpdateReceipt, strings.Replace(update, " size=42", "", 1), false, ReceiptMalformed, Receipt{}},
		{"update/missing rev", ParseUpdateReceipt, strings.Replace(update, " rev=v0.1.4", "", 1), false, ReceiptMalformed, Receipt{}},
		{"update/empty rev", ParseUpdateReceipt, strings.Replace(update, "rev=v0.1.4", "rev=", 1), false, ReceiptMalformed, Receipt{}},
		{"update/64-character rev", ParseUpdateReceipt, strings.Replace(update, "v0.1.4", strings.Repeat("v", 64), 1), false, ReceiptOK, Receipt{SHA256: sampleHash, Size: 42, Rev: strings.Repeat("v", 64)}},
		{"update/65-character rev", ParseUpdateReceipt, strings.Replace(update, "v0.1.4", strings.Repeat("v", 65), 1), false, ReceiptMalformed, Receipt{}},
		{"update/rev outside the version charset", ParseUpdateReceipt, strings.Replace(update, "v0.1.4", "v0.1/4", 1), false, ReceiptMalformed, Receipt{}},
		{"update/fields reordered", ParseUpdateReceipt, "SSHGATE_UPDATED size=42 sha256=" + sampleHash + " rev=v0.1.4", false, ReceiptMalformed, Receipt{}},
		{"update/tab separator", ParseUpdateReceipt, strings.Replace(update, " size", "\tsize", 1), false, ReceiptMalformed, Receipt{}},
		{"update/prefix mid-line", ParseUpdateReceipt, "x" + update, false, ReceiptMalformed, Receipt{}},
		{"update/two receipt lines", ParseUpdateReceipt, update + "\n" + update + "\n", false, ReceiptMalformed, Receipt{}},
		{"update/overflow", ParseUpdateReceipt, update + "\n", true, ReceiptMalformed, Receipt{}},

		{"xfer/empty head", ParseXferReceipt, "", false, ReceiptMissing, Receipt{}},
		{"xfer/ok", ParseXferReceipt, xfer + "\n", false, ReceiptOK, Receipt{XferID: sampleXferID, Bytes: 42}},
		{"xfer/crlf", ParseXferReceipt, xfer + "\r\n", false, ReceiptOK, Receipt{XferID: sampleXferID, Bytes: 42}},
		{"xfer/bytes=0", ParseXferReceipt, strings.Replace(xfer, "bytes=42", "bytes=0", 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/bytes=042", ParseXferReceipt, strings.Replace(xfer, "bytes=42", "bytes=042", 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/bytes at the plaintext cap", ParseXferReceipt, strings.Replace(xfer, "bytes=42", "bytes=8388608", 1), false, ReceiptOK, Receipt{XferID: sampleXferID, Bytes: 8 << 20}},
		{"xfer/bytes past the plaintext cap", ParseXferReceipt, strings.Replace(xfer, "bytes=42", "bytes=8388609", 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/bytes past int64", ParseXferReceipt, strings.Replace(xfer, "bytes=42", "bytes=9999999999999999999", 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/invalid xfer ID", ParseXferReceipt, strings.Replace(xfer, sampleXferID, "bad.id", 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/65-character xfer ID", ParseXferReceipt, strings.Replace(xfer, sampleXferID, strings.Repeat("a", 65), 1), false, ReceiptMalformed, Receipt{}},
		{"xfer/extra token", ParseXferReceipt, xfer + " extra=1", false, ReceiptMalformed, Receipt{}},
		{"xfer/prefix mid-line", ParseXferReceipt, "> " + xfer, false, ReceiptMalformed, Receipt{}},
		{"xfer/two receipt lines", ParseXferReceipt, xfer + "\n" + xfer, false, ReceiptMalformed, Receipt{}},
		{"xfer/overflow", ParseXferReceipt, xfer + "\n", true, ReceiptMalformed, Receipt{}},

		{"keyset/empty head", ParseKeysetReceipt, "", false, ReceiptMissing, Receipt{}},
		{"keyset/ok", ParseKeysetReceipt, keysetLine + "\n", false, ReceiptOK, Receipt{Seq: 8, Digest: sampleHash}},
		{"keyset/the verb alone", ParseKeysetReceipt, "SSHGATE_KEYSET seq=8\n", false, ReceiptMissing, Receipt{}},
		{"keyset/seq=0", ParseKeysetReceipt, strings.Replace(keysetLine, "seq=8", "seq=0", 1), false, ReceiptMalformed, Receipt{}},
		{"keyset/seq=08", ParseKeysetReceipt, strings.Replace(keysetLine, "seq=8", "seq=08", 1), false, ReceiptMalformed, Receipt{}},
		{"keyset/17-digit seq", ParseKeysetReceipt, strings.Replace(keysetLine, "seq=8", "seq=10000000000000000", 1), false, ReceiptMalformed, Receipt{}},
		{"keyset/short digest", ParseKeysetReceipt, keysetLine[:len(keysetLine)-1], false, ReceiptMalformed, Receipt{}},
		{"keyset/extra token", ParseKeysetReceipt, keysetLine + " extra=1", false, ReceiptMalformed, Receipt{}},
		{"keyset/two receipt lines", ParseKeysetReceipt, keysetLine + "\n" + keysetLine, false, ReceiptMalformed, Receipt{}},
		{"keyset/overflow", ParseKeysetReceipt, keysetLine + "\n", true, ReceiptMalformed, Receipt{}},
	}
}

func TestReceiptsClassTable(t *testing.T) {
	for _, row := range receiptCases() {
		t.Run(row.name, func(t *testing.T) {
			got, receipt := row.parse([]byte(row.head), row.overflow)
			if got != row.class || receipt != row.want {
				t.Fatalf("%s %+v; want %s %+v", got, receipt, row.class, row.want)
			}
		})
	}
}

func FuzzReceipts(f *testing.F) {
	for _, seed := range []string{
		gate.FormatRevokeStdout(gate.RevokeResult{LinesRemoved: 3, GateDirRemoved: true}) + "\n",
		fmt.Sprintf(gateUpdateFormat, sampleHash, 42, "v0.1.4"),
		fmt.Sprintf(gateXferFormat, sampleXferID, 42),
		"SSHGATE_REVOKED\nSSHGATE_UPDATED SSHGATE_XFER_RECEIVED\r\n", "",
	} {
		f.Add([]byte(seed), false)
		f.Add([]byte(seed), true)
	}
	for _, row := range receiptCases() {
		f.Add([]byte(row.head), row.overflow)
	}
	f.Fuzz(func(t *testing.T, head []byte, overflow bool) {
		for verb, p := range receiptParsers {
			class, receipt := p.parse(head, overflow)
			if again, same := p.parse(head, overflow); again != class || same != receipt {
				t.Fatalf("%s: not deterministic", verb)
			}
			switch class {
			case ReceiptMissing:
				if overflow || bytes.Contains(head, []byte(p.prefix)) || receipt != (Receipt{}) {
					t.Fatalf("%s: missing with overflow, prefix or fields", verb)
				}
			case ReceiptMalformed:
				if receipt != (Receipt{}) {
					t.Fatalf("%s: malformed with fields", verb)
				}
			case ReceiptOK:
				if overflow {
					t.Fatalf("%s: ok on overflow", verb)
				}
				if line := soleReceiptLine(t, head, p.prefix); line != renderReceipt(verb, receipt, line) {
					t.Fatalf("%s: %q does not re-render from %+v", verb, line, receipt)
				}
			default:
				t.Fatalf("%s: class %q", verb, class)
			}
		}
	})
}

// soleReceiptLine is an independent statement of the line rule.
func soleReceiptLine(t *testing.T, head []byte, prefix string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(string(head), "\n") {
		if line = strings.TrimSuffix(line, "\r"); strings.HasPrefix(line, prefix) {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("ok with %d receipt lines", len(found))
	}
	return found[0]
}

var (
	trailingTokens = regexp.MustCompile(`^( [a-z_]+=[!-~]+)*$`)
	versionToken   = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`) // gatever's
)

// renderReceipt prints receipt as the gate would; for update it keeps the
// tolerated trailing tokens of line.
func renderReceipt(verb string, r Receipt, line string) string {
	switch verb {
	case "revoke":
		if r.Lines < 0 || r.Lines > 9999999999 || r.Dir != "removed" && r.Dir != "absent" {
			return ""
		}
		return gate.FormatRevokeStdout(gate.RevokeResult{LinesRemoved: int(r.Lines), GateDirRemoved: r.Dir == "removed"})
	case "update":
		base := strings.TrimSuffix(fmt.Sprintf(gateUpdateFormat, r.SHA256, r.Size, r.Rev), "\n")
		if r.Size < 1 || !approvalplan.ValidSHA256Hex(r.SHA256) || !versionToken.MatchString(r.Rev) || !strings.HasPrefix(line, base) || !trailingTokens.MatchString(line[len(base):]) {
			return ""
		}
		return line
	case "keyset":
		if r.Seq < 1 || !approvalplan.ValidSHA256Hex(r.Digest) {
			return ""
		}
		return strings.TrimSuffix(fmt.Sprintf(gateKeysetFormat, r.Seq, r.Digest), "\n")
	default:
		if r.Bytes < 1 || r.Bytes > 8<<20 || !xferwire.ValidXferID(r.XferID) {
			return ""
		}
		return strings.TrimSuffix(fmt.Sprintf(gateXferFormat, r.XferID, r.Bytes), "\n")
	}
}

func assertReceipt(t *testing.T, parse receiptParser, head string, class ReceiptClass, want Receipt) {
	t.Helper()
	if got, receipt := parse([]byte(head), false); got != class || receipt != want {
		t.Fatalf("%q: %s %+v; want %s %+v", head, got, receipt, class, want)
	}
}
