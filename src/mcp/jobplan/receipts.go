package jobplan

import (
	"bytes"
	"regexp"
	"strconv"

	"github.com/karthikeyan5/sshgate/src/xferwire"
)

// ReceiptClass is the result of checking one gate receipt (spec E29a).
type ReceiptClass string

const (
	ReceiptMissing   ReceiptClass = "missing"
	ReceiptMalformed ReceiptClass = "malformed"
	ReceiptOK        ReceiptClass = "ok"
)

// Receipt holds one confirmed gate receipt; only its verb's fields are set.
// It is memory-only: never journaled or reported.
type Receipt struct {
	Lines  int64  // revoke: authorized_keys lines removed (0 when lines= is absent)
	Dir    string // revoke: removed or absent
	SHA256 string // update
	Size   int64  // update
	Rev    string // update
	XferID string // transfer
	Bytes  int64  // transfer
	Seq    int64  // key set
	Digest string // key set
}

// Receipt prefixes; a receipt line begins with one.
const (
	revokePrefix = "SSHGATE_REVOKED"
	updatePrefix = "SSHGATE_UPDATED"
	xferPrefix   = "SSHGATE_XFER_RECEIVED"
	keysetPrefix = "SSHGATE_KEYSET_OK"
)

// The anchored grammars of q3-tool-port-design.md §1.4. rev= is bounded to
// the gate's version token (gatever: 1-64 of [A-Za-z0-9._+-]).
var (
	revokeGrammar = regexp.MustCompile(`^SSHGATE_REVOKED( lines=([1-9][0-9]{0,9}))? dir=(removed|absent)$`)
	updateGrammar = regexp.MustCompile(`^SSHGATE_UPDATED sha256=([0-9a-f]{64}) size=([1-9][0-9]{0,19}) rev=([A-Za-z0-9._+-]{1,64})( [a-z_]+=[!-~]+)*$`)
	xferGrammar   = regexp.MustCompile(`^SSHGATE_XFER_RECEIVED xfer=(\S+) bytes=([1-9][0-9]{0,18})$`)
	keysetGrammar = regexp.MustCompile(`^SSHGATE_KEYSET_OK seq=([1-9][0-9]{0,15}) digest=([0-9a-f]{64})$`)
)

// ParseRevokeReceipt checks the evidence head of an admin revoke's stdout.
func ParseRevokeReceipt(head []byte, overflow bool) (ReceiptClass, Receipt) {
	class, m := receiptLine(head, overflow, revokePrefix, revokeGrammar)
	if class != ReceiptOK {
		return class, Receipt{}
	}
	return ReceiptOK, Receipt{Lines: count(m[2]), Dir: m[3]}
}

// ParseUpdateReceipt checks the evidence head of an admin update's stdout.
func ParseUpdateReceipt(head []byte, overflow bool) (ReceiptClass, Receipt) {
	class, m := receiptLine(head, overflow, updatePrefix, updateGrammar)
	if class != ReceiptOK {
		return class, Receipt{}
	}
	r := Receipt{SHA256: m[1], Size: count(m[2]), Rev: m[3]}
	if r.Size == 0 {
		return ReceiptMalformed, Receipt{}
	}
	return ReceiptOK, r
}

// ParseXferReceipt checks the evidence head of a RECV leg's stdout.
func ParseXferReceipt(head []byte, overflow bool) (ReceiptClass, Receipt) {
	class, m := receiptLine(head, overflow, xferPrefix, xferGrammar)
	if class != ReceiptOK {
		return class, Receipt{}
	}
	r := Receipt{XferID: m[1], Bytes: count(m[2])}
	if r.Bytes == 0 || r.Bytes > maxTransferPlaintextBytes || !xferwire.ValidXferID(r.XferID) {
		return ReceiptMalformed, Receipt{}
	}
	return ReceiptOK, r
}

// ParseKeysetReceipt checks the evidence head of a key set update's stdout.
func ParseKeysetReceipt(head []byte, overflow bool) (ReceiptClass, Receipt) {
	class, m := receiptLine(head, overflow, keysetPrefix, keysetGrammar)
	if class != ReceiptOK {
		return class, Receipt{}
	}
	return ReceiptOK, Receipt{Seq: count(m[1]), Digest: m[2]}
}

// receiptLine applies the §1.4 rules: an overflowed head is malformed; a head
// without the prefix is missing; otherwise exactly one line (less one trailing
// \r) may begin with the prefix, and it must match the grammar.
func receiptLine(head []byte, overflow bool, prefix string, grammar *regexp.Regexp) (ReceiptClass, []string) {
	if overflow {
		return ReceiptMalformed, nil
	}
	if !bytes.Contains(head, []byte(prefix)) {
		return ReceiptMissing, nil
	}
	var receipt []byte
	lines := 0
	for _, line := range bytes.Split(head, []byte("\n")) {
		if line = bytes.TrimSuffix(line, []byte("\r")); bytes.HasPrefix(line, []byte(prefix)) {
			receipt, lines = line, lines+1
		}
	}
	if m := grammar.FindStringSubmatch(string(receipt)); lines == 1 && m != nil {
		return ReceiptOK, m
	}
	return ReceiptMalformed, nil
}

// count parses a grammar-checked decimal of at most 20 digits. It returns 0
// for an absent value and for one past int64, which no gate prints.
func count(digits string) int64 {
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0
	}
	return n
}
