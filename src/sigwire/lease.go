package sigwire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	leasePrefix = "SSHGATE_LEASE:"
	// MaxLeaseLife is the longest time from iat to exp that the gate accepts.
	MaxLeaseLife = 15 * time.Minute
	maxLeaseSkew = 5 * time.Minute // how far iat may be ahead of the gate's clock
	maxLeaseBy   = 128             // the longest machine name that --add-client takes

	// HostKeysCommand prints the host keys for which the gate accepts a
	// signature. It needs no lease: enrolment sends it before the first one.
	HostKeysCommand = "grep -h . /etc/ssh/ssh_host_*.pub"
)

// Lease lets the holder of Pub's private key run reads as User on the server
// with the host key fingerprint Host, until Exp. Times are Unix seconds.
type Lease struct {
	V        int               `json:"v"`
	Host     string            `json:"host"`
	User     string            `json:"user"`
	By       string            `json:"by"` // the machine it was given to, for the audit log
	Pub      ed25519.PublicKey `json:"pub"`
	IssuedAt int64             `json:"iat"`
	Exp      int64             `json:"exp"`
	Cut      int64             `json:"cut,omitempty"` // when the signer last revoked a machine
}

func (l Lease) valid() bool {
	return l.V == 1 && l.Host != "" && ValidUser(l.User) && l.By != "" && len(l.By) <= maxLeaseBy && len(l.Pub) == ed25519.PublicKeySize &&
		l.Cut >= 0 && l.IssuedAt > l.Cut && l.Exp > l.IssuedAt && l.Exp-l.IssuedAt <= int64(MaxLeaseLife/time.Second)
}

// IssueLease signs l with the signer's lease key and returns what the signer
// hands out. It sets V, and refuses a lease that no gate would accept.
func IssueLease(key ed25519.PrivateKey, l Lease) (string, error) {
	l.V = 1
	payload, err := json.Marshal(l)
	if err != nil || !l.valid() {
		return "", errors.New("read lease: a field is missing or out of range")
	}
	signature := ed25519.Sign(key, domainSigningBytes(ContextLease, payload))
	return sigEncoding.EncodeToString(payload) + "." + sigEncoding.EncodeToString(signature), nil
}

// BindLease returns the line to send for command: lease, as IssueLease made it,
// signed for this one command with the holder's private key.
func BindLease(lease string, holder ed25519.PrivateKey, command string) (string, error) {
	encoded, signature, _ := strings.Cut(lease, ".")
	payload, err := sigEncoding.DecodeString(encoded)
	made, sigErr := sigEncoding.DecodeString(signature)
	// The decoder skips line breaks.
	if err != nil || sigErr != nil || len(payload) == 0 || len(made) != ed25519.SignatureSize || strings.ContainsAny(lease, "\r\n") {
		return "", errors.New("the signer's answer is not a read lease")
	}
	use := ed25519.Sign(holder, leaseUseBytes(payload, command))
	return leasePrefix + lease + "." + sigEncoding.EncodeToString(use) + " " + command, nil
}

// leaseUseBytes is what the holder signs. The payload's length is in front.
func leaseUseBytes(payload []byte, command string) []byte {
	return append(domainSigningBytes(ContextLeaseUse, payload), command...)
}

// CutLease splits a received line into its lease and the command after it. A
// line without both comes back whole: an empty command would answer SSHGATE_OK.
func CutLease(line string) (lease, command string) {
	if rest, ok := strings.CutPrefix(line, leasePrefix); ok {
		if lease, command, _ = strings.Cut(rest, " "); lease != "" && command != "" {
			return lease, command
		}
	}
	return "", line
}

// VerifyLease checks what CutLease returned against the server's lease keys, host
// key fingerprints, account and clock. The error is the gate's text. The caller
// must still refuse IssuedAt <= the latest Cut it has seen (GateDenyLeaseCut).
func VerifyLease(lease, command string, keys []ed25519.PublicKey, hosts []string, account string, now time.Time) (Lease, error) {
	if lease == "" {
		return Lease{}, errors.New(GateDenyLeaseMissing)
	}
	var parts [3][]byte
	fields := strings.Split(lease, ".")
	for i, field := range fields {
		decoded, err := sigEncoding.DecodeString(field)
		if err != nil || len(fields) != len(parts) {
			return Lease{}, errors.New(GateDenyLeaseInvalid)
		}
		parts[i] = decoded
	}
	payload, signature, use := parts[0], parts[1], parts[2]
	signed := domainSigningBytes(ContextLease, payload)
	if !slices.ContainsFunc(keys, func(key ed25519.PublicKey) bool {
		return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, signed, signature)
	}) {
		return Lease{}, errors.New(GateDenyLeaseKey)
	}
	var l Lease
	err := json.Unmarshal(payload, &l)
	// The same bytes again: no unknown or repeated field, nothing behind it.
	if again, _ := json.Marshal(l); err != nil || !bytes.Equal(again, payload) || !l.valid() {
		return Lease{}, errors.New(GateDenyLeaseInvalid)
	}
	seconds := now.Unix()
	switch {
	case !ed25519.Verify(l.Pub, leaseUseBytes(payload, command), use):
		return Lease{}, errors.New(GateDenyLeaseUse)
	case !slices.Contains(hosts, l.Host):
		return Lease{}, errors.New(GateDenyLeaseHost)
	case l.User != account:
		return Lease{}, errors.New(GateDenyLeaseAccount)
	case seconds < l.IssuedAt-int64(maxLeaseSkew/time.Second), seconds >= l.Exp:
		utc := func(at int64) string { return time.Unix(at, 0).UTC().Format(time.DateTime) }
		return Lease{}, fmt.Errorf(gateDenyLeaseClock, utc(l.IssuedAt), utc(l.Exp), utc(seconds))
	}
	return l, nil
}

// NeedsLease reports whether a server with the lease on wants one for line, the
// whole line without its lease. Lines with their own signature and the constant
// questions about the gate need none. Gate and client both ask it.
func NeedsLease(line string) bool {
	switch line {
	case "", "SSHGATE_VERSION", "SSHGATE_JAIL", "SSHGATE_KEYSET_STATUS", HostKeysCommand:
		return false
	}
	return !IsSigned(line) && !strings.HasPrefix(line, "SSHGATE_KEYSET ")
}
