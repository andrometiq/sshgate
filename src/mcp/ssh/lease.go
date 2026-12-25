package ssh

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
	"golang.org/x/crypto/ssh"
)

const (
	leaseRenewAfter = time.Minute
	leaseWait       = 3 * time.Second // for the signer

	// NoReadLease starts the Detail of the PhasedError for a read that did not run,
	// because the signer gave no lease for it or the gate refused the lease.
	NoReadLease = "no read lease: "
	// ReadLeaseAdvice ends every text for an agent about a read without a lease.
	ReadLeaseAdvice = "Tell the user. Do not try to get around it, and do not turn the lease off."
)

var errLeaseCanceled = &PhasedError{"failed_not_started", "lease", "context canceled"}

// statusWait is how long a read waits for the gate's answer. Tests replace it.
var statusWait = 30 * time.Second

// leaseClock measures the age of a lease. Tests replace it.
var leaseClock = elapsed.Real()

// leaseAccount has the address too: two servers can have the same host key, and
// a gate that wants no lease must not get one.
type leaseAccount struct{ addr, account, hostKey string }

// accountLease is what a Client knows about the reads of one account.
type accountLease struct {
	refused atomic.Bool   // the gate refused a line, so ask it again; set at any time
	turn    chan struct{} // the read that has its value in here may use the rest
	leaseState
	noAnswer   error         // of the signer, when there was no lease to go on with
	noAnswerAt time.Duration // on leaseClock
	silentAt   time.Duration // on leaseClock: when the gate last left its question open
}

type leaseState struct {
	asked, wanted bool // whether the gate said if it wants leases, and its answer
	lease         string
	holder        ed25519.PrivateKey
	renew, ends   time.Duration // on leaseClock
}

// leased returns the line to send for cmd: cmd itself, or cmd behind a lease if
// the gate at the other end of conn wants one. After an error nothing may be sent.
// The accountLease is nil for a line that never needs a lease.
func (c *Client) leased(ctx context.Context, conn *ssh.Client, server leaseAccount, cmd string) (string, *accountLease, error) {
	if c.Lease == nil || !sigwire.NeedsLease(cmd) {
		return cmd, nil, nil
	}
	known, _ := c.leases.LoadOrStore(server, &accountLease{turn: make(chan struct{}, 1)})
	a := known.(*accountLease)
	came := leaseClock.Elapsed()
	select {
	case a.turn <- struct{}{}:
		defer func() { <-a.turn }()
	case <-ctx.Done():
		return "", a, errLeaseCanceled
	}
	if a.refused.Swap(false) {
		a.leaseState = leaseState{}
	}
	if a.noAnswer != nil && a.noAnswerAt > came {
		return "", a, a.noAnswer // to the read before, while this one waited
	}
	if !a.asked && a.silentAt <= came { // else the gate left the read before without an answer
		a.ask(conn)
	}
	if !a.wanted {
		return cmd, a, nil // also without an answer: the gate decides
	}
	if asked := leaseClock.Elapsed(); asked >= min(a.renew, a.ends) {
		waiting, cancel := context.WithTimeout(ctx, leaseWait)
		defer cancel()
		pub, holder, _ := ed25519.GenerateKey(nil) // crypto/rand never fails
		answer, err := c.Lease(waiting, server.account, server.hostKey, hex.EncodeToString(pub))
		switch now := leaseClock.Elapsed(); {
		case err == nil:
			a.noAnswer = nil
			a.lease, a.holder, a.renew, a.ends = answer.Lease, holder, asked+leaseRenewAfter, asked+sigwire.MaxLeaseLife
		case ctx.Err() != nil: // the caller's own end says nothing about the signer
			return "", a, errLeaseCanceled
		case now < a.ends && leaseRefusal(err) == "":
			a.renew = now + leaseRenewAfter
		default:
			a.leaseState = leaseState{}
			if leaseRefusal(err) == "" {
				a.noAnswer, a.noAnswerAt = LeaseError(err), now
			}
			return "", a, LeaseError(err)
		}
	}
	line, err := sigwire.BindLease(a.lease, a.holder, cmd)
	if err != nil {
		return "", a, LeaseError(err)
	}
	return line, a, nil
}

// ask asks the gate over conn, which must still be good for the read afterwards.
func (a *accountLease) ask(conn *ssh.Client) {
	type answer struct{ wanted, answered bool }
	came := make(chan answer, 1)
	go func() {
		wanted, answered := wantsLease(conn)
		came <- answer{wanted, answered}
	}()
	select {
	case got := <-came:
		a.wanted, a.asked = got.wanted, got.answered
	case <-time.After(statusWait):
		a.silentAt = leaseClock.Elapsed()
	}
}

// wantsLease asks the gate over conn. A gate from before the lease refuses the
// question or leaves the lease out of its answer.
func wantsLease(conn *ssh.Client) (wanted, answered bool) {
	sess, err := conn.NewSession()
	if err != nil {
		return false, false
	}
	defer sess.Close()
	stdout := &output{limit: 64 << 10}
	sess.Stdout = stdout
	err = sess.Run(keyset.StatusVerb)
	// sshd frees the session a moment after its end, and with "MaxSessions 1" it
	// refuses the read's own until then. A round trip is enough.
	_, _, _ = conn.SendRequest("keepalive@openssh.com", true, nil)
	var status struct {
		Lease struct{ State string }
	}
	_ = json.Unmarshal(stdout.Bytes(), &status)
	var exit *ssh.ExitError
	return status.Lease.State == "on", err == nil || errors.As(err, &exit)
}

// refusal is the error for a read that the gate refused for its lease, or nil.
// After any refusal the next read asks gate and signer again: a gate from before
// the lease, put back meanwhile, refuses the prefix with another text. A signed
// line may have run whatever it prints, so it has no accountLease and no such error.
func (a *accountLease) refusal(exit int, stderr []byte) error {
	if a == nil || exit != 77 || !bytes.Contains(stderr, []byte("gate: ")) {
		return nil
	}
	a.refused.Store(true)
	if !bytes.Contains(stderr, []byte("gate: "+sigwire.GateDenyLease)) {
		return nil
	}
	return noLease("the gate refused the read; its line in stderr says why.")
}

// leaseRefusal says why the signer gives no lease, or "" if err leaves that open.
func leaseRefusal(err error) string {
	refusal := &approvalwire.WireError{Code: approvalplan.CodeBusy} // as good as no answer
	errors.As(err, &refusal)
	name, _ := approvalplan.ParseRefusal(refusal.Message)
	switch {
	case errors.Is(err, sign.ErrSignerPermission):
		return "this login may not use the signer's socket: the user must add it to the group sshgatesigner."
	case errors.Is(err, approvalwire.ErrSignerIncompatible):
		return "the signer is too old to give one and must be updated."
	case refusal.Code.Retryable():
		return ""
	case refusal.Code == approvalplan.CodeNotFound:
		return "the signer no longer accepts this machine."
	case name == approvalplan.RefusalReadsStopped:
		return "the user stopped reads at the signer."
	case name == approvalplan.RefusalNotEnrolled:
		return "this server is not on the signer's list: ask the user to run `sshgate servers enroll` with its name."
	}
	return "the signer refused to give one; its log says why."
}

// LeaseError is the PhasedError for a read that is not sent, because the request
// for its lease ended with err. Its texts are fixed: they become annotations.
func LeaseError(err error) error {
	return noLease(cmp.Or(leaseRefusal(err), "the signer does not answer. Writes are off too."))
}

func noLease(cause string) error {
	return &PhasedError{"failed_not_started", "lease", NoReadLease + cause + " " + ReadLeaseAdvice}
}

// trust is TOFU, and stores the fingerprint of the host key that it was shown.
func (c *Client) trust(shown *atomic.Pointer[string]) ssh.HostKeyCallback {
	tofu := TOFU(c.KnownHostsPath)
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		hostKey := Fingerprint(HostKey(key))
		shown.Store(&hostKey)
		return tofu(hostname, remote, key)
	}
}
