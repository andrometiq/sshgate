package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// ErrProvisionBusy indicates that remote provisioning or transfer-key rotation
// is already in progress or left an unrecovered ~/.sshgate-provision.lock
// (CLI exit code 75, EX_TEMPFAIL).
var ErrProvisionBusy = errors.New("provisioning busy")

const (
	remoteProvisionBusyMsg  = "gate: provisioning in progress or incomplete"
	remoteOwnershipLostExit = 76
	remoteAuthDivergedExit  = 78
	maxDoctorJSONBytes      = 256 * 1024
)

// Test-only barrier hooks for deterministic concurrency & ownership schedule
// tests. Always nil in production (no env vars).
var (
	provisionBeforeAcquireHook  func(ctx context.Context, op string)
	provisionAfterAcquireHook   func(ctx context.Context, op, token string)
	provisionBeforeFinalizeHook func(ctx context.Context, op, token string)
	provisionAfterFinalizeHook  func(ctx context.Context, op, token string)
	provisionBeforeInsertHook   func(ctx context.Context, op, token string)
)

// posixHelpers defines small strictly-POSIX shell functions for SHA-256 and
// base64 encoding across Debian dash, Ubuntu dash, Alpine/BusyBox ash, and GNU.
const posixHelpers = `
sg_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    return 1
  fi
}
sg_b64() {
  if command -v base64 >/dev/null 2>&1; then
    base64 < "$1" | tr -d '\r\n'
  elif command -v openssl >/dev/null 2>&1; then
    openssl base64 -A < "$1"
  else
    return 1
  fi
}
`

// ---------------------------------------------------------------------
// Typed remote exit / confirmation helpers
// ---------------------------------------------------------------------

func remoteExitStatus(err error) (code int, stderr string, confirmed bool) {
	if err == nil {
		return 0, "", true
	}
	var re *RemoteExitError
	if errors.As(err, &re) {
		return re.Code, re.Stderr, true
	}
	return -1, "", false
}

// isConfirmedRemoteOutcome reports whether the remote command reached a
// confirmed terminal exit status (0 or *RemoteExitError) without context
// cancellation. Transport drops, timeouts, *ssh.ExitMissingError, and
// cancelled contexts all return false (uncertain).
func isConfirmedRemoteOutcome(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	_, _, confirmed := remoteExitStatus(err)
	return confirmed
}

// ---------------------------------------------------------------------
// Typed SSHGATE_VERSION probe
// ---------------------------------------------------------------------

type versionProbeKind int

const (
	versionProbeUncertain versionProbeKind = iota
	versionProbeLiveGate
	versionProbeBusy
	versionProbePlain
)

type versionProbeOutcome struct {
	kind   versionProbeKind
	rev    string
	tier   string // "ro", "rw", or "" (legacy gate)
	stderr string
	err    error
}

// probeGateVersionTyped runs the unsigned SSHGATE_VERSION probe and classifies
// the outcome without collapsing busy, cancellation, or transport uncertainty
// into a plain-shell fallback.
func probeGateVersionTyped(ctx context.Context, sess bootstrapSession) versionProbeOutcome {
	if ctx.Err() != nil {
		return versionProbeOutcome{kind: versionProbeUncertain, err: ctx.Err()}
	}
	stdout, stderr, err := sess.Run(ctx, "SSHGATE_VERSION")
	if ctx.Err() != nil {
		return versionProbeOutcome{kind: versionProbeUncertain, err: ctx.Err()}
	}
	errText := strings.TrimSpace(string(stderr))
	if err == nil {
		s := string(stdout)
		if strings.Contains(s, "SSHGATE_VERSION rev=") {
			return versionProbeOutcome{
				kind: versionProbeLiveGate,
				rev:  parseProbedRev(s),
				tier: parseProbedTier(s),
			}
		}
		// Exit 0 without the gate marker: treat non-empty unexpected output as
		// uncertain rather than guessing plain shell; empty stdout with exit 0
		// is only seen in minimal unit fakes modelling a plain shell.
		if strings.TrimSpace(s) == "" {
			return versionProbeOutcome{kind: versionProbePlain}
		}
		return versionProbeOutcome{
			kind:   versionProbeUncertain,
			stderr: errText,
			err:    fmt.Errorf("unexpected SSHGATE_VERSION reply: %q", strings.TrimSpace(s)),
		}
	}
	code, reStderr, confirmed := remoteExitStatus(err)
	if !confirmed {
		return versionProbeOutcome{kind: versionProbeUncertain, stderr: errText, err: err}
	}
	if reStderr != "" {
		errText = reStderr
	}
	if code == 75 && strings.Contains(errText, remoteProvisionBusyMsg) {
		return versionProbeOutcome{
			kind:   versionProbeBusy,
			stderr: errText,
			err:    err,
		}
	}
	// Confirmed non-zero, non-busy remote exit (e.g., exit 127 command not found
	// on a plain shell).
	return versionProbeOutcome{kind: versionProbePlain, stderr: errText}
}

func parseProbedRev(s string) string {
	for _, tok := range strings.Fields(s) {
		if strings.HasPrefix(tok, "rev=") {
			return strings.TrimPrefix(tok, "rev=")
		}
	}
	return ""
}

// isLiveGateRecovery reports whether the initial probe selects the nonmutating
// already-gated recovery path.
func isLiveGateRecovery(probe versionProbeOutcome) bool {
	return probe.kind == versionProbeLiveGate
}

// ---------------------------------------------------------------------
// Doctor report parsing and O1 / O2 admission contracts
// ---------------------------------------------------------------------

type provisionDoctorReport struct {
	V           *int      `json:"v"`
	Enforcement *string   `json:"enforcement"`
	Pinned      *bool     `json:"pinned"`
	Net         *bool     `json:"net"`
	Label       *string   `json:"label"`
	Unmet       *[]string `json:"unmet"`
	Reads       string    `json:"reads"`
	Features    struct {
		AppArmorUsernsClamp bool `json:"apparmor_userns_clamp"`
		Now                 struct {
			Route string `json:"route"`
		} `json:"now"`
		Precheck *struct {
			Route string `json:"route"`
		} `json:"precheck"`
	} `json:"features"`
	Rehearsal struct {
		Passed   bool     `json:"passed"`
		Skipped  string   `json:"skipped"`
		Failures []string `json:"failures"`
	} `json:"rehearsal"`
	Pin struct {
		State     string   `json:"state"`
		Error     string   `json:"error"`
		Net       string   `json:"net"`
		AcceptFS  []string `json:"accept_fs"`
		Requested bool     `json:"requested"`
		Result    string   `json:"result"`
		Refusal   string   `json:"refusal"`
	} `json:"pin"`
	Advice []string `json:"advice"`
}

func parseDoctorReport(raw []byte) (*provisionDoctorReport, error) {
	if len(raw) > maxDoctorJSONBytes {
		return nil, fmt.Errorf("doctor JSON output exceeds %d bytes", maxDoctorJSONBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("doctor produced empty JSON output")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var rep provisionDoctorReport
	if err := dec.Decode(&rep); err != nil {
		return nil, fmt.Errorf("parse doctor JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("doctor JSON output contains trailing data")
	}
	if rep.V == nil || *rep.V != 1 {
		return nil, errors.New("doctor JSON missing supported v=1")
	}
	if rep.Enforcement == nil || rep.Pinned == nil || rep.Net == nil || rep.Label == nil || rep.Unmet == nil {
		return nil, errors.New("doctor JSON missing required capability fields")
	}
	return &rep, nil
}

// doctorEmbeddedSnapshot reconstructs a Snapshot from doctor's embedded
// pre-pin capability fields (used ONLY for negative comparisons and mutation
// proofs; production MUST persist the final forced-session SSHGATE_JAIL probe).
func doctorEmbeddedSnapshot(rep *provisionDoctorReport, ts time.Time) *capability.Snapshot {
	if rep == nil || rep.Enforcement == nil || rep.Pinned == nil || rep.Net == nil || rep.Label == nil || rep.Unmet == nil {
		return nil
	}
	unmet := make([]string, len(*rep.Unmet))
	copy(unmet, *rep.Unmet)
	return (&capability.Snapshot{
		Enforcement:      *rep.Enforcement,
		Pinned:           *rep.Pinned,
		Net:              *rep.Net,
		Label:            *rep.Label,
		LabelClauseUnmet: unmet,
		ProbedAt:         ts.UTC().Format(time.RFC3339),
	}).Normalize()
}

type freshAdmissionKind int

const (
	freshAdmitNone freshAdmissionKind = iota
	freshAdmitPinned
	freshAdmitClassifierOnly
)

func classifierConsentGranted(acceptClassifierOnly bool) bool {
	return acceptClassifierOnly
}

func isGenuineAbsentDoctor(rep *provisionDoctorReport) bool {
	if rep == nil || rep.Enforcement == nil || rep.Pinned == nil {
		return false
	}
	if rep.Pin.State != "absent" || rep.Pin.Result != "refused" || rep.Rehearsal.Passed {
		return false
	}
	if *rep.Enforcement != capability.EnforcementClassifier || *rep.Pinned {
		return false
	}
	if !strings.HasPrefix(rep.Features.Now.Route, "jail:absent:") {
		return false
	}
	if rep.Features.Precheck == nil || !strings.HasPrefix(rep.Features.Precheck.Route, "jail:absent:") {
		return false
	}
	return true
}

// admitFreshDoctor is the single fresh-provisioning admission gate.
func admitFreshDoctor(exitCode int, rep *provisionDoctorReport, wantNet string, acceptClassifierOnly bool) (freshAdmissionKind, error) {
	return evaluateFreshDoctorAdmission(exitCode, rep, wantNet, acceptClassifierOnly)
}

// evaluateFreshDoctorAdmission implements the frozen O1 fresh-provisioning
// admission table for both tiers.
func evaluateFreshDoctorAdmission(exitCode int, rep *provisionDoctorReport, wantNet string, acceptClassifierOnly bool) (freshAdmissionKind, error) {
	if rep == nil {
		return freshAdmitNone, fmt.Errorf("gate doctor failed (exit %d) without a valid JSON report; refusing to finalize (classifier-only fallback does not apply)", exitCode)
	}
	if exitCode == 0 {
		if !rep.Rehearsal.Passed {
			return freshAdmitNone, errors.New("gate doctor exited 0 but rehearsal did not pass; refusing to finalize")
		}
		if rep.Pin.Result != "written" && rep.Pin.Result != "unchanged" {
			return freshAdmitNone, fmt.Errorf("gate doctor exited 0 with unexpected pin result %q; refusing to finalize", rep.Pin.Result)
		}
		return freshAdmitPinned, nil
	}
	if exitCode == 77 {
		if isGenuineAbsentDoctor(rep) {
			if !classifierConsentGranted(acceptClassifierOnly) {
				hint := ""
				if rep.Features.AppArmorUsernsClamp {
					hint = " (Ubuntu AppArmor userns restriction active — install the scoped /etc/apparmor.d/sshgate-gate profile to enable kernel pinning, or re-run with --accept-classifier-only)"
				} else {
					hint = " (re-run with --accept-classifier-only to accept classifier-only reads without a jail pin)"
				}
				return freshAdmitNone, fmt.Errorf("host lacks a usable kernel read jail (%s); refusing to finalize%s", rep.Features.Now.Route, hint)
			}
			return freshAdmitClassifierOnly, nil
		}
		reason := rep.Pin.Refusal
		if reason == "" {
			reason = rep.Rehearsal.Skipped
		}
		if reason == "" && len(rep.Rehearsal.Failures) > 0 {
			reason = strings.Join(rep.Rehearsal.Failures, "; ")
		}
		if reason == "" {
			reason = rep.Reads
		}
		advice := ""
		if len(rep.Advice) > 0 {
			advice = " (" + strings.Join(rep.Advice, "; ") + ")"
		}
		return freshAdmitNone, fmt.Errorf("gate doctor --pin --net=%s refused (exit 77, pin state=%s, enforcement=%s): %s%s — --accept-classifier-only applies only to genuine unpinned Absent hosts",
			wantNet, rep.Pin.State, *rep.Enforcement, reason, advice)
	}
	return freshAdmitNone, fmt.Errorf("gate doctor --pin --net=%s failed with exit %d (pin result=%q, refusal=%q)",
		wantNet, exitCode, rep.Pin.Result, rep.Pin.Refusal)
}

// validateFreshFinalCapability verifies that the post-pin forced-session
// SSHGATE_JAIL snapshot agrees with the fresh admission decision.
func validateFreshFinalCapability(admit freshAdmissionKind, wantNet string, snap *capability.Snapshot) error {
	if snap == nil {
		return errors.New("final forced-session SSHGATE_JAIL probe did not return a complete capability snapshot")
	}
	switch admit {
	case freshAdmitPinned:
		wantNetBool := wantNet == "allow"
		if snap.Enforcement != capability.EnforcementKernel || !snap.Pinned || snap.Net != wantNetBool {
			return fmt.Errorf("post-pin capability mismatch: expected kernel pinned net=%t, observed enforcement=%s pinned=%t net=%t",
				wantNetBool, snap.Enforcement, snap.Pinned, snap.Net)
		}
		return nil
	case freshAdmitClassifierOnly:
		if snap.Enforcement != capability.EnforcementClassifier || snap.Pinned {
			return fmt.Errorf("post-setup capability mismatch for classifier-only consent: observed enforcement=%s pinned=%t",
				snap.Enforcement, snap.Pinned)
		}
		return nil
	default:
		return errors.New("unexpected fresh admission state")
	}
}

// selectProvisionSnapshot chooses the observation persisted to servers.json.
// Production ALWAYS persists the final forced-session SSHGATE_JAIL snapshot,
// never doctor's embedded pre-pin observation.
func selectProvisionSnapshot(doctorSnap, finalCap *capability.Snapshot) *capability.Snapshot {
	_ = doctorSnap
	return finalCap
}

// evaluateRecoveryAdmission implements the frozen O2 already-gated recovery
// table (also reused by preservation repair after checking host tier via
// gate.pub).
func evaluateRecoveryAdmission(effectiveReadOnly, affirmativeTierRW bool, explicitNet string, acceptClassifierOnly bool, snap *capability.Snapshot) error {
	if snap == nil {
		if explicitNet != "" {
			return fmt.Errorf("cannot verify explicit --net=%s: host did not return a complete SSHGATE_JAIL capability observation", explicitNet)
		}
		if affirmativeTierRW && !effectiveReadOnly {
			return nil
		}
		return errors.New("cannot recover host: SSHGATE_JAIL capability observation is unsupported, missing, malformed, or incomplete (O2 recovery without confirmed capability requires an affirmative Tier-2 host)")
	}

	switch snap.Enforcement {
	case capability.EnforcementKernel:
		if snap.Pinned {
			if explicitNet != "" {
				wantAllow := explicitNet == "allow"
				if snap.Net != wantAllow {
					actual := "deny"
					if snap.Net {
						actual = "allow"
					}
					return fmt.Errorf("explicit --net=%s disagrees with host's existing pin (net=%s); recovery never repins — run `~/.sshgate-gate/gate doctor --pin --net=%s` on the host manually or omit --net",
						explicitNet, actual, explicitNet)
				}
			}
			return nil
		}
		// Unpinned kernel.
		if explicitNet != "" {
			return fmt.Errorf("cannot verify explicit --net=%s: host has no observed valid jail pin", explicitNet)
		}
		if len(snap.LabelClauseUnmet) > 0 {
			return fmt.Errorf("refusing recovery of unpinned host with unmet jail clauses (%s); pin the host manually with `gate doctor --pin`",
				strings.Join(snap.LabelClauseUnmet, ", "))
		}
		return nil

	case capability.EnforcementClassifier:
		if snap.Pinned {
			return errors.New("refusing recovery: inconsistent capability observation (classifier enforcement reported pinned=true)")
		}
		if explicitNet != "" {
			return fmt.Errorf("cannot verify explicit --net=%s on a classifier-only host (even with --accept-classifier-only); omit --net to recover classifier-only", explicitNet)
		}
		if !acceptClassifierOnly {
			return errors.New("host runs reads classifier-only (no usable kernel read jail); re-run with --accept-classifier-only to recover")
		}
		return nil

	case capability.EnforcementUnavailable:
		if explicitNet != "" {
			return fmt.Errorf("cannot verify explicit --net=%s while host read jail is unavailable (net=false does not prove a deny pin)", explicitNet)
		}
		if affirmativeTierRW && !effectiveReadOnly {
			return nil
		}
		return errors.New("refusing recovery: host read jail is unavailable (O2 unavailable recovery is permitted only for affirmative Tier-2 signed-repair hosts)")

	default:
		return fmt.Errorf("refusing recovery: unrecognized capability enforcement %q", snap.Enforcement)
	}
}

// ---------------------------------------------------------------------
// Account-wide remote ownership protocol & journal
// ---------------------------------------------------------------------

type remoteOwnership struct {
	token           string
	op              string // "fresh", "repair", "rotate"
	createdAt       string
	preAuthPresent  bool
	preAuthSHA      string // 64-hex or "absent"
	writtenAuthSHA  string // committed to owner.json BEFORE mv onto authorized_keys
	gateExisted     bool
	gateDevIno      string
	pinSHA          string // 64-hex or "absent"
	acquired        bool
	gateDirCreated  bool
	authKeysMutated bool
	released        bool
	uncertain       bool
}

type remoteOwnerJournal struct {
	Token          string `json:"token"`
	Op             string `json:"op"`
	CreatedAt      string `json:"created_at"`
	PreAuthSHA256  string `json:"pre_auth_sha256,omitempty"`
	WrittenAuthSHA string `json:"written_auth_sha256,omitempty"`
	GateExisted    bool   `json:"gate_existed"`
	GateDevIno     string `json:"gate_dev_ino,omitempty"`
	PinSHA256      string `json:"pin_sha256,omitempty"`
}

func (o *remoteOwnership) journalJSON() string {
	b, _ := json.Marshal(remoteOwnerJournal{
		Token:          o.token,
		Op:             o.op,
		CreatedAt:      o.createdAt,
		PreAuthSHA256:  o.preAuthSHA,
		WrittenAuthSHA: o.writtenAuthSHA,
		GateExisted:    o.gateExisted,
		GateDevIno:     o.gateDevIno,
		PinSHA256:      o.pinSHA,
	})
	return string(b)
}

var (
	devInoPattern    = regexp.MustCompile(`^[0-9]+:[0-9]+$`)
	hexTokenPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	octalModePattern = regexp.MustCompile(`^[0-7]{3,4}$`)
	stageFilePattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func validateOwnershipToken(token string) error {
	if !hexTokenPattern.MatchString(token) {
		return fmt.Errorf("invalid ownership token %q", token)
	}
	return nil
}

func validateDevIno(devIno string) error {
	if !devInoPattern.MatchString(devIno) {
		return fmt.Errorf("invalid remote dev:ino identity %q", devIno)
	}
	return nil
}

func validateSHA256Hex(sum string) error {
	if !sha256HexPattern.MatchString(sum) {
		return fmt.Errorf("invalid sha256 hex digest %q", sum)
	}
	return nil
}

func newOwnershipToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate ownership token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// acquireLockDirCmd returns the strictly exclusive POSIX mkdir command for
// acquiring ~/.sshgate-provision.lock (never mkdir -p).
func acquireLockDirCmd() string {
	return `mkdir -m 0700 "$L"`
}

// ownershipGuardShell emits the POSIX preamble enforced at every mutating
// operation boundary under remote ownership.
func ownershipGuardShell(token string) string {
	return fmt.Sprintf(`L="$HOME/.sshgate-provision.lock"
[ ! -L "$L" ] && [ -d "$L" ] || { echo "sshgate-provision: ownership lock missing or symlink" >&2; exit %d; }
[ "$(stat -c '%%u:%%a' "$L")" = "$(id -u):700" ] || { echo "sshgate-provision: ownership lock uid/mode invalid" >&2; exit %d; }
[ ! -L "$L/owner.json" ] && [ -f "$L/owner.json" ] || { echo "sshgate-provision: owner journal missing" >&2; exit %d; }
grep -Fq '"token":"%s"' "$L/owner.json" || { echo "sshgate-provision: ownership token mismatch" >&2; exit %d; }
`, remoteOwnershipLostExit, remoteOwnershipLostExit, remoteOwnershipLostExit, token, remoteOwnershipLostExit)
}

// cleanupOwnershipGuardShell emits the POSIX preamble enforced before every
// rollback or cleanup remote operation.
func cleanupOwnershipGuardShell(token string) string {
	return fmt.Sprintf(`L="$HOME/.sshgate-provision.lock"
[ ! -L "$L" ] && [ -d "$L" ] || { echo "sshgate-provision: cleanup refused (ownership lock missing or symlink)" >&2; exit %d; }
[ "$(stat -c '%%u:%%a' "$L")" = "$(id -u):700" ] || { echo "sshgate-provision: cleanup refused (ownership uid/mode invalid)" >&2; exit %d; }
[ ! -L "$L/owner.json" ] && [ -f "$L/owner.json" ] || { echo "sshgate-provision: cleanup refused (owner journal missing)" >&2; exit %d; }
grep -Fq '"token":"%s"' "$L/owner.json" || { echo "sshgate-provision: cleanup refused (token mismatch)" >&2; exit %d; }
`, remoteOwnershipLostExit, remoteOwnershipLostExit, remoteOwnershipLostExit, token, remoteOwnershipLostExit)
}

func conditionalRestoreCheckShell(writtenSHA string) string {
	return fmt.Sprintf(`[ -f "$AK" ] && [ ! -L "$AK" ] && [ "$(sg_sha256 "$AK")" = "%s" ] || { echo "sshgate-provision: authorized_keys diverged since attempt write; refusing overwrite" >&2; exit %d; }`, writtenSHA, remoteAuthDivergedExit)
}

func writeOwnerJournalShell(journal string) string {
	return fmt.Sprintf(`cat > "$L/owner.json.tmp" <<'SSHGATE_OWNER_EOF'
%s
SSHGATE_OWNER_EOF
chmod 600 "$L/owner.json.tmp"
mv "$L/owner.json.tmp" "$L/owner.json"
`, journal)
}

func acquireRemoteOwnership(ctx context.Context, sess bootstrapSession, op string) (*remoteOwnership, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	tok, err := newOwnershipToken()
	if err != nil {
		return nil, err
	}
	own := &remoteOwnership{
		token:     tok,
		op:        op,
		createdAt: time.Now().UTC().Format(time.RFC3339),
	}
	cmd := "set -eu\numask 077\nL=\"$HOME/.sshgate-provision.lock\"\n" +
		acquireLockDirCmd() + " || { echo \"sshgate-provision: lock exists\" >&2; exit 75; }\n" +
		fmt.Sprintf(`[ ! -L "$L" ] && [ -d "$L" ] && [ "$(stat -c '%%u:%%a' "$L")" = "$(id -u):700" ] || { echo "sshgate-provision: lock verification failed" >&2; exit %d; }`, remoteOwnershipLostExit) + "\n" +
		writeOwnerJournalShell(own.journalJSON())

	_, stderr, err := sess.Run(ctx, cmd)
	if err != nil {
		code, reStderr, _ := remoteExitStatus(err)
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
			return nil, fmt.Errorf("acquiring remote provisioning lock had uncertain outcome (%w); inspect ~/.sshgate-provision.lock on the host before retrying", err)
		}
		if code == 75 {
			return nil, fmt.Errorf("%w: provisioning busy or incomplete: ~/.sshgate-provision.lock already exists on the host (never steal an active lock; inspect ~/.sshgate-provision.lock/owner.json manually if a prior attempt crashed)", ErrProvisionBusy)
		}
		detail := strings.TrimSpace(string(stderr))
		if reStderr != "" {
			detail = reStderr
		}
		return nil, fmt.Errorf("acquire remote provisioning lock (exit %d): %s", code, detail)
	}
	own.acquired = true
	if provisionAfterAcquireHook != nil {
		provisionAfterAcquireHook(ctx, op, own.token)
	}
	return own, nil
}

// revalidatedRemoteState captures authoritative remote state read AFTER
// exclusive ownership acquisition.
type revalidatedRemoteState struct {
	authPresent   bool
	authSHA       string
	authBytes     []byte
	gateDirState  string // "absent", "ok", "unsafe"
	gateDirDevIno string
	gateBinState  string // "absent", "ok", "unsafe"
	gatePubState  string // "absent", "valid_rw", "unsafe"
	pinPresent    bool
	pinSHA        string
	pinMode       string
}

// validGatePubKeyBytes accepts what a gate loads as gate.pub: one raw or PEM
// key, or a key set document.
func validGatePubKeyBytes(data []byte) bool {
	if block, _ := pem.Decode(data); block != nil {
		return len(block.Bytes) == ed25519.PublicKeySize
	}
	if len(data) == ed25519.PublicKeySize {
		return true
	}
	_, _, err := keyset.Parse(data)
	return err == nil
}

// observePreLockPlainState captures a read-only pre-lock snapshot of
// authorized_keys / gate-dir presence on a plain bootstrap session. It is NEVER
// trusted as authority to stage or overwrite; revalidateAfterOwnership always
// re-reads authoritative state under ~/.sshgate-provision.lock.
func observePreLockPlainState(ctx context.Context, sess bootstrapSession) revalidatedRemoteState {
	if ctx.Err() != nil {
		return revalidatedRemoteState{gateDirState: "absent", authSHA: "absent"}
	}
	body := "set -eu\n" + posixHelpers + `
AK="$HOME/.ssh/authorized_keys"
if [ -f "$AK" ] && [ ! -L "$AK" ]; then
  echo "AUTH_STATE=present"
  echo "AUTH_SHA=$(sg_sha256 "$AK")"
  echo "AUTH_B64=$(sg_b64 "$AK")"
else
  echo "AUTH_STATE=absent"
fi
if [ -d "$HOME/.sshgate-gate" ] && [ ! -L "$HOME/.sshgate-gate" ]; then
  echo "GATE_DIR=present"
else
  echo "GATE_DIR=absent"
fi
`
	stdout, _, err := sess.Run(ctx, body)
	if err != nil {
		return revalidatedRemoteState{gateDirState: "absent", authSHA: "absent"}
	}
	kv := parseKeyValueLines(stdout)
	st := revalidatedRemoteState{gateDirState: "absent", authSHA: "absent"}
	if kv["GATE_DIR"] == "present" {
		st.gateDirState = "ok"
	}
	if kv["AUTH_STATE"] == "present" {
		if raw, derr := base64.StdEncoding.DecodeString(kv["AUTH_B64"]); derr == nil {
			st.authPresent = true
			st.authBytes = raw
			st.authSHA = kv["AUTH_SHA"]
		}
	}
	return st
}

func revalidateAfterOwnership(ctx context.Context, sess bootstrapSession, own *remoteOwnership, preLock revalidatedRemoteState) (revalidatedRemoteState, error) {
	_ = preLock
	return revalidateRemoteState(ctx, sess, own)
}

func revalidateRemoteState(ctx context.Context, sess bootstrapSession, own *remoteOwnership) (revalidatedRemoteState, error) {
	if ctx.Err() != nil {
		own.uncertain = true
		return revalidatedRemoteState{}, ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return revalidatedRemoteState{}, err
	}
	body := posixHelpers + `
umask 077
SELF_UID="$(id -u)"
echo "SELF_UID=$SELF_UID"
AK="$HOME/.ssh/authorized_keys"
if [ -L "$AK" ]; then
  echo "AUTH_STATE=unsafe"
elif [ -f "$AK" ]; then
  cp "$AK" "$L/authkeys.bak"
  chmod 600 "$L/authkeys.bak"
  echo "AUTH_STATE=present"
  echo "AUTH_SHA=$(sg_sha256 "$L/authkeys.bak")"
  echo "AUTH_B64=$(sg_b64 "$L/authkeys.bak")"
elif [ -e "$AK" ]; then
  echo "AUTH_STATE=unsafe"
else
  echo "AUTH_STATE=absent"
fi

G="$HOME/.sshgate-gate"
if [ -L "$G" ]; then
  echo "GATE_DIR=unsafe"
elif [ -d "$G" ]; then
  echo "GATE_DIR=present"
  echo "GATE_DIR_STAT=$(stat -c '%u %a %d:%i' "$G")"
elif [ -e "$G" ]; then
  echo "GATE_DIR=unsafe"
else
  echo "GATE_DIR=absent"
fi

GB="$G/gate"
if [ -L "$GB" ]; then
  echo "GATE_BIN=unsafe"
elif [ -f "$GB" ]; then
  echo "GATE_BIN=present"
  if [ -x "$GB" ]; then echo "GATE_BIN_EXEC=1"; else echo "GATE_BIN_EXEC=0"; fi
  echo "GATE_BIN_STAT=$(stat -c '%u %a' "$GB")"
elif [ -e "$GB" ]; then
  echo "GATE_BIN=unsafe"
else
  echo "GATE_BIN=absent"
fi

GP="$G/gate.pub"
if [ -L "$GP" ]; then
  echo "GATE_PUB=unsafe"
elif [ -f "$GP" ]; then
  echo "GATE_PUB=present"
  echo "GATE_PUB_STAT=$(stat -c '%u %a' "$GP")"
  echo "GATE_PUB_B64=$(sg_b64 "$GP")"
elif [ -e "$GP" ]; then
  echo "GATE_PUB=unsafe"
else
  echo "GATE_PUB=absent"
fi

PIN="$G/jail"
if [ -L "$PIN" ]; then
  echo "PIN_STATE=unsafe"
elif [ -f "$PIN" ]; then
  echo "PIN_STATE=present"
  echo "PIN_SHA=$(sg_sha256 "$PIN")"
  echo "PIN_MODE=$(stat -c '%a' "$PIN")"
elif [ -e "$PIN" ]; then
  echo "PIN_STATE=unsafe"
else
  echo "PIN_STATE=absent"
fi
`
	cmd := "set -eu\n" + ownershipGuardShell(own.token) + body
	stdout, _, err := sess.Run(ctx, cmd)
	if err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return revalidatedRemoteState{}, fmt.Errorf("revalidate remote state: %w", err)
	}
	kv := parseKeyValueLines(stdout)
	selfUID := kv["SELF_UID"]
	if selfUID == "" {
		return revalidatedRemoteState{}, errors.New("revalidate remote state: missing SELF_UID")
	}

	var st revalidatedRemoteState
	switch kv["AUTH_STATE"] {
	case "absent":
		st.authPresent = false
		st.authSHA = "absent"
	case "present":
		st.authPresent = true
		raw, err := base64.StdEncoding.DecodeString(kv["AUTH_B64"])
		if err != nil {
			return revalidatedRemoteState{}, fmt.Errorf("decode remote authorized_keys: %w", err)
		}
		st.authBytes = raw
		st.authSHA = kv["AUTH_SHA"]
		if st.authSHA == "" || st.authSHA != sha256HexBytes(raw) {
			return revalidatedRemoteState{}, errors.New("revalidate remote state: authorized_keys sha256 mismatch")
		}
	default:
		return revalidatedRemoteState{}, errors.New("remote ~/.ssh/authorized_keys is a symlink or non-regular file; refusing")
	}

	switch kv["GATE_DIR"] {
	case "absent":
		st.gateDirState = "absent"
	case "present":
		uid, mode, devIno, ok := parseStat3(kv["GATE_DIR_STAT"])
		if ok && uid == selfUID && mode&0o022 == 0 {
			st.gateDirState = "ok"
			st.gateDirDevIno = devIno
		} else {
			st.gateDirState = "unsafe"
		}
	default:
		st.gateDirState = "unsafe"
	}

	switch kv["GATE_BIN"] {
	case "absent":
		st.gateBinState = "absent"
	case "present":
		uid, mode, ok := parseStat2(kv["GATE_BIN_STAT"])
		if ok && uid == selfUID && mode&0o022 == 0 && kv["GATE_BIN_EXEC"] == "1" {
			st.gateBinState = "ok"
		} else {
			st.gateBinState = "unsafe"
		}
	default:
		st.gateBinState = "unsafe"
	}

	switch kv["GATE_PUB"] {
	case "absent":
		st.gatePubState = "absent"
	case "present":
		uid, mode, ok := parseStat2(kv["GATE_PUB_STAT"])
		raw, decErr := base64.StdEncoding.DecodeString(kv["GATE_PUB_B64"])
		if ok && uid == selfUID && mode&0o022 == 0 && decErr == nil && validGatePubKeyBytes(raw) {
			st.gatePubState = "valid_rw"
		} else {
			st.gatePubState = "unsafe"
		}
	default:
		st.gatePubState = "unsafe"
	}

	switch kv["PIN_STATE"] {
	case "present":
		st.pinPresent = true
		st.pinSHA = kv["PIN_SHA"]
		st.pinMode = kv["PIN_MODE"]
	case "absent":
		st.pinPresent = false
		st.pinSHA = "absent"
	default:
		st.pinPresent = false
		st.pinSHA = "unsafe"
	}

	// Update local + remote journal with pre-mutation baseline.
	own.preAuthPresent = st.authPresent
	own.preAuthSHA = st.authSHA
	own.gateExisted = st.gateDirState != "absent"
	own.gateDevIno = st.gateDirDevIno
	own.pinSHA = st.pinSHA

	if err := syncOwnerJournal(ctx, sess, own); err != nil {
		return revalidatedRemoteState{}, err
	}
	return st, nil
}

func syncOwnerJournal(ctx context.Context, sess bootstrapSession, own *remoteOwnership) error {
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	cmd := "set -eu\n" + ownershipGuardShell(own.token) + "umask 077\n" + writeOwnerJournalShell(own.journalJSON())
	if _, _, err := sess.Run(ctx, cmd); err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return fmt.Errorf("update remote ownership journal: %w", err)
	}
	return nil
}

func parseKeyValueLines(raw []byte) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if k, v, ok := strings.Cut(line, "="); ok {
			out[k] = v
		}
	}
	return out
}

func parseStat2(s string) (uid string, mode uint64, ok bool) {
	parts := strings.Fields(s)
	if len(parts) != 2 {
		return "", 0, false
	}
	m, err := strconv.ParseUint(parts[1], 8, 32)
	if err != nil {
		return "", 0, false
	}
	return parts[0], m, true
}

func parseStat3(s string) (uid string, mode uint64, devIno string, ok bool) {
	parts := strings.Fields(s)
	if len(parts) != 3 {
		return "", 0, "", false
	}
	m, err := strconv.ParseUint(parts[1], 8, 32)
	if err != nil {
		return "", 0, "", false
	}
	if !devInoPattern.MatchString(parts[2]) {
		return "", 0, "", false
	}
	return parts[0], m, parts[2], true
}

// ---------------------------------------------------------------------
// Owned staging, busy-guard proof, finalization, rollback, and release
// ---------------------------------------------------------------------

// uploadOwnedFile streams body into an attempt-private file inside
// ~/.sshgate-provision.lock ONLY after verifying lock directory identity,
// uid/0700 mode, and ownership token on the remote host under set -eu and
// umask 077.
func uploadOwnedFile(ctx context.Context, sess bootstrapSession, own *remoteOwnership, body []byte, stageFile, mode string) error {
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	if !stageFilePattern.MatchString(stageFile) || strings.Contains(stageFile, "..") {
		return fmt.Errorf("invalid stage file name %q", stageFile)
	}
	if !octalModePattern.MatchString(mode) {
		return fmt.Errorf("invalid file mode %q", mode)
	}
	cmd := "set -eu\numask 077\n" + ownershipGuardShell(own.token) +
		fmt.Sprintf("cat > \"$L/%s\"\nchmod %s \"$L/%s\"\n", stageFile, mode, stageFile)
	if _, _, err := sess.RunWithStdin(ctx, cmd, bytes.NewReader(body)); err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return err
	}
	return nil
}

func stageFreshGateOwned(ctx context.Context, sess bootstrapSession, own *remoteOwnership, gateBin, gatePubBytes []byte) error {
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	// Step 1: Exclusively create ~/.sshgate-gate (mode 0700) and record dev:ino.
	mkdirCmd := "set -eu\n" + ownershipGuardShell(own.token) + fmt.Sprintf(`umask 077
G="$HOME/.sshgate-gate"
mkdir -m 0700 "$G"
[ ! -L "$G" ] && [ -d "$G" ] && [ "$(stat -c '%%u:%%a' "$G")" = "$(id -u):700" ] || { echo "sshgate-provision: gate dir verification failed" >&2; exit %d; }
echo "GATE_DEVINO=$(stat -c '%%d:%%i' "$G")"
`, remoteOwnershipLostExit)
	stdout, _, err := sess.Run(ctx, mkdirCmd)
	if err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return fmt.Errorf("create ~/.sshgate-gate: %w", err)
	}
	devIno := parseKeyValueLines(stdout)["GATE_DEVINO"]
	if err := validateDevIno(devIno); err != nil {
		own.uncertain = true
		return fmt.Errorf("create ~/.sshgate-gate: %w", err)
	}
	own.gateDirCreated = true
	own.gateDevIno = devIno
	if err := syncOwnerJournal(ctx, sess, own); err != nil {
		return err
	}

	// Step 2: Stream gate binary into attempt-private staging path under
	// ownership guard, then atomically move into ~/.sshgate-gate/gate with
	// permissions already set.
	gateStageFile := fmt.Sprintf("gate.%s.stage", own.token)
	if err := uploadOwnedFile(ctx, sess, own, gateBin, gateStageFile, "755"); err != nil {
		return fmt.Errorf("upload gate binary: %w", err)
	}
	moveGateCmd := "set -eu\n" + ownershipGuardShell(own.token) + fmt.Sprintf(
		`G="$HOME/.sshgate-gate"
[ ! -L "$G" ] && [ -d "$G" ] && [ "$(stat -c '%%d:%%i' "$G")" = "%s" ] || { echo "sshgate-provision: gate dir identity changed" >&2; exit %d; }
chmod 755 "$L/%s"
mv "$L/%s" "$G/gate"
`, own.gateDevIno, remoteOwnershipLostExit, gateStageFile, gateStageFile)
	if _, _, err := sess.Run(ctx, moveGateCmd); err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return fmt.Errorf("install gate binary: %w", err)
	}

	// Step 3: Stream gate.pub (Tier-2 only) under ownership guard and move
	// atomically with final mode already set.
	if gatePubBytes != nil {
		pubStageFile := fmt.Sprintf("gatepub.%s.stage", own.token)
		if err := uploadOwnedFile(ctx, sess, own, gatePubBytes, pubStageFile, "644"); err != nil {
			return fmt.Errorf("upload gate.pub: %w", err)
		}
		movePubCmd := "set -eu\n" + ownershipGuardShell(own.token) + fmt.Sprintf(
			`G="$HOME/.sshgate-gate"
[ ! -L "$G" ] && [ -d "$G" ] && [ "$(stat -c '%%d:%%i' "$G")" = "%s" ] || { echo "sshgate-provision: gate dir identity changed" >&2; exit %d; }
chmod 644 "$L/%s"
mv "$L/%s" "$G/gate.pub"
`, own.gateDevIno, remoteOwnershipLostExit, pubStageFile, pubStageFile)
		if _, _, err := sess.Run(ctx, movePubCmd); err != nil {
			if !isConfirmedRemoteOutcome(ctx, err) {
				own.uncertain = true
			}
			return fmt.Errorf("install gate.pub: %w", err)
		}
	}
	return nil
}

// verifyGateBusyGuard invokes the canonical remote gate binary without args
// and with SSH_ORIGINAL_COMMAND=SSHGATE_VERSION while ~/.sshgate-provision.lock
// is held, proving the binary implements the exit-75 provisioning busy guard.
func verifyGateBusyGuard(ctx context.Context, sess bootstrapSession, own *remoteOwnership, contextLabel string) error {
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	cmd := "set -eu\n" + ownershipGuardShell(own.token) + `SSH_ORIGINAL_COMMAND=SSHGATE_VERSION "$HOME/.sshgate-gate/gate"`
	stdout, stderr, err := sess.Run(ctx, cmd)
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	code, reStderr, confirmed := remoteExitStatus(err)
	if !confirmed {
		own.uncertain = true
		return fmt.Errorf("%s busy-guard check uncertain: %w", contextLabel, err)
	}
	errText := strings.TrimSpace(string(stderr))
	if reStderr != "" {
		errText = reStderr
	}
	if code == 75 && len(bytes.TrimSpace(stdout)) == 0 && strings.Contains(errText, remoteProvisionBusyMsg) {
		return nil
	}
	return fmt.Errorf("%s gate binary lacks provisioning VERSION busy guard (exit=%d stdout=%q stderr=%q); refusing without finalizing — upgrade to a Phase-5 compatible gate binary",
		contextLabel, code, strings.TrimSpace(string(stdout)), errText)
}

// Distinct single-occurrence guard-support call sites for §7 P-M-PROVISION-GUARD-ADMIT.
func proveFreshGateBusyGuard(ctx context.Context, sess bootstrapSession, own *remoteOwnership) error {
	return verifyGateBusyGuard(ctx, sess, own, "fresh staged")
}

func proveRepairGateBusyGuard(ctx context.Context, sess bootstrapSession, own *remoteOwnership) error {
	return verifyGateBusyGuard(ctx, sess, own, "existing preservation-repair")
}

func proveRotationGateBusyGuard(ctx context.Context, sess bootstrapSession, own *remoteOwnership) error {
	return verifyGateBusyGuard(ctx, sess, own, "existing rotation")
}

func runDoctorPinOwned(ctx context.Context, sess bootstrapSession, own *remoteOwnership, wantNet string) (int, *provisionDoctorReport, error) {
	if ctx.Err() != nil {
		own.uncertain = true
		return -1, nil, ctx.Err()
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return -1, nil, err
	}
	if wantNet != "deny" && wantNet != "allow" {
		return -1, nil, fmt.Errorf("invalid --net policy %q", wantNet)
	}
	cmd := "set -eu\n" + ownershipGuardShell(own.token) + fmt.Sprintf(`"$HOME/.sshgate-gate/gate" doctor --pin --net=%s --json`, wantNet)
	stdout, _, err := sess.Run(ctx, cmd)
	if ctx.Err() != nil {
		own.uncertain = true
		return -1, nil, ctx.Err()
	}
	code, _, confirmed := remoteExitStatus(err)
	if !confirmed {
		own.uncertain = true
		return -1, nil, fmt.Errorf("gate doctor uncertain outcome (no pin status assumed; do not retry automatically): %w", err)
	}
	if code == remoteOwnershipLostExit {
		return code, nil, fmt.Errorf("gate doctor refused: remote provisioning ownership lost (exit %d)", code)
	}
	rep, parseErr := parseDoctorReport(stdout)
	if parseErr != nil {
		return code, nil, fmt.Errorf("gate doctor (exit %d): %w", code, parseErr)
	}
	return code, rep, nil
}

// finalizeAuthorizedKeysOwned writes the rewritten authorized_keys into an
// attempt-private staging file, commits written_auth_sha256 to owner.json
// BEFORE moving it onto ~/.ssh/authorized_keys, and asserts pre_auth_sha256
// has not drifted since revalidation.
func finalizeAuthorizedKeysOwned(ctx context.Context, sess bootstrapSession, own *remoteOwnership, rewritten []byte) error {
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}
	if provisionBeforeFinalizeHook != nil {
		provisionBeforeFinalizeHook(ctx, own.op, own.token)
	}
	if ctx.Err() != nil {
		own.uncertain = true
		return ctx.Err()
	}

	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	if own.preAuthPresent {
		if err := validateSHA256Hex(own.preAuthSHA); err != nil {
			return fmt.Errorf("finalize authorized_keys: %w", err)
		}
	}

	writtenSHA := sha256HexBytes(rewritten)
	stageFile := fmt.Sprintf("authkeys.%s.new", own.token)
	if err := uploadOwnedFile(ctx, sess, own, rewritten, stageFile, "600"); err != nil {
		return fmt.Errorf("upload staged authorized_keys: %w", err)
	}

	own.writtenAuthSHA = writtenSHA
	preCheck := `[ ! -e "$AK" ] && [ ! -L "$AK" ] || { echo "sshgate-provision: authorized_keys appeared concurrently" >&2; exit 78; }`
	if own.preAuthPresent {
		preCheck = fmt.Sprintf(`[ -f "$AK" ] && [ ! -L "$AK" ] && [ "$(sg_sha256 "$AK")" = "%s" ] || { echo "sshgate-provision: authorized_keys changed since revalidation" >&2; exit 78; }`, own.preAuthSHA)
	}
	cmd := "set -eu\n" + ownershipGuardShell(own.token) + posixHelpers + "umask 077\nAK=\"$HOME/.ssh/authorized_keys\"\n" +
		writeOwnerJournalShell(own.journalJSON()) +
		preCheck + "\n" +
		fmt.Sprintf(`mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
chmod 600 "$L/%s"
mv "$L/%s" "$AK"
`, stageFile, stageFile)

	if _, _, err := sess.Run(ctx, cmd); err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
			own.authKeysMutated = true
		}
		return fmt.Errorf("finalize authorized_keys: %w", err)
	}
	own.authKeysMutated = true
	if provisionAfterFinalizeHook != nil {
		provisionAfterFinalizeHook(ctx, own.op, own.token)
	}
	return nil
}

// canReleaseRemoteOwnership is the single completion barrier deciding whether
// ~/.sshgate-provision.lock may be removed.
func canReleaseRemoteOwnership(ctx context.Context, own *remoteOwnership, transactionResolved bool) bool {
	if own == nil || !own.acquired || own.released {
		return false
	}
	if ctx.Err() != nil || own.uncertain || !transactionResolved {
		return false
	}
	return true
}

func releaseRemoteOwnership(ctx context.Context, sess bootstrapSession, own *remoteOwnership, transactionResolved bool) error {
	if !canReleaseRemoteOwnership(ctx, own, transactionResolved) {
		return errors.New("ownership release withheld: transaction unresolved or uncertain")
	}
	if err := validateOwnershipToken(own.token); err != nil {
		return err
	}
	cmd := "set -eu\n" + cleanupOwnershipGuardShell(own.token) + `rm -rf "$L"`
	if _, _, err := sess.Run(ctx, cmd); err != nil {
		if !isConfirmedRemoteOutcome(ctx, err) {
			own.uncertain = true
		}
		return fmt.Errorf("release remote provisioning lock: %w", err)
	}
	own.released = true
	return nil
}

// shouldRollbackAfterInsert enforces §5 bullet 10: never roll back a committed
// registration or an uncertain post-rename outcome.
func shouldRollbackAfterInsert(out registry.InsertOutcome) bool {
	return !out.Committed && !out.Uncertain
}

type rollbackReport struct {
	authRestored bool
	authConflict bool
	gateRemoved  bool
	lockReleased bool
	err          error
}

// rollbackOwnedAttempt performs strictly ownership-checked, conditional
// rollback of ONLY state created by this attempt. On uncertain outcomes or
// cancelled contexts, it refuses rollback and preserves ~/.sshgate-provision.lock.
func rollbackOwnedAttempt(ctx context.Context, sess bootstrapSession, own *remoteOwnership) rollbackReport {
	var rep rollbackReport
	if own == nil || !own.acquired {
		return rep
	}
	if ctx.Err() != nil || own.uncertain {
		if canReleaseRemoteOwnership(ctx, own, false) {
			_ = releaseRemoteOwnership(ctx, sess, own, false)
		}
		rep.err = errors.New("rollback withheld due to uncertain or cancelled remote operation; ~/.sshgate-provision.lock left in place for manual inspection")
		return rep
	}

	var errs []string
	if err := validateOwnershipToken(own.token); err != nil {
		own.uncertain = true
		rep.err = err
		return rep
	}
	if own.authKeysMutated && own.writtenAuthSHA != "" {
		if err := validateSHA256Hex(own.writtenAuthSHA); err != nil {
			own.uncertain = true
			errs = append(errs, fmt.Sprintf("restore authorized_keys: %v", err))
		} else {
			restoreAction := `rm -f "$AK"`
			if own.preAuthPresent {
				restoreAction = "cp \"$L/authkeys.bak\" \"$L/authkeys.restore.tmp\"\nchmod 600 \"$L/authkeys.restore.tmp\"\nmv \"$L/authkeys.restore.tmp\" \"$AK\""
			}
			restoreCmd := "set -eu\n" + cleanupOwnershipGuardShell(own.token) + posixHelpers +
				"umask 077\nAK=\"$HOME/.ssh/authorized_keys\"\n" +
				conditionalRestoreCheckShell(own.writtenAuthSHA) + "\n" +
				restoreAction + "\n"
			if _, _, err := sess.Run(ctx, restoreCmd); err != nil {
				code, _, confirmed := remoteExitStatus(err)
				if !isConfirmedRemoteOutcome(ctx, err) {
					own.uncertain = true
				}
				if confirmed && code == remoteAuthDivergedExit {
					rep.authConflict = true
					own.uncertain = true
				}
				errs = append(errs, fmt.Sprintf("restore authorized_keys: %v", err))
			} else {
				rep.authRestored = true
			}
		}
	}

	// Only fresh attempts that exclusively created ~/.sshgate-gate may remove it,
	// only while dev:ino still matches, and NEVER after an auth conflict,
	// failed authorized_keys restore, or uncertain remote outcome (deleting
	// ~/.sshgate-gate while authorized_keys still points to it breaks the gate).
	if !own.uncertain && ctx.Err() == nil && !rep.authConflict && (!own.authKeysMutated || rep.authRestored) && !own.gateExisted && own.gateDirCreated && own.gateDevIno != "" {
		if err := validateDevIno(own.gateDevIno); err != nil {
			own.uncertain = true
			errs = append(errs, fmt.Sprintf("remove owned gate dir: %v", err))
		} else {
			rmGateCmd := "set -eu\n" + cleanupOwnershipGuardShell(own.token) + fmt.Sprintf(
				`G="$HOME/.sshgate-gate"
if [ -e "$G" ] || [ -L "$G" ]; then
  [ ! -L "$G" ] && [ -d "$G" ] && [ "$(stat -c '%%d:%%i' "$G")" = "%s" ] || { echo "sshgate-provision: gate dir identity changed; refusing removal" >&2; exit %d; }
  rm -rf "$G"
fi
`, own.gateDevIno, remoteOwnershipLostExit)
			if _, _, err := sess.Run(ctx, rmGateCmd); err != nil {
				if !isConfirmedRemoteOutcome(ctx, err) {
					own.uncertain = true
				}
				errs = append(errs, fmt.Sprintf("remove owned gate dir: %v", err))
			} else {
				rep.gateRemoved = true
			}
		}
	}

	if len(errs) == 0 && !own.uncertain {
		if err := releaseRemoteOwnership(ctx, sess, own, true); err != nil {
			errs = append(errs, err.Error())
		} else {
			rep.lockReleased = true
		}
	}
	if len(errs) > 0 {
		rep.err = errors.New(strings.Join(errs, "; "))
	}
	return rep
}

func formatOwnedFailure(cause error, own *remoteOwnership, rb rollbackReport, user, host string) error {
	if rb.authConflict {
		return fmt.Errorf(
			"provisioning failed (%w); ROLLBACK ALSO FAILED (%v) — %s:~/.ssh/authorized_keys changed since rewrite, so SSHGate refused to overwrite it; manually inspect %s:~/.ssh/authorized_keys and ~/.sshgate-provision.lock (an un-restricted key grants FULL SHELL) for %s@%s",
			cause, rb.err, host, host, user, host)
	}
	if own != nil && own.uncertain {
		return fmt.Errorf(
			"provisioning failed with uncertain remote state (%w); ROLLBACK WITHHELD and ~/.sshgate-provision.lock kept on %s@%s — inspect ~/.sshgate-provision.lock/owner.json and %s:~/.ssh/authorized_keys manually (an un-restricted PLAIN SSHGate key grants FULL SHELL)",
			cause, user, host, host)
	}
	if rb.err != nil {
		return fmt.Errorf(
			"provisioning failed (%w); ROLLBACK ALSO FAILED (%v) — manually inspect %s:~/.ssh/authorized_keys and ~/.sshgate-provision.lock; it may contain an un-restricted SSHGate key (FULL SHELL) for %s@%s",
			cause, rb.err, host, user, host)
	}
	if rb.authRestored {
		return fmt.Errorf(
			"provisioning failed (%w); the SSHGate key on %s@%s has been rolled back to the PLAIN line you pasted, which grants FULL SHELL — remove that line from %s:~/.ssh/authorized_keys now, or re-run `sshgate add` to complete the lockdown",
			cause, user, host, host)
	}
	return fmt.Errorf(
		"provisioning failed before authorized_keys lockdown (%w); any PLAIN line you pasted in %s:~/.ssh/authorized_keys still grants FULL SHELL — remove it or resolve the error before retrying",
		cause, host)
}

// ---------------------------------------------------------------------
// Forced-session verification (SSHGATE_OK + SSHGATE_JAIL)
// ---------------------------------------------------------------------

// verifyForcedSession redials using the now-gated SSHGate key, checks
// SSHGATE_OK liveness, and runs SSHGATE_JAIL to capture a fresh rich capability
// snapshot. If SSHGATE_JAIL fails or returns incomplete/malformed JSON,
// capSnap is nil and capErr describes why (callers decide per O1/O2 whether
// unknown capability is acceptable).
func verifyForcedSession(ctx context.Context, host string, port int, bootCfg *ssh.ClientConfig) (capSnap *capability.Snapshot, capErr error, err error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	dialCtx, cancel := context.WithTimeout(ctx, bootstrapDialTimeout)
	defer cancel()
	cfgCopy := *bootCfg
	sess, _, derr := newBootstrapSession(dialCtx, host, port, &cfgCopy)
	if derr != nil {
		return nil, nil, fmt.Errorf("verify re-dial %s:%d: %w", host, port, derr)
	}
	defer sess.Close()

	stdout, stderr, rerr := sess.Run(ctx, "")
	if rerr != nil {
		return nil, nil, fmt.Errorf("verify probe failed: %w (stderr: %s)", rerr, strings.TrimSpace(string(stderr)))
	}
	if !strings.Contains(string(stdout), "SSHGATE_OK") {
		return nil, nil, fmt.Errorf("verify probe did not return SSHGATE_OK (got %q)", strings.TrimSpace(string(stdout)))
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}

	jailOut, jailErrBytes, jerr := sess.Run(ctx, "SSHGATE_JAIL")
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if jerr != nil {
		return nil, fmt.Errorf("SSHGATE_JAIL failed: %w (stderr: %s)", jerr, strings.TrimSpace(string(jailErrBytes))), nil
	}
	snap, perr := capability.ParseSnapshot(jailOut, time.Now().UTC())
	if perr != nil {
		return nil, fmt.Errorf("SSHGATE_JAIL parse: %w", perr), nil
	}
	return snap, nil, nil
}
