package hosted

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// auth.go is Phase D: the human-plane AUTH MECHANISM. It provides the
// primitives — TOTP enroll/verify, WebAuthn registration + assertion,
// and opaque server-side sessions — that the Phase-E human-plane routes
// (/auth/*, /ui/*) sit on top of.
//
// MECHANISM, NOT POLICY. This file owns no product decision. It does
// not decide who may enroll, whether TOTP or a passkey is required,
// whether a step-up is needed per-approval or per-session, or how long
// a session lives by default — those are the caller's (the product
// layer's) to set. What lives here are the verbs: enroll a secret, verify
// a code, register a credential, assert a credential, issue a session,
// validate it, revoke it, and the re-auth (step-up) primitive the
// approve route CAN call. The enforcement decision of when to demand a
// step-up is deliberately left to the route wiring + its configuration,
// never hardcoded here.
//
// RP-ID / origin is CONFIG. Passkeys are origin-bound: a credential
// registered for rp-id "signer.example.com" only asserts against that
// origin. The hostname is a deploy decision, so AuthConfig takes
// it as a parameter; AuthManager refuses to construct without it (an
// empty RP would silently accept any origin, which the WebAuthn lib
// itself rejects — we surface that as a construction error, not a
// runtime 500).

// AuthConfig carries the deploy-time, origin-bound configuration the
// auth mechanism needs. Every field is a deploy decision the caller
// supplies; none is defaulted to a product policy here.
type AuthConfig struct {
	// RPID is the WebAuthn Relying Party ID: the effective domain the
	// passkeys are bound to (e.g. "signer.example.com"), WITHOUT scheme
	// or port. Required — a passkey deployment has exactly one RP-ID and
	// it is a deploy decision.
	RPID string

	// RPDisplayName is the human-facing name shown in the authenticator
	// prompt (e.g. "SSHGate Signer"). Required only in that the WebAuthn
	// lib wants a non-empty display name; it is cosmetic.
	RPDisplayName string

	// RPOrigins is the set of fully-qualified origins permitted to drive
	// a ceremony (e.g. "https://signer.example.com"). Required and
	// origin-bound: an assertion whose origin is not in this set is
	// rejected by the WebAuthn lib. The caller lists every origin the UI
	// is actually served from.
	RPOrigins []string

	// SessionTTL is how long an issued session is valid. It is a knob,
	// NOT a product default: NewAuthManager requires a positive value so
	// the caller makes the lifetime an explicit choice rather than
	// inheriting a silent constant. (The route layer decides the value;
	// the mechanism only refuses a non-positive one.)
	SessionTTL time.Duration

	// TOTPIssuer is the issuer label embedded in the otpauth:// URI
	// (shown in the authenticator app as the account's service name).
	// Defaults to RPDisplayName when empty — purely cosmetic, no
	// security or policy weight.
	TOTPIssuer string

	// ChallengeTTL bounds how long a begin-ceremony challenge lives in
	// the in-memory store before it is swept. WebAuthn challenges are
	// single-use and short-lived; the lib also stamps SessionData.Expires.
	// Defaults to 5 minutes when zero.
	ChallengeTTL time.Duration
}

// AuthManager is the human-plane auth mechanism. It is safe for
// concurrent use: the store is concurrency-safe, the *webauthn.WebAuthn
// handle is read-only after construction, and the in-memory challenge
// store has its own mutex.
//
// It holds NO product policy. Routes call its verbs and apply their own
// (configurable) policy on top.
type AuthManager struct {
	store store.Store
	wa    *webauthn.WebAuthn
	cfg   AuthConfig

	// challenges holds in-flight WebAuthn ceremony state (the SessionData
	// the lib hands back from a Begin* call) keyed by an opaque handle we
	// mint and hand to the client. The client returns the handle with the
	// Finish* call so we can pair the response with the right challenge.
	// Short-lived and single-use: a successful or expired Finish removes
	// the entry.
	challenges *challengeStore

	// now is the clock, overridable in tests. Production uses time.Now.
	now func() time.Time

	// randRead is the entropy source for session/challenge IDs,
	// overridable in tests; production uses crypto/rand.
	randRead func([]byte) (int, error)

	// credMu serializes assertion validation and monotonic SignCount updates
	// so concurrent assertions cannot regress a stored counter.
	credMu sync.Mutex
}

// allowsOrigin reports whether origin exactly matches one of the configured
// WebAuthn relying-party origins. Human-plane cookie-authenticated mutations
// use the same allow-list as a CSRF boundary, so passkey and session trust
// cannot drift apart.
func (m *AuthManager) allowsOrigin(origin string) bool {
	for _, allowed := range m.cfg.RPOrigins {
		if origin == allowed {
			return true
		}
	}
	return false
}

// NewAuthManager builds an AuthManager. It refuses every misconfiguration
// that would weaken the mechanism: a nil store, an empty RP-ID/origin
// (origin-bound passkeys need both), or a non-positive session TTL (so
// the caller cannot accidentally issue immortal or already-expired
// sessions). RP config validity is enforced by the WebAuthn lib's own
// validator, surfaced here as a construction error.
func NewAuthManager(st store.Store, cfg AuthConfig) (*AuthManager, error) {
	if st == nil {
		return nil, errors.New("hosted: NewAuthManager: nil Store")
	}
	if cfg.RPID == "" {
		return nil, errors.New("hosted: NewAuthManager: RPID is required (passkeys are origin-bound; it is a deploy decision)")
	}
	if len(cfg.RPOrigins) == 0 {
		return nil, errors.New("hosted: NewAuthManager: at least one RPOrigin is required")
	}
	seenOrigins := make(map[string]struct{}, len(cfg.RPOrigins))
	for _, origin := range cfg.RPOrigins {
		if err := validateRPOrigin(origin); err != nil {
			return nil, fmt.Errorf("hosted: NewAuthManager: invalid RPOrigin %q: %w", origin, err)
		}
		if _, duplicate := seenOrigins[origin]; duplicate {
			return nil, fmt.Errorf("hosted: NewAuthManager: duplicate RPOrigin %q", origin)
		}
		seenOrigins[origin] = struct{}{}
	}
	if cfg.SessionTTL <= 0 {
		return nil, errors.New("hosted: NewAuthManager: SessionTTL must be > 0 (the lifetime is the caller's choice, not a baked default)")
	}
	display := cfg.RPDisplayName
	if display == "" {
		display = cfg.RPID
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: display,
		RPOrigins:     cfg.RPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("hosted: NewAuthManager: webauthn config: %w", err)
	}
	if cfg.TOTPIssuer == "" {
		cfg.TOTPIssuer = display
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = 5 * time.Minute
	}
	return &AuthManager{
		store:      st,
		wa:         wa,
		cfg:        cfg,
		challenges: newChallengeStore(),
		now:        time.Now,
		randRead:   rand.Read,
	}, nil
}

func validateRPOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil {
		return err
	}
	if u.Scheme == "" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must be a canonical scheme://host[:port] origin without credentials, path, query, or fragment")
	}
	canonical := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if origin != canonical {
		return fmt.Errorf("must use canonical lowercase form %q", canonical)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		ip := net.ParseIP(host)
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("plain HTTP is allowed only for localhost or a loopback address")
	default:
		return errors.New("scheme must be https (or http for localhost development)")
	}
}

// ---------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------

// TOTPEnrollment is the result of EnrollTOTP: the freshly generated
// shared secret (base32) plus the otpauth:// URI the operator scans into
// their authenticator app. The secret is ALSO persisted via the store
// (SetTOTP); it is returned here only so the route can render the URI/QR
// to the enrolling operator once.
type TOTPEnrollment struct {
	// Secret is the base32 shared secret. Returned so a route can show it
	// as a manual-entry fallback; it is already stored server-side.
	Secret string
	// URI is the otpauth://totp/... provisioning URI (issuer + account +
	// secret) that a QR code encodes.
	URI string
}

// EnrollTOTP generates a fresh TOTP secret for userID, persists it via
// the store, and returns the secret + provisioning URI. Re-enrolling
// replaces any prior secret (SetTOTP is an upsert) — the caller's policy
// decides whether re-enroll is permitted; the mechanism just does it.
func (m *AuthManager) EnrollTOTP(ctx context.Context, userID, accountName string) (*TOTPEnrollment, error) {
	if userID == "" {
		return nil, errors.New("hosted: EnrollTOTP: empty user_id")
	}
	if accountName == "" {
		accountName = userID
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      m.cfg.TOTPIssuer,
		AccountName: accountName,
	})
	if err != nil {
		return nil, fmt.Errorf("hosted: EnrollTOTP: generate: %w", err)
	}
	if err := m.store.SetTOTP(ctx, userID, key.Secret()); err != nil {
		return nil, fmt.Errorf("hosted: EnrollTOTP: persist: %w", err)
	}
	return &TOTPEnrollment{Secret: key.Secret(), URI: key.URL()}, nil
}

// ErrTOTPNotEnrolled is returned by VerifyTOTP when the user has no
// stored secret. It is distinct from a wrong-code failure so the route
// can distinguish "you never enrolled" from "wrong code".
var ErrTOTPNotEnrolled = errors.New("hosted: TOTP not enrolled for user")

// ErrAuthFailed is the generic, deliberately opaque auth-failure
// sentinel: a wrong TOTP code, a failed assertion, etc. Routes map it to
// 401 without leaking which factor failed or why.
var ErrAuthFailed = errors.New("hosted: authentication failed")

// ErrAuthRateLimited is returned when the bounded WebAuthn challenge store
// refuses another live ceremony. Routes map it to 429.
var ErrAuthRateLimited = errors.New("hosted: authentication rate limited")

// ErrNoPasskeys is returned by BeginStepUp when the account has no registered
// WebAuthn credentials.
var ErrNoPasskeys = errors.New("hosted: no passkeys registered")

// ErrTOTPLocked means the account's wrong-code bucket for the class is empty:
// every code, right or wrong, is refused until a try returns. Routes map it
// to 429. Match it with errors.Is; *TOTPLockedError carries the detail.
var ErrTOTPLocked = errors.New("hosted: too many wrong TOTP codes")

// The wrong-code budget per account and class: ten tries, one back every 2.4
// hours, so guessing stays near 1% a year per class.
const (
	totpBucketSize   = 10
	totpBucketRefill = 8640 * time.Second
)

// TOTPLockedError refuses a code because the class's bucket is empty. Until is
// when one try returns; Started marks the wrong code that emptied it.
type TOTPLockedError struct {
	Class   store.TOTPClass
	Until   time.Time
	Started bool
}

// Error names the class and when one try returns.
func (e *TOTPLockedError) Error() string {
	return fmt.Sprintf("%s (%s) until %s", ErrTOTPLocked, e.Class, e.Until.UTC().Format(time.RFC3339))
}

// Is matches ErrTOTPLocked.
func (e *TOTPLockedError) Is(target error) bool { return target == ErrTOTPLocked }

// TOTPWrongCodeError is a wrong code that spent one try; Count is how many of
// the bucket's tries are now spent. It matches ErrAuthFailed.
type TOTPWrongCodeError struct {
	Class store.TOTPClass
	Count int
}

// Error is ErrAuthFailed's text, so a wrong code reads as any failed check.
func (e *TOTPWrongCodeError) Error() string { return ErrAuthFailed.Error() }

// Is matches ErrAuthFailed.
func (e *TOTPWrongCodeError) Is(target error) bool { return target == ErrAuthFailed }

// VerifyTOTP checks and atomically consumes a code against the user's stored
// factor, against the user's wrong-code bucket for class. The standard 30s
// period with ±1 period of skew is accepted, but a successful timestep is
// globally one-use per user across login and step-up. Returns nil on the single
// winning use; ErrAuthFailed on a malformed or replayed code (not counted) or,
// as *TOTPWrongCodeError, on a counted wrong code; *TOTPLockedError (matching
// ErrTOTPLocked) when the bucket is empty or this code emptied it; and
// ErrTOTPNotEnrolled if the user has no secret. A store error accepts nothing.
func (m *AuthManager) VerifyTOTP(ctx context.Context, userID, code string, class store.TOTPClass) error {
	if userID == "" {
		return errors.New("hosted: VerifyTOTP: empty user_id")
	}
	secret, err := m.store.GetTOTP(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrTOTPNotEnrolled
		}
		return fmt.Errorf("hosted: VerifyTOTP: load secret: %w", err)
	}
	// A code that is not six ASCII digits can never match, so it is refused
	// before the bucket and never counted.
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 || strings.Trim(trimmed, "0123456789") != "" {
		return ErrAuthFailed
	}
	// Find the exact accepted counter so the store can consume it atomically.
	now := m.now()
	matchedStep, err := matchTOTPStep(trimmed, secret, now, totp.ValidateCustom)
	if err != nil {
		return ErrAuthFailed
	}
	bucket := store.TOTPBucket{Size: totpBucketSize, Refill: totpBucketRefill}
	attempt, err := m.store.AttemptTOTP(ctx, userID, class, secret, matchedStep, now, bucket)
	if err != nil {
		return fmt.Errorf("hosted: VerifyTOTP: %w", err)
	}
	switch attempt.Outcome {
	case store.TOTPAccepted:
		return nil
	case store.TOTPCounted:
		return &TOTPWrongCodeError{Class: class, Count: totpBucketSize - attempt.TriesLeft}
	case store.TOTPLocked:
		return &TOTPLockedError{Class: class, Until: attempt.Until, Started: attempt.Started}
	default:
		return ErrAuthFailed
	}
}

// totpValidator has totp.ValidateCustom's shape, so a test can count compares.
type totpValidator func(passcode, secret string, t time.Time, opts totp.ValidateOpts) (bool, error)

// matchTOTPStep returns the first of the current, previous and next 30-second
// steps that code matches for secret, or -1 when none does. Every step is
// compared, even after a match, so a right and a wrong code cost the same work
// and a locked account's answer time does not tell them apart. Explicit
// Digits/Algorithm are required because ValidateCustom does not default Digits.
func matchTOTPStep(code, secret string, now time.Time, validate totpValidator) (int64, error) {
	const period int64 = 30
	nowStep := now.UTC().Unix() / period
	matchedStep := int64(-1)
	for _, step := range []int64{nowStep, nowStep - 1, nowStep + 1} {
		if step < 0 {
			continue
		}
		ok, err := validate(code, secret, time.Unix(step*period, 0).UTC(), totp.ValidateOpts{
			Period:    uint(period),
			Skew:      0,
			Digits:    otp.DigitsSix,
			Algorithm: otp.AlgorithmSHA1,
		})
		if err != nil {
			return -1, err
		}
		if ok && matchedStep < 0 {
			matchedStep = step
		}
	}
	return matchedStep, nil
}

// ---------------------------------------------------------------------
// WebAuthn (passkeys)
// ---------------------------------------------------------------------

// waUser adapts a store.User + its stored credentials to the WebAuthn
// lib's User interface. The lib reads WebAuthnID (the stable user handle)
// and WebAuthnCredentials (the registered passkeys) to drive both
// registration (exclude already-registered) and login (allowed creds).
type waUser struct {
	id    string
	name  string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// loadWAUser builds a waUser from the store: the user row + all their
// decoded passkey credentials. ErrNotFound propagates if the user does
// not exist.
func (m *AuthManager) loadWAUser(ctx context.Context, userID string) (*waUser, error) {
	u, err := m.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	rows, err := m.store.ListCredentials(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(row.Blob, &c); err != nil {
			return nil, fmt.Errorf("decode stored credential %d: %w", row.ID, err)
		}
		creds = append(creds, c)
	}
	return &waUser{id: u.ID, name: u.Username, creds: creds}, nil
}

// BeginRegistration starts a passkey registration ceremony for userID bound
// to sessionID. It returns the credential-creation options to hand the browser
// (json-encodable) plus an opaque challengeID the client MUST return on
// FinishRegistration so the server can pair the response with the right
// challenge. The challenge is held in the short-lived in-memory store.
func (m *AuthManager) BeginRegistration(ctx context.Context, userID, sessionID string) (*protocol.CredentialCreation, string, error) {
	if sessionID == "" {
		return nil, "", errors.New("hosted: BeginRegistration: empty session_id")
	}
	user, err := m.loadWAUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	options, session, err := m.wa.BeginRegistration(user)
	if err != nil {
		return nil, "", fmt.Errorf("hosted: BeginRegistration: %w", err)
	}
	now := m.now()
	id, err := m.challenges.put(session, ceremonyRegister, userID, sessionID, now, now.Add(m.cfg.ChallengeTTL), m.newID)
	if err != nil {
		return nil, "", err
	}
	return options, id, nil
}

// FinishRegistration completes a passkey registration: it parses the
// authenticator response from body, validates it against the stored
// challenge (and matching sessionID), and on success persists the resulting
// credential via AddCredential. challengeID is the handle returned by
// BeginRegistration. The credential is stored as an opaque JSON blob (the
// lib's webauthn.Credential), with credential_id as the lookup key.
func (m *AuthManager) FinishRegistration(ctx context.Context, userID, sessionID, challengeID string, body []byte) (*store.Credential, error) {
	entry, ok := m.challenges.take(challengeID, m.now())
	if !ok || entry.ceremony != ceremonyRegister || entry.userID != userID || sessionID == "" || entry.sessionID != sessionID {
		return nil, ErrAuthFailed
	}
	user, err := m.loadWAUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(body))
	if err != nil {
		return nil, ErrAuthFailed
	}
	if !parsed.Response.AttestationObject.AuthData.Flags.UserVerified() {
		return nil, ErrAuthFailed
	}
	cred, err := m.wa.CreateCredential(user, *entry.session, parsed)
	if err != nil {
		return nil, ErrAuthFailed
	}
	blob, err := json.Marshal(cred)
	if err != nil {
		return nil, fmt.Errorf("hosted: FinishRegistration: marshal credential: %w", err)
	}
	row := &store.Credential{
		UserID:       userID,
		CredentialID: cred.ID,
		Blob:         blob,
	}
	if err := m.store.AddCredential(ctx, row); err != nil {
		return nil, fmt.Errorf("hosted: FinishRegistration: store: %w", err)
	}
	return row, nil
}

// BeginLogin starts a passkey assertion ceremony for userID. It returns
// the assertion options (the allowed credentials + challenge) plus an
// opaque challengeID for FinishLogin. The user must already have at
// least one registered credential, else the lib errors.
func (m *AuthManager) BeginLogin(ctx context.Context, userID string) (*protocol.CredentialAssertion, string, error) {
	user, err := m.loadWAUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	options, session, err := m.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("hosted: BeginLogin: %w", err)
	}
	now := m.now()
	id, err := m.challenges.put(session, ceremonyLogin, userID, "", now, now.Add(m.cfg.ChallengeTTL), m.newID)
	if err != nil {
		return nil, "", err
	}
	return options, id, nil
}

// FinishLogin completes a passkey login assertion: it parses the response,
// validates it against the stored login challenge + the user's registered
// credentials, enforces UV=true and rejects CloneWarning, and updates the
// stored signature counter monotonically.
func (m *AuthManager) FinishLogin(ctx context.Context, userID, challengeID string, body []byte) (*webauthn.Credential, error) {
	return m.finishAssertion(ctx, ceremonyLogin, userID, "", challengeID, body)
}

// BeginStepUp starts a session-bound passkey step-up assertion ceremony
// (ceremonyStepUp) for an already-authenticated operator. Returns ErrNoPasskeys
// if the account has no registered passkeys.
func (m *AuthManager) BeginStepUp(ctx context.Context, userID, sessionID string) (*protocol.CredentialAssertion, string, error) {
	if sessionID == "" {
		return nil, "", errors.New("hosted: BeginStepUp: empty session_id")
	}
	user, err := m.loadWAUser(ctx, userID)
	if err != nil {
		return nil, "", err
	}
	if len(user.creds) == 0 {
		return nil, "", ErrNoPasskeys
	}
	options, session, err := m.wa.BeginLogin(user, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", fmt.Errorf("hosted: BeginStepUp: %w", err)
	}
	ttl := m.cfg.ChallengeTTL
	if ttl > 2*time.Minute {
		ttl = 2 * time.Minute
	}
	now := m.now()
	id, err := m.challenges.put(session, ceremonyStepUp, userID, sessionID, now, now.Add(ttl), m.newID)
	if err != nil {
		return nil, "", err
	}
	return options, id, nil
}

// FinishStepUp completes a session-bound passkey step-up assertion. It rejects
// login and registration challenges, cross-session challenges, UP-only
// responses without UV, and cloned authenticators. It never consults or mutates
// totp_lockout (ruling R-L3).
func (m *AuthManager) FinishStepUp(ctx context.Context, userID, sessionID, challengeID string, body []byte) (*webauthn.Credential, error) {
	return m.finishAssertion(ctx, ceremonyStepUp, userID, sessionID, challengeID, body)
}

// DeleteCredential removes one registered passkey owned by userID via the
// store's atomic last-factor-preserving deletion.
func (m *AuthManager) DeleteCredential(ctx context.Context, userID string, id int64) error {
	return m.store.DeleteCredential(ctx, userID, id)
}

func (m *AuthManager) finishAssertion(ctx context.Context, kind ceremonyKind, userID, sessionID, challengeID string, body []byte) (*webauthn.Credential, error) {
	entry, ok := m.challenges.take(challengeID, m.now())
	if !ok || entry.ceremony != kind || entry.userID != userID {
		return nil, ErrAuthFailed
	}
	if kind == ceremonyStepUp && (sessionID == "" || entry.sessionID != sessionID) {
		return nil, ErrAuthFailed
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(body))
	if err != nil {
		return nil, ErrAuthFailed
	}
	if !parsed.Response.AuthenticatorData.Flags.UserVerified() {
		return nil, ErrAuthFailed
	}
	m.credMu.Lock()
	defer m.credMu.Unlock()
	user, err := m.loadWAUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	cred, err := m.wa.ValidateLogin(user, *entry.session, parsed)
	if err != nil {
		return nil, ErrAuthFailed
	}
	if cred.Authenticator.CloneWarning {
		return nil, ErrAuthFailed
	}
	// Persist the (possibly counter-advanced) credential monotonically so
	// replay / clone detection works across assertions.
	if err := m.updateCredential(ctx, userID, cred); err != nil {
		return nil, err
	}
	return cred, nil
}

// updateCredential rewrites the stored blob for the credential the
// assertion matched, preserving the advanced signature counter monotonically.
// Caller holds m.credMu.
func (m *AuthManager) updateCredential(ctx context.Context, userID string, cred *webauthn.Credential) error {
	rows, err := m.store.ListCredentials(ctx, userID)
	if err != nil {
		return fmt.Errorf("hosted: updateCredential: list: %w", err)
	}
	for _, row := range rows {
		if !bytes.Equal(row.CredentialID, cred.ID) {
			continue
		}
		var stored webauthn.Credential
		if err := json.Unmarshal(row.Blob, &stored); err == nil {
			if cred.Authenticator.SignCount < stored.Authenticator.SignCount {
				cred.Authenticator.SignCount = stored.Authenticator.SignCount
			}
		}
		blob, err := json.Marshal(cred)
		if err != nil {
			return fmt.Errorf("hosted: updateCredential: marshal: %w", err)
		}
		if err := m.store.UpdateCredential(ctx, row.ID, blob); err != nil {
			return fmt.Errorf("hosted: updateCredential: store: %w", err)
		}
		return nil
	}
	return nil
}

// ---------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------

// SessionCookieName is the cookie the session token rides in. It is set
// HttpOnly + Secure + SameSite=Strict by the route layer; the name lives
// here so the middleware and the issuing route agree on one constant.
const SessionCookieName = "sshgate_session"

// IssueSession mints a fresh opaque session for userID, persists the row
// (with the configured TTL), and returns the session. The session ID is
// the opaque token the cookie carries; it is 256 bits of crypto/rand,
// base64url. The caller sets it as a cookie.
func (m *AuthManager) IssueSession(ctx context.Context, userID string) (*store.Session, error) {
	if userID == "" {
		return nil, errors.New("hosted: IssueSession: empty user_id")
	}
	id, err := m.newID()
	if err != nil {
		return nil, fmt.Errorf("hosted: IssueSession: mint id: %w", err)
	}
	now := m.now().UTC()
	sess := &store.Session{
		ID:        id,
		UserID:    userID,
		CreatedAt: now,
		ExpiresAt: now.Add(m.cfg.SessionTTL),
	}
	if err := m.store.CreateSession(ctx, sess); err != nil {
		return nil, fmt.Errorf("hosted: IssueSession: persist: %w", err)
	}
	return sess, nil
}

// ValidateSession resolves a session token to its session row, or
// ErrAuthFailed if the token is unknown or expired (GetSession folds
// expiry into ErrNotFound). The returned session's UserID identifies the
// authenticated operator for the request.
func (m *AuthManager) ValidateSession(ctx context.Context, token string) (*store.Session, error) {
	if token == "" {
		return nil, ErrAuthFailed
	}
	sess, err := m.store.GetSession(ctx, token)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrAuthFailed
		}
		return nil, fmt.Errorf("hosted: ValidateSession: %w", err)
	}
	return sess, nil
}

// RevokeSession deletes the session (logout). Idempotent: revoking an
// unknown/already-revoked token is not an error.
func (m *AuthManager) RevokeSession(ctx context.Context, token string) error {
	return m.store.RevokeSession(ctx, token)
}

// ---------------------------------------------------------------------
// Step-up (re-auth) primitive
// ---------------------------------------------------------------------

// StepUpMethod names the factor a step-up was satisfied with. It is
// recorded on the vote's authn_method for the audit trail.
type StepUpMethod string

const (
	StepUpTOTP     StepUpMethod = "totp"
	StepUpWebAuthn StepUpMethod = "webauthn"
)

// StepUp is the fresh-reauth primitive the approve/deny route CAN call to
// require a live factor (passkey tap / TOTP code) at action time, on top
// of an existing session. It verifies ONE factor for userID and returns
// the method on success.
//
// This is a PRIMITIVE, not a policy: it performs a step-up when asked. It
// does NOT decide whether a step-up is required, nor whether it is needed
// per-approval or per-session — that enforcement choice belongs to the
// route's configuration (a product-layer decision, flagged #2). A route that
// wants per-action step-up calls this on every approve; a route that
// treats the session itself as sufficient simply never calls it.
//
// For TOTP the route passes the code in totpCode. For WebAuthn the route
// must already have driven Begin/FinishLogin (a passkey assertion is a
// multi-round-trip ceremony); a successful FinishLogin IS the step-up, so
// callers that did one need not call StepUp again. StepUp exists so the
// single-round-trip TOTP step-up has a first-class verb and so the
// audit-method recording is uniform.
func (m *AuthManager) StepUp(ctx context.Context, userID string, method StepUpMethod, totpCode string) (StepUpMethod, error) {
	switch method {
	case StepUpTOTP:
		if err := m.VerifyTOTP(ctx, userID, totpCode, store.TOTPClassSession); err != nil {
			return "", err
		}
		return StepUpTOTP, nil
	case StepUpWebAuthn:
		// A WebAuthn step-up is the Begin/FinishLogin ceremony; the route
		// drives those directly. We reject here so a caller cannot mistake
		// StepUp for performing the assertion itself.
		return "", errors.New("hosted: StepUp: webauthn step-up is performed via Begin/FinishLogin, not StepUp")
	default:
		return "", fmt.Errorf("hosted: StepUp: unknown method %q", method)
	}
}

// ---------------------------------------------------------------------
// internal: ID minting + in-memory challenge store
// ---------------------------------------------------------------------

// newID mints a 256-bit crypto-random, URL-safe token used for both
// session IDs and challenge handles.
func (m *AuthManager) newID() (string, error) {
	var b [32]byte
	if _, err := m.randRead(b[:]); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

// ceremonyKind distinguishes registration, login, and step-up challenges so a
// response from one ceremony can never be replayed against another.
type ceremonyKind int

const (
	ceremonyRegister ceremonyKind = iota
	ceremonyLogin
	ceremonyStepUp
)

// challengeEntry is one in-flight ceremony's server-side state.
type challengeEntry struct {
	session   *webauthn.SessionData
	ceremony  ceremonyKind
	userID    string
	sessionID string
	expires   time.Time
}

// challengeStore is a tiny, mutex-guarded, in-memory map of in-flight
// WebAuthn challenges. It is deliberately ephemeral: a server restart
// drops in-flight ceremonies (the client just re-begins), and entries are
// single-use (take removes them) and time-bounded. Step-up challenges hold
// their own global and per-user sub-caps so they can never starve login or
// registration ceremonies.
type challengeStore struct {
	mu sync.Mutex
	m  map[string]challengeEntry
}

const (
	maxActiveChallenges        = 4096
	maxStepUpChallenges        = 1024
	maxActiveChallengesPerUser = 8
)

func newChallengeStore() *challengeStore {
	return &challengeStore{m: make(map[string]challengeEntry)}
}

// put stores session under a freshly minted handle and returns the
// handle. now is the wall clock; expiresAt is when the entry lapses. It
// opportunistically sweeps already-expired entries so the map does not
// grow unbounded under abandoned ceremonies.
func (c *challengeStore) put(session *webauthn.SessionData, kind ceremonyKind, userID, sessionID string, now, expiresAt time.Time, mintID func() (string, error)) (string, error) {
	id, err := mintID()
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweepLocked(now)
	isStepUp := kind == ceremonyStepUp
	groupTotal := 0
	groupPerUser := 0
	for _, e := range c.m {
		if (e.ceremony == ceremonyStepUp) != isStepUp {
			continue
		}
		groupTotal++
		if e.userID == userID {
			groupPerUser++
		}
	}
	globalCap := maxActiveChallenges
	if isStepUp {
		globalCap = maxStepUpChallenges
	}
	if groupTotal >= globalCap || groupPerUser >= maxActiveChallengesPerUser {
		return "", ErrAuthRateLimited
	}
	c.m[id] = challengeEntry{session: session, ceremony: kind, userID: userID, sessionID: sessionID, expires: expiresAt}
	return id, nil
}

// take removes and returns the entry for id, reporting ok=false if it is
// missing or already expired. Single-use: a found entry is always
// removed, even if expired, so a stale handle cannot be retried.
func (c *challengeStore) take(id string, now time.Time) (challengeEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[id]
	if !ok {
		return challengeEntry{}, false
	}
	delete(c.m, id)
	if !now.Before(e.expires) {
		return challengeEntry{}, false
	}
	return e, true
}

// sweepLocked drops every entry that has already expired as of now.
// Caller holds the mutex. Best-effort GC; take() enforces expiry
// authoritatively regardless of whether a sweep has run.
func (c *challengeStore) sweepLocked(now time.Time) {
	for id, e := range c.m {
		if !now.Before(e.expires) {
			delete(c.m, id)
		}
	}
}

// compile-time assertion that waUser satisfies the lib's User interface.
var _ webauthn.User = (*waUser)(nil)
