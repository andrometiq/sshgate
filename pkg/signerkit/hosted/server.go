package hosted

import (
	"context"
	"crypto/rand"
	"log"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// Server is the hosted signer-server HTTP handler. It owns the route
// table, the bearer-token auth check, and the shared dependencies
// (logger, API key, store handle). A single Server instance serves an
// arbitrary number of concurrent requests; configuration is read-only after
// startup, and worker ownership is synchronized.
//
// Server itself implements http.Handler so callers can drop it into
// http.Server or httptest. cmd/signer-server wires the production
// server; handlers_test.go wires an httptest.Server in-process.
type Server struct {
	// APIKey is the bearer token of the configured client, for the v1 and v2
	// machine routes. With machine clients it only is what New took that client's
	// first token from: requests are checked against the database.
	APIKey string

	// MachineClientID is the name of the configured client. Empty preserves the
	// low-level NewServer compatibility surface; hosted.New requires and sets it
	// for production composition.
	MachineClientID string

	// machineClients holds one token per machine. New sets it; nil means that
	// APIKey is the only token.
	machineClients *sqlitestore.DB

	// RequiredApprovals is copied onto each accepted request. Zero preserves
	// low-level compatibility and is treated as one; hosted.New requires a
	// positive explicit value.
	RequiredApprovals int

	// RequireHostKeyFP rejects Host-less requests at intake so an approver can
	// never resolve a request whose envelope the gate will inevitably reject.
	// hosted.New enables it for production composition; false preserves the
	// frozen low-level fixture (including its manually attached human plane)
	// until that owner-gated wire revision is ratified.
	RequireHostKeyFP bool

	// Store is the persistence layer. Scaffold commit 2 wires this to
	// a sqlite-backed implementation in store/sqlite.go. When nil,
	// the /v1/sign and /v1/poll handlers fall back to in-memory
	// placeholder behaviour (kept for backward-compat with the
	// commit-1 test fixtures + smoke runs without a DB file).
	Store store.Store

	// Signer is the shared signerkit core that mints gate-valid SSHGATE_SIG
	// envelopes at approval time (via the approval engine's SignApproved) and
	// records verdicts on the required audit sink. Production wiring
	// (cmd/sshgate-signer-server) constructs it via signerkit.New over a file
	// key loaded with signerkit.LoadKey, and refuses to start if the key is
	// missing or insecure; the route/auth tests leave it nil because they
	// exercise transport, not signing. The one-codebase port (phase 5) deleted
	// the branch's own signer type — this is the same core the local Telegram
	// signer uses.
	Signer *signerkit.Service

	// PollWait bounds the long-poll wait inside /v1/poll/{id}. The
	// HTTP client may pass a shorter wait via ?wait= in a future release; today
	// this is the only knob. Defaults to 30s in NewServer.
	PollWait         time.Duration
	LegacyPendingTTL time.Duration

	// Logger receives one line per request (method, path, status,
	// duration). Defaults to log.Default() if nil.
	Logger *log.Logger

	// Human is the optional human-plane API (Phase E): the /auth/* and
	// /ui/* routes, gated by a server-side session (NOT the bearer key).
	// When nil the server exposes only machine routes and /healthz.
	// Mount it via AttachHuman before the
	// server starts serving. The two planes share this mux but never share
	// credentials: see human_handlers.go's plane-separation contract.
	Human *HumanAPI

	voteMACKey       [32]byte
	mux              *http.ServeMux
	approvalsMachine http.Handler
	// signingKeys answers signing_keys_v2; StartApprovals sets it.
	signingKeys func() (signerkit.SigningKeys, error)
	// readLease answers read_lease_v2; StartApprovals sets it.
	readLease func(ctx context.Context, by string, req aw.ReadLeaseRequest, list serverlist.List, at time.Time, lastRevoke int64) (*aw.ReadLease, error)
	// serverList is the store behind the attached approvals.
	serverList serverLister

	// machineAttached guards AttachMachine against a double-attach — the
	// machine plane's counterpart to the s.Human != nil guard in
	// AttachHuman. Set true the first time AttachMachine registers the
	// /v1/* + /healthz routes.
	machineAttached    bool
	machineSubmitLimit *clientRateLimiter
	machinePollLimit   *clientRateLimiter
	machineAuditLimit  *clientRateLimiter

	ordinaryMu     sync.Mutex
	ordinaryEngine *ApprovalV2Engine
	ordinaryCancel context.CancelFunc
	ordinaryJoined chan struct{}
	ordinaryClosed bool
	ordinaryClose  sync.Once

	policyMu         sync.Mutex
	policy           *PolicyAPIConfig
	policyCancel     context.CancelFunc
	policyWorkers    sync.WaitGroup
	policyWorkersRun bool
	policyClosed     bool
	policyRosterWait time.Duration
	policyRosterTick <-chan time.Time
	policyMachine    http.Handler
	policyHuman      http.Handler
	policyPostLimit  *clientRateLimiter
	policyGetLimit   *clientRateLimiter
}

// NewServer builds a Server with routes registered. The Server's
// ServeHTTP method is safe for concurrent use.
//
// auth is the bearer token; passing the empty string is a programming
// error (the server would let every request through) and panics so the
// mistake surfaces during test setup, not in production traffic.
func NewServer(auth string, st store.Store, logger *log.Logger) *Server {
	if auth == "" {
		panic("hosted: NewServer: APIKey is required")
	}
	if logger == nil {
		logger = log.Default()
	}
	s := &Server{
		APIKey:             auth,
		Store:              st,
		RequiredApprovals:  1,
		PollWait:           30 * time.Second,
		Logger:             logger,
		mux:                http.NewServeMux(),
		machineSubmitLimit: &clientRateLimiter{},
		machinePollLimit:   &clientRateLimiter{},
		machineAuditLimit:  &clientRateLimiter{},
		policyPostLimit:    &clientRateLimiter{},
		policyGetLimit:     &clientRateLimiter{},
		policyRosterWait:   policyRosterSweepInterval,
	}
	rand.Read(s.voteMACKey[:])
	s.AttachMachine()
	return s
}

// AttachMachine registers the bearer-gated MACHINE plane on the server's
// mux:
//
//	GET  /healthz               (public — no auth; load balancers / monitoring)
//	POST /v1/sign               (withAuth bearer)
//	GET  /v1/poll/{request_id}  (withAuth bearer)
//	GET  /v1/audit              (withAuth bearer)
//
// The wire these routes speak is BYTE-FROZEN (wire_frozen_test.go); this is a
// byte-preserving extraction of the former routes(). Go 1.22+ ServeMux
// pattern syntax is used for the {request_id} wildcard on /v1/poll/. NewServer
// calls it, so a bare Server is already complete — it is exported only for
// symmetry with AttachHuman. It panics on a double-attach (a wiring mistake
// that should surface at startup, not silently), mirroring AttachHuman.
func (s *Server) AttachMachine() {
	if s.machineAttached {
		panic("hosted: AttachMachine: machine plane already attached")
	}
	s.machineAttached = true
	// Public route: liveness check. No auth — load balancers and
	// monitoring need to hit this without a token.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Bearer-token-gated routes. We wrap each handler in withAuth so
	// the auth check sits next to the route registration and cannot
	// drift across handler files.
	s.mux.Handle("POST /v1/sign", s.withAuth(s.withMachineLimit(s.machineSubmitLimit, 120, http.HandlerFunc(s.handleSign))))
	s.mux.Handle("GET /v1/poll/{request_id}", s.withAuth(s.withMachineLimit(s.machinePollLimit, 600, http.HandlerFunc(s.handlePoll))))
	s.mux.Handle("GET /v1/audit", s.withAuth(http.HandlerFunc(s.handleAudit)))
}

func (s *Server) withMachineLimit(limiter *clientRateLimiter, max int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowMachine(w, r, limiter, max, "too many machine requests") {
			next.ServeHTTP(w, r)
		}
	})
}

// AttachHuman mounts the human-plane (Phase E) routes onto the server's
// mux and records the HumanAPI on the Server. It MUST be called before
// the server begins serving (mux route registration is not safe to race
// with ServeHTTP). It panics on a double-attach or a nil argument — both
// are wiring mistakes that should surface at startup, not silently.
//
// The human routes (/auth/*, /ui/*) are session-gated; they share this
// mux with the bearer-gated machine routes (/v1/*) but never share
// credentials. Mounting them does not touch the frozen /v1 handlers.
func (s *Server) AttachHuman(h *HumanAPI) {
	if h == nil {
		panic("hosted: AttachHuman: nil HumanAPI")
	}
	if s.Human != nil {
		panic("hosted: AttachHuman: human plane already attached")
	}
	if strings.TrimSpace(s.MachineClientID) == "" {
		panic("hosted: AttachHuman: MachineClientID must bind the bearer credential before mounting human approval")
	}
	if s.RequiredApprovals <= 0 {
		panic("hosted: AttachHuman: RequiredApprovals must be greater than zero")
	}
	if s.machineClients != nil && (h.Engine == nil || h.Engine.MachineClients != s.machineClients) {
		panic(ErrMachineClientsStore)
	}
	h.ordinaryEngine = s.currentOrdinaryEngine
	h.policyRequester = s.policyRequester
	h.refuseOlder = s.refuseOlder
	h.voteMACKey = &s.voteMACKey
	h.logger = s.Logger
	s.Human = h
	h.registerHumanRoutes(s.mux)
}

// ServeHTTP makes Server an http.Handler. The wrapping logRequest produces one
// line per request; full metrics and tracing remain future work.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/auth/") || strings.HasPrefix(r.URL.Path, "/ui/") {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
	}
	if plane := s.dirtyPolicyPlane(r); plane != "" {
		w.Header().Set("Cache-Control", "no-store")
		if plane == "human" {
			w.Header().Set("Pragma", "no-cache")
		} else {
			w.Header().Del("Pragma")
		}
		s.logRequest(w, r, func(writer http.ResponseWriter, _ *http.Request) {
			if plane == "machine" {
				writePolicyGeneric(writer, http.StatusNotFound, "not found")
				return
			}
			writeJSONError(writer, http.StatusNotFound, "not found")
		})
		return
	}
	if s.policyMachine != nil && isPolicyV2Path(r.URL.Path, r.URL.EscapedPath()) {
		s.logRequest(w, r, s.policyMachine.ServeHTTP)
		return
	}
	if isApprovalV2Path(r.URL.Path, r.URL.EscapedPath()) {
		if s.approvalsMachine != nil {
			s.logRequest(w, r, s.approvalsMachine.ServeHTTP)
		} else {
			s.logRequest(w, r, s.withAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeApprovalResponse(w, aw.KindGet, aw.ErrorResponse(ap.CodeNotFound, ""))
			})).ServeHTTP)
		}
		return
	}
	if s.policyHuman != nil && isPolicyHumanPath(r.URL.Path, r.URL.EscapedPath()) {
		s.logRequest(w, r, s.policyHuman.ServeHTTP)
		return
	}
	s.logRequest(w, r, s.mux.ServeHTTP)
}

func (s *Server) dirtyPolicyPlane(request *http.Request) string {
	raw := request.URL.EscapedPath()
	cleaned := path.Clean(request.URL.Path)
	if raw == cleaned {
		return ""
	}
	switch {
	case s.policyMachine != nil && (cleaned == "/v2/policy" || strings.HasPrefix(cleaned, "/v2/policy/")):
		return "machine"
	case s.policyHuman != nil && (cleaned == "/ui/policy" || strings.HasPrefix(cleaned, "/ui/policy/")):
		return "human"
	default:
		return ""
	}
}

func isApprovalV2Path(decodedPath, escapedPath string) bool {
	for _, target := range []string{decodedPath, escapedPath, path.Clean(decodedPath), path.Clean(escapedPath)} {
		target = strings.TrimLeft(target, "/")
		if target == "v2" || strings.HasPrefix(target, "v2/") {
			return true
		}
	}
	return false
}

func isPolicyV2Path(path, escapedPath string) bool {
	for _, target := range []string{path, escapedPath} {
		target = strings.TrimLeft(target, "/")
		if target == "v2/policy" || strings.HasPrefix(target, "v2/policy/") {
			return true
		}
	}
	return false
}

func isPolicyHumanPath(path, escapedPath string) bool {
	for _, target := range []string{path, escapedPath} {
		target = strings.TrimLeft(target, "/")
		if target == "ui/policy" || strings.HasPrefix(target, "ui/policy/") {
			return true
		}
	}
	return false
}

// withAuth wraps next with the bearer-token check and puts the caller into the
// request context. A missing or unknown token gets a 401 with the JSON body
// {"error":"unauthorized"}. The token is looked up for every request, so a
// revocation counts at once.
func (s *Server) withAuth(next http.Handler) http.Handler { return s.withKey(false, next) }

// withKey is withAuth for a next that takes only keys for agents, or none of them.
func (s *Server) withKey(forAgent bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || strings.HasPrefix(token, sqlitestore.AgentTokenPrefix) != forAgent {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		caller, err := s.callerByToken(r.Context(), token)
		if err != nil {
			s.writeCallerError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), machineCallerContextKey{}, caller)))
	})
}
