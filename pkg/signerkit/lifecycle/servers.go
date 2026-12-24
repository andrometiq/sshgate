package lifecycle

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Servers keeps the signer's own server list. The engine makes every change
// under its writer lock; readers need no lock of the engine.
type Servers interface {
	// Reload reads the saved list again, at the start of each generation. A list
	// that can't be read makes List fail.
	Reload()
	// List is the list in force; its error is an *ap.Refusal.
	List() (serverlist.List, error)
	// Unusable is why List fails. It is for whoever repairs the list, never for a
	// client.
	Unusable() error
	// Last is the plan of the enrollment that changed the list last, empty after
	// a removal, and who made the last change.
	Last() (planHash, by string)
	// Enrolled says who enrolled a listed server, and when.
	Enrolled(name string) (by string, at time.Time)
	// Enroll applies an approved card. An error means that nobody knows whether
	// it was saved.
	Enroll(card ap.EnrollServers, planHash, by string, at time.Time) (ap.EnrollDone, error)
	// Remove takes a server off the list if it is still as shown, else it returns
	// ErrServerChanged. After a storage_uncertain error nobody knows whether it
	// is gone; after any other one it is still listed.
	Remove(shown ap.ServerEntry, by string, at time.Time) error
}

// ErrServerChanged refuses the removal of a server that is no longer on the
// list as it was shown.
var ErrServerChanged = errors.New("lifecycle: the listed server changed since it was shown")

// ErrEnrollOutcomeUnknown says of a failed vote that its approval of an
// enrollment is saved, and that nobody knows yet whether the list is.
var ErrEnrollOutcomeUnknown = errors.New("lifecycle: the enrollment is approved, its outcome is not known")

// sweepOperator is who ends a record when the list names nobody: its file was
// deleted, say. An admin cancel needs a name.
const sweepOperator = "server-list"

// ListChange is what a change of the list ended.
type ListChange struct {
	Server ap.ServerEntry // the one to remove, also with an error
	Ended  int
	// Unfinished says that the engine stopped before it had ended everything.
	// Its successor ends the rest before it serves anybody.
	Unfinished bool
	// SignedUntil is when the last signature that left before stops working. It
	// is zero while the rule is off: then the change ends nothing.
	SignedUntil time.Time
}

// ServerList is the list in force, without waiting for the writer.
func (e *Engine) ServerList() (serverlist.List, error) {
	if e.config.Servers == nil {
		return serverlist.List{}, ErrNoServerList
	}
	return e.config.Servers.List()
}

// ServerListUnusable is why ServerList fails, for the operator.
func (e *Engine) ServerListUnusable() error {
	if e.config.Servers == nil {
		return nil
	}
	return e.config.Servers.Unusable()
}

// ServerEnrolled says who enrolled a listed server, and when.
func (e *Engine) ServerEnrolled(name string) (by string, at time.Time) {
	if e.config.Servers == nil {
		return "", time.Time{}
	}
	return e.config.Servers.Enrolled(name)
}

// RemoveServer takes a server off the list and ends what it no longer allows.
// Errors are as for Servers.Remove, and lifecycle_unavailable if this
// generation stopped before it tried.
func (e *Engine) RemoveServer(shown ap.ServerEntry, by string) (ListChange, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	change := ListChange{Server: shown}
	switch {
	case e.availabilityLocked() != nil:
		// The stop's own cause can be an uncertain write, but not of this removal.
		return change, unavailable()
	case e.config.Servers == nil:
		return change, ErrNoServerList
	case !ap.ValidOperatorID(by):
		return change, &ap.CodeError{Code: ap.CodeInvalidRequest, Field: "by", Msg: "is not an operator ID"}
	}
	now := e.now()
	if err := e.config.Servers.Remove(shown, by, now.Wall); err != nil {
		return change, e.storageErrorLocked(err)
	}
	if list, err := e.config.Servers.List(); err != nil || list.On {
		change.SignedUntil = now.Wall.Add(sigwire.MaxSigValidity + sigwire.MaxClockSkew)
	}
	ended, err := e.sweepLocked()
	change.Ended, change.Unfinished = ended+e.endStaleLegacy(), err != nil
	return change, nil
}

// checksServers reports whether requests are held against a server list.
func (e *Engine) checksServers(rec *ap.R1) bool {
	return e.config.Servers != nil && rec != nil && rec.Payload != nil && rec.Header.Kind != ap.KindEnrollServers
}

// openRecord is a request as the list's rules take it. The caller checked that
// its payload is still there.
func openRecord(rec ap.R1) serverlist.OpenRecord {
	p := rec.Payload.Plan
	return serverlist.OpenRecord{
		Grant: p.Kind == ap.KindStandingGrant, Check: p.ServerCheck,
		Targets: serverlist.Targets(p.CommandJob, p.StandingGrant, p.Transfer, p.MintAtPickup),
	}
}

// serverHolds reports whether the list still says about rec what its card
// showed. While the list can't be read that is unknown, so it is an error.
func (e *Engine) serverHolds(rec *ap.R1) (bool, error) {
	if !e.checksServers(rec) {
		return true, nil
	}
	list, err := e.config.Servers.List()
	if err != nil {
		return false, unavailable()
	}
	open := openRecord(*rec)
	return serverlist.Holds(list, open.Check, open.Targets) == nil, nil
}

// open reports whether rec can still lead to a signature: only then a change of
// the list has something to end.
func (e *Engine) open(key string, rec ap.R1, now ap.Now) bool {
	return rec.Payload != nil && rec.Header.Kind != ap.KindEnrollServers &&
		ap.Class(rec, now, e.config.Settings, e.projections.grants[key] != nil) == ap.ClassLive
}

// endLocked ends a request that no longer holds, in the name of whoever changed
// the list. It returns what is stored afterwards.
func (e *Engine) endLocked(key string, rec *ap.R1, now ap.Now) (*ap.R1, error) {
	_, by := e.config.Servers.Last()
	if by == "" {
		by = sweepOperator
	}
	var end ap.Command = ap.Revoke{By: by}
	if rec.Header.Decision == nil {
		end = ap.AdminCancel{PlanHash: rec.Header.PlanHash, Admin: by, Reason: ap.RefusalListChanged}
	}
	after, answer, err := e.commitLocked(key, rec, end, now, ap.Inputs{})
	if err != nil {
		return nil, err
	}
	return &after, answerError(answer)
}

// sweepLocked ends every open request that the list no longer allows. An error
// has stopped the engine: its successor sweeps again.
func (e *Engine) sweepLocked() (ended int, err error) {
	if e.config.Servers == nil {
		return 0, nil
	}
	if _, err := e.config.Servers.List(); err != nil {
		return 0, nil // It may be repaired, so nothing ends because of it.
	}
	now := e.now()
	keys := make([]string, 0, len(e.projections.records))
	for key := range e.projections.records {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		rec, err := e.load(key)
		if err != nil {
			return ended, e.stopUncertainLocked(err)
		}
		if rec == nil {
			continue
		}
		if clocked, _ := ap.Clock(*rec, now, e.epoch); !e.open(key, clocked, now) {
			continue
		}
		if holds, err := e.serverHolds(rec); err != nil || holds {
			continue
		}
		if _, err := e.endLocked(key, rec, now); err != nil {
			return ended, e.stopUncertainLocked(err)
		}
		ended++
	}
	return ended, nil
}

func (e *Engine) endStaleLegacy() int {
	if e.config.LegacyService == nil {
		return 0
	}
	return e.config.LegacyService.EndStale()
}

// stopUncertainLocked stops the engine because what it holds and what is saved
// can differ. Going on could let the next change hide that; the next generation
// starts from what is saved.
func (e *Engine) stopUncertainLocked(err error) error {
	var coded *ap.CodeError
	if !errors.As(err, &coded) || coded.Code != ap.CodeStorageUncertain {
		err = &ap.CodeError{Code: ap.CodeStorageUncertain, Msg: err.Error()}
	}
	return e.storageErrorLocked(err)
}

// enrollLocked carries out an enrollment right after the vote that approved it
// was saved. An error has stopped the engine without an outcome, and the next
// generation finds it out from the saved list.
func (e *Engine) enrollLocked(key string, rec ap.R1, by string, now ap.Now) (*ap.EnrollOutcome, error) {
	done, err := e.config.Servers.Enroll(*rec.Payload.Plan.EnrollServers, rec.Header.PlanHash, by, now.Wall)
	if err != nil {
		return nil, e.stopUncertainLocked(err)
	}
	outcome, err := e.enrollDoneLocked(key, &rec, done, now)
	if err != nil {
		return nil, e.stopUncertainLocked(err)
	}
	if done.Applied {
		// The outcome is saved. If the sweep fails, the engine stops, and the next
		// one sweeps before anything is signed.
		if _, err := e.sweepLocked(); err != nil {
			slog.Error("lifecycle: not everything that an enrollment ends could be ended yet", "err", err)
		}
		e.endStaleLegacy()
	}
	return outcome, nil
}

func (e *Engine) enrollDoneLocked(key string, rec *ap.R1, done ap.EnrollDone, now ap.Now) (*ap.EnrollOutcome, error) {
	_, answer, err := e.commitLocked(key, rec, done, now, ap.Inputs{})
	if err != nil {
		return nil, err
	}
	if err := answerError(answer); err != nil {
		return nil, err
	}
	if answer.Enrollment == nil {
		return nil, errors.New("lifecycle: the outcome of an enrollment was refused: " + answer.Reason)
	}
	return answer.Enrollment, nil
}

// settleLocked gives each approved enrollment that a stop left without an
// outcome the one that the saved list proves. While the list can't be read it
// proves nothing.
func (e *Engine) settleLocked(keys []string, now ap.Now) error {
	if e.config.Servers == nil {
		return nil
	}
	if _, err := e.config.Servers.List(); err != nil {
		return nil
	}
	applied, _ := e.config.Servers.Last()
	for _, key := range keys {
		if _, there := e.projections.records[key]; !there {
			continue
		}
		rec, err := e.load(key)
		if err != nil {
			return err
		}
		if rec == nil || !unsettled(rec.Header) {
			continue
		}
		done := ap.EnrollDone{Reason: ap.EnrollRestart}
		if rec.Header.PlanHash == applied {
			done = ap.EnrollDone{Applied: true}
		}
		if _, err := e.enrollDoneLocked(key, rec, done, now); err != nil {
			return err
		}
	}
	return nil
}

func unsettled(h ap.R1Header) bool {
	return h.Kind == ap.KindEnrollServers && h.Decision != nil && h.Decision.Status == ap.ApprovalApproved && h.Enrollment == nil
}

// serverViewLocked is the server list for the freeze of a new request.
func (e *Engine) serverViewLocked(kind ap.Kind) (ServerView, error) {
	enrollment := kind == ap.KindEnrollServers
	if e.config.Servers == nil {
		if enrollment {
			return ServerView{}, ErrNoServerList
		}
		return ServerView{}, nil
	}
	list, err := e.config.Servers.List()
	if err != nil {
		return ServerView{}, err
	}
	view := ServerView{List: list}
	if enrollment {
		view.Recent, view.Open = e.enrollHintsLocked()
	}
	return view, nil
}

// enrollHintsLocked is what the card of an enrollment says about other requests:
// the servers of approved ones, newest first, and the ones that it can end.
func (e *Engine) enrollHintsLocked() (recent []serverlist.Target, open []serverlist.OpenRecord) {
	type approved struct {
		key     string
		at      time.Time
		targets []serverlist.Target
	}
	var decided []approved
	now := e.now()
	e.published.mu.RLock()
	defer e.published.mu.RUnlock()
	for key, stored := range e.published.records {
		if stored.Payload == nil || stored.Header.Kind == ap.KindEnrollServers {
			continue
		}
		rec, _ := ap.Clock(*stored, now, e.epoch)
		request := openRecord(rec)
		if d := rec.Header.Decision; d != nil && d.Status == ap.ApprovalApproved {
			decided = append(decided, approved{key, d.DecidedAt, request.Targets})
		}
		if e.open(key, rec, now) {
			open = append(open, request)
		}
	}
	slices.SortFunc(decided, func(a, b approved) int {
		if order := b.at.Compare(a.at); order != 0 {
			return order
		}
		return strings.Compare(a.key, b.key)
	})
	for _, d := range decided[:min(len(decided), ap.LocalFullRecords)] {
		recent = append(recent, d.targets...)
	}
	return recent, open
}
