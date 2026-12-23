package hosted

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// The signer's own server list: what a new request may name, what an open one
// must still match, and what a change of the list ends. The list is read from
// the database for every use, as other processes may share it.

// openRecord is what the server list has to allow for a plan.
func openRecord(plan ap.ApprovalPlanV1) serverlist.OpenRecord {
	return serverlist.OpenRecord{
		Grant: plan.Kind == ap.KindStandingGrant, Check: plan.ServerCheck,
		Targets: serverlist.Targets(plan.CommandJob, plan.StandingGrant, plan.Transfer, plan.MintAtPickup),
	}
}

func decidedApproved(rec *ap.R1) bool {
	return rec != nil && rec.Header.Decision != nil && rec.Header.Decision.Status == ap.ApprovalApproved
}

// claimIsStale reports whether the server list no longer allows what claim
// would get signatures for, and who changed the list last. A claim that gets
// none is never stale. While the list can't be read the answer is an error that
// clients retry: the list may be repaired, and then nothing is lost.
func (e *ApprovalV2Engine) claimIsStale(ctx context.Context, tx *sql.Tx, rec ap.R1, claim ap.Claim, now ap.Now) (by string, stale bool, err error) {
	_, probe := ap.Apply(&rec, claim, now, ap.Inputs{Epoch: e.epoch, Settings: e.config.Settings})
	if !probe.MintRequired && probe.Claim != ap.ClaimSignatures {
		return "", false, nil
	}
	list, state, err := e.config.Store.ServerList(ctx, tx)
	var refusal *ap.Refusal
	switch {
	case errors.As(err, &refusal):
		return "", false, &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	case err != nil:
		return "", false, approvalReadError(err)
	}
	open := openRecord(rec.Payload.Plan)
	return state.ChangedBy, serverlist.Holds(list, open.Check, open.Targets) != nil, nil
}

// applyEnrollment changes the server list by the enrollment that a vote has
// just approved, in the transaction of the vote. rec gets the outcome: applied,
// or failed if the list has changed so that an approval would now do something
// else than its card said. An error leaves the vote uncast.
func (e *ApprovalV2Engine) applyEnrollment(ctx context.Context, tx *sql.Tx, rec ap.R1, vote ap.Answer, now ap.Now, inputs ap.Inputs) (ap.R1, ap.Answer, error) {
	list, _, err := e.config.Store.ServerList(ctx, tx)
	if err != nil {
		return ap.R1{}, ap.Answer{}, approvalTransactionError(err)
	}
	card := *rec.Payload.Plan.EnrollServers
	// This signer keeps no transfer keys, and what stops or ends isn't compared.
	again, after, err := serverlist.Enroll(list, card, nil, nil, nil)
	done := ap.EnrollDone{Applied: err == nil && serverlist.SameEffect(card, again)}
	if done.Applied {
		// The list changes in the name of the last tap, also when it took more.
		votes := rec.Header.Votes
		if err := e.config.Store.SaveServerList(ctx, tx, list, after, votes[len(votes)-1].Operator, now.Wall); err != nil {
			return ap.R1{}, ap.Answer{}, approvalTransactionError(err)
		}
	} else {
		done.Reason = ap.EnrollListChanged
	}
	settled, answer := ap.Apply(&rec, done, now, inputs)
	if answer.Code != "" || answer.Enrollment == nil {
		return ap.R1{}, ap.Answer{}, &ap.CodeError{Code: ap.CodeRecordCorrupt, Msg: "enrollment outcome: " + answer.Reason}
	}
	vote.Enrollment = answer.Enrollment
	return settled, vote, nil
}

// enrollmentHints collects what the card of an enrollment says about the
// requests of before: recent holds the servers of approved ones, newest first,
// and open those that a change of the list can end.
func (e *ApprovalV2Engine) enrollmentHints(ctx context.Context) (recent []serverlist.Target, open []serverlist.OpenRecord, err error) {
	_, err = e.config.Store.EachRecentDecidedV2(ctx, 256, func(row *sqlitestore.V2Row) {
		if decidedApproved(&row.Record) && row.Record.Payload != nil {
			recent = append(recent, openRecord(row.Record.Payload.Plan).Targets...)
		}
	})
	if err != nil {
		return nil, nil, approvalReadError(err)
	}
	now := e.now()
	_, err = e.config.Store.EachOpenV2(ctx, func(row *sqlitestore.V2Row) {
		// The row can be older than its deadline.
		rec, _ := ap.Clock(row.Record, now, e.epoch)
		if rec.Header.Kind != ap.KindEnrollServers && rec.Payload != nil && ap.Class(rec, now, e.config.Settings, e.grantLive(rec)) == ap.ClassLive {
			open = append(open, openRecord(rec.Payload.Plan))
		}
	})
	if err != nil {
		return nil, nil, approvalReadError(err)
	}
	return recent, open, nil
}

// sweepServerList ends the open requests that the server list no longer allows,
// if a change hasn't been followed up yet. It only tidies up: every signature is
// checked against the list when it is asked for. state was read before the
// records, so that every record of before its revision is among them. An
// enrollment stays open, as its own tap compares it with the list again.
func (e *ApprovalV2Engine) sweepServerList(ctx context.Context, state sqlitestore.ListState) error {
	if state.SweptRevision >= state.Revision {
		return nil
	}
	type record struct {
		key sqlitestore.V2Key
		serverlist.OpenRecord
	}
	var open []record
	unreadable, err := e.config.Store.EachOpenV2(ctx, func(row *sqlitestore.V2Row) {
		if row.Record.Header.Kind != ap.KindEnrollServers && row.Record.Payload != nil {
			open = append(open, record{row.Key, openRecord(row.Record.Payload.Plan)})
		}
	})
	if err != nil {
		return approvalReadError(err)
	}
	// After the records: none of them may be judged by a list older than itself.
	list, latest, err := e.config.Store.ServerList(ctx, nil)
	if err != nil {
		return approvalReadError(err)
	}
	var result error
	for _, r := range open {
		if err := ctx.Err(); err != nil {
			return err
		}
		if serverlist.Holds(list, r.Check, r.Targets) == nil {
			continue
		}
		if err := e.endRecord(ctx, r.key, latest.ChangedBy, ap.RefusalListChanged); err != nil && !isMissingApproval(err) {
			result = errors.Join(result, err)
		}
	}
	if result != nil {
		return result
	}
	if unreadable > 0 {
		e.config.Logger.Printf("server list: %d open approvals can't be read, so they were not checked. They get no signatures.", unreadable)
	}
	return approvalReadError(e.config.Store.MarkServerListSwept(ctx, state.Revision))
}

// noteListTrouble logs why the server list can't be read, once per cause. The
// worker asks every second.
func (e *ApprovalV2Engine) noteListTrouble(ctx context.Context, err error) {
	trouble := ""
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		trouble = err.Error()
	}
	if trouble != "" && trouble != e.listTrouble {
		e.config.Logger.Printf("nothing is signed until this is repaired: %s", trouble)
	}
	e.listTrouble = trouble
}

// auditRefusal writes the audit row of a request that the server list refused
// at arrival. A wrong server name is what an attack looks like, so the row has
// the refusal's name. It is written even if the caller has hung up.
func auditRefusal(ctx context.Context, sink func(context.Context, signerkit.AuditCall) error, at time.Time, client, requestID string, kind ap.Kind, name string) error {
	metadata := &ap.AuditMetadata{Kind: kind, RequestID: requestID, Principal: client, Transition: "refused{" + name + "}"}
	call := signerkit.AuditCall{Time: at, Lifecycle: "approval-" + metadata.Transition, Approval: metadata}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	for {
		err := sink(ctx, call)
		if !errors.Is(err, ErrAuditBusy) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// serverLister is a store that keeps the server list.
type serverLister interface {
	ServerList(context.Context, *sql.Tx) (serverlist.List, sqlitestore.ListState, error)
}

// refuseOlder says why a /v1 request gets nothing: checksOn while server names
// are checked, or that the list can't be read. A v1 request names no account
// and its page knows nothing of the list, so v1 is off while the rule is on.
// Nil means that there is no such reason.
func (s *Server) refuseOlder(ctx context.Context, checksOn *ap.Refusal) *ap.Refusal {
	lister := s.serverList
	if lister == nil {
		// Without approvals, a store that keeps no list has no rule either.
		var ok bool
		if lister, ok = s.Store.(serverLister); !ok {
			return nil
		}
	}
	list, _, err := lister.ServerList(ctx, nil)
	switch {
	case err != nil:
		if ctx.Err() == nil {
			s.Logger.Printf("nothing is signed for a /v1 request: %v", err)
		}
		return ap.RefuseListUnusable()
	case list.On:
		return checksOn
	}
	return nil
}

// olderStatus is the HTTP status of a refusal by refuseOlder.
func olderStatus(refusal *ap.Refusal, checksOn int) int {
	if refusal.Name == ap.RefusalListUnusable {
		return http.StatusServiceUnavailable
	}
	return checksOn
}
