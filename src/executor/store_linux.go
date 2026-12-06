//go:build linux

package executor

import (
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/karthikeyan5/sshgate/internal/faultpoint"
	"github.com/karthikeyan5/sshgate/internal/securestate"
	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"golang.org/x/sys/unix"
)

var ErrReportAuthLost = errors.New("report_auth_lost")

// JobFile describes a committed file, including a quarantined file whose
// request ID cannot be trusted. Quarantine never changes the file on disk.
type JobFile struct {
	Key          string
	RequestID    string // Empty for quarantined files.
	EncodedBytes int64
	Quarantined  bool
	// BodyLengths are the lengths of the bodies the record serves, for its
	// charge. The slice is shared with the store; do not modify it.
	BodyLengths []int
}

// storedJob is one job file in memory: its stored form (approvalplan's R2
// without bodies) and the verified bodies its body files hold.
type storedJob struct {
	JobFile
	gen    uint64
	record []byte
	bodies []approvalplan.VerifiedBody // the bodies the record serves, with their file names
	names  []string
	// lost are results whose body file was found lost or damaged at startup:
	// they read as bodies_unstorable, and the job's next commit records them so.
	lost []int
	kept map[string]int64 // files kept but not served: a lost result's other file, or a quarantined job's
}

// jobSnapshot is an immutable snapshot of one committed job and its staged
// bodies, taken under JobStore's read locks so transition preparation (Load,
// ApplyJobVerified, EncodeR2Stored) can run outside Service.mu and JobStore.mu.
type jobSnapshot struct {
	entry  storedJob
	staged []stagedBody
}

// preparedCommit is an encoded, validated record ready to write under
// Service.mu if the job's generation has not changed since snapshot time.
type preparedCommit struct {
	key     string
	baseGen uint64
	job     approvalplan.R2
	record  []byte
	next    storedJob
}

// optimisticStore lets commandActor prepare transitions off Service.mu and
// serialize only the disk write under Service.mu (C2-bodyfile §13 fallback).
type optimisticStore interface {
	snapshotForTransition(requestID string) (jobSnapshot, error)
	currentGen(requestID string) (uint64, bool)
	commitPrepared(p preparedCommit) (bool, error)
}

// JobStore owns the write-through snapshot of the locked job directory and
// its body directory. Callers serialize record commits and admission at the
// executor level; transition preparation, Load/LoadFacts decoding, and staging
// or unlinking bodies run outside Service.mu. Close it before Local. An
// uncertain mutation on either side poisons it until exit.
type JobStore struct {
	mu        sync.RWMutex
	disk      *securestate.Store
	files     map[string]storedJob
	nextGen   uint64
	keptBytes int64
	poisoned  bool
	closed    bool
	// update is a failure-injection seam; production uses disk.Update.
	update func(func(*securestate.Transaction) error) error

	bodyMu       sync.Mutex // taken after mu; guards the fields below
	bodyDisk     *securestate.Store
	staged       map[string][]stagedBody // by job key: durable, not yet named by a record
	pending      map[string]pendingFile  // body files to unlink, after their record stopped naming them
	pendingBytes int64
	counts       BodyCounts
	bodyPoisoned bool
	bodyClosed   bool
	// bodyUpdate is the body side's seam, as update is the job side's.
	bodyUpdate bodyUpdate
	logf       func(string, ...any)
}

// OpenJobStore opens both directories, then loads, verifies and sweeps them
// before any actor exists (C2-bodyfile §5). Only content failures are
// quarantined or read as lost; unsafe objects and read errors refuse startup.
func (l *Local) OpenJobStore() (*JobStore, error) { return l.openJobStore(nil) }

// openJobStore takes a test seam over the body side's updates, so a startup
// failure can be injected.
func (l *Local) openJobStore(wrap func(bodyUpdate) bodyUpdate) (*JobStore, error) {
	disk, err := l.OpenStore()
	if err != nil {
		return nil, err
	}
	bodyDisk, err := l.OpenBodyStore()
	if err != nil {
		disk.Close()
		return nil, err
	}
	s := &JobStore{disk: disk, files: make(map[string]storedJob), update: disk.Update,
		bodyDisk: bodyDisk, staged: make(map[string][]stagedBody), pending: make(map[string]pendingFile), bodyUpdate: bodyDisk.Update, logf: log.Printf}
	if wrap != nil {
		s.bodyUpdate = wrap(s.bodyUpdate)
	}
	facts, err := s.loadRecords(l)
	if err == nil {
		err = s.loadBodies(l, facts)
	}
	if err == nil {
		// The sweep's batch: a definite failure stays pending (§6 row 11).
		err = s.DrainBodies()
	}
	if err != nil {
		disk.Close()
		bodyDisk.Close()
		return nil, err
	}
	return s, nil
}

// loadRecords removes orphan temps in both stores, then decodes every job
// file in one View. A record that fails is quarantined.
func (s *JobStore) loadRecords(l *Local) (map[string]approvalplan.R2, error) {
	for _, update := range []func(func(*securestate.Transaction) error) error{s.disk.Update, s.bodyDisk.Update} {
		if err := update(func(tx *securestate.Transaction) error {
			_, err := tx.RemoveOrphanTemps()
			return err
		}); err != nil {
			return nil, err
		}
	}
	facts := make(map[string]approvalplan.R2)
	err := s.disk.View(func(tx *securestate.Transaction) error {
		names, err := tx.ListNames(approvalplan.ExecutorJobFiles)
		if err != nil {
			return err
		}
		for _, name := range names {
			if !validJobKey(name) {
				return fmt.Errorf("executor: unexpected job entry %q", name)
			}
			var stat unix.Stat_t
			if err := unix.Fstatat(int(l.directory.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			record, err := tx.ReadFile(name, approvalplan.R2Max)
			if err != nil && !errors.Is(err, securestate.ErrTooLarge) {
				return err
			}
			s.nextGen++
			entry := storedJob{JobFile: JobFile{Key: name, EncodedBytes: stat.Size, Quarantined: true}, gen: s.nextGen}
			if err == nil {
				job, decodeErr := approvalplan.DecodeR2Stored(record)
				if decodeErr == nil && approvalplan.JobKey(job.RequestID) == name {
					entry.record, entry.RequestID, entry.EncodedBytes, entry.Quarantined = record, job.RequestID, int64(len(record)), false
					facts[name] = job
				}
			}
			s.files[name] = entry
		}
		return nil
	})
	return facts, err
}

func validJobKey(key string) bool {
	if !strings.HasPrefix(key, "j-") {
		return false
	}
	encoding := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	digest, err := encoding.DecodeString(key[2:])
	return err == nil && len(digest) == 32 && encoding.EncodeToString(digest) == key[2:]
}

func (s *JobStore) available() error {
	if s.poisoned {
		return securestate.ErrCommitUncertain
	}
	if s.closed {
		return securestate.ErrClosed
	}
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	return s.bodyAvailableLocked()
}

func (s *JobStore) entry(requestID string) (storedJob, error) {
	if err := s.available(); err != nil {
		return storedJob{}, err
	}
	entry, ok := s.files[approvalplan.JobKey(requestID)]
	if !ok {
		return storedJob{}, securestate.ErrNotFound
	}
	if entry.Quarantined {
		return storedJob{}, ErrReportAuthLost
	}
	return entry, nil
}

// facts decodes an independent copy of the record, as it reads with its lost
// results. The bytes were validated when committed or loaded.
func (e storedJob) facts() (approvalplan.R2, error) {
	var job approvalplan.R2
	if err := json.Unmarshal(e.record, &job); err != nil {
		return approvalplan.R2{}, err
	}
	return approvalplan.LostView(job, e.lost), nil
}

// LoadFacts returns an independent record without its output bodies. Missing
// and quarantined keys remain distinct, so callers cannot submit over a
// damaged job. Only transitions and readers of the bodies need Load.
// Decoding runs after releasing the store lock because storedJob fields are
// immutable once installed in s.files.
func (s *JobStore) LoadFacts(requestID string) (approvalplan.R2, error) {
	s.mu.RLock()
	entry, err := s.entry(requestID)
	s.mu.RUnlock()
	if err != nil {
		return approvalplan.R2{}, err
	}
	return entry.facts()
}

// Load returns an independent record with private copies of its bodies.
// Decoding and body attachment run after releasing the store lock because
// storedJob fields are immutable once installed in s.files.
func (s *JobStore) Load(requestID string) (approvalplan.R2, error) {
	s.mu.RLock()
	entry, err := s.entry(requestID)
	s.mu.RUnlock()
	if err != nil {
		return approvalplan.R2{}, err
	}
	job, err := entry.facts()
	if err != nil {
		return approvalplan.R2{}, err
	}
	return approvalplan.AttachBodies(job, entry.bodies)
}

func (s *JobStore) snapshotForTransition(requestID string) (jobSnapshot, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, err := s.entry(requestID)
	if err != nil {
		return jobSnapshot{}, err
	}
	s.bodyMu.Lock()
	staged := slices.Clone(s.staged[entry.Key])
	s.bodyMu.Unlock()
	return jobSnapshot{entry: entry, staged: staged}, nil
}

func (s *JobStore) currentGen(requestID string) (uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.available() != nil {
		return 0, false
	}
	entry, ok := s.files[approvalplan.JobKey(requestID)]
	return entry.gen, ok && !entry.Quarantined
}

func (snap jobSnapshot) load() (approvalplan.R2, []approvalplan.VerifiedBody, error) {
	job, err := snap.entry.facts()
	if err != nil {
		return approvalplan.R2{}, nil, err
	}
	job, err = approvalplan.AttachBodies(job, snap.entry.bodies)
	if err != nil {
		return approvalplan.R2{}, nil, err
	}
	verified := make([]approvalplan.VerifiedBody, 0, len(snap.entry.bodies)+len(snap.staged))
	verified = append(verified, snap.entry.bodies...)
	for _, b := range snap.staged {
		verified = append(verified, b.body)
	}
	return job, verified, nil
}

func prepareCommitFromSnapshot(snap jobSnapshot, job approvalplan.R2, verified []approvalplan.VerifiedBody) (preparedCommit, error) {
	if err := validateStoredJob(job); err != nil {
		return preparedCommit{}, err
	}
	record, err := approvalplan.EncodeR2Stored(job, verified, snap.entry.lost)
	if err != nil {
		return preparedCommit{}, err
	}
	available := make(map[string]bool, len(snap.entry.names)+len(snap.staged))
	for _, name := range snap.entry.names {
		available[name] = true
	}
	for _, b := range snap.staged {
		available[b.name] = true
	}
	next, err := servedEntry(snap.entry.Key, job, record, verified, available)
	if err != nil {
		return preparedCommit{}, err
	}
	return preparedCommit{
		key:     snap.entry.Key,
		baseGen: snap.entry.gen,
		job:     job,
		record:  record,
		next:    next,
	}, nil
}

// LossUnrecorded reports whether the job's view shows a result as
// bodies_unstorable that its record does not: a body file was found lost at
// startup, and no commit has recorded it yet.
func (s *JobStore) LossUnrecorded(requestID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.files[approvalplan.JobKey(requestID)].lost) > 0
}

// VerifiedBodies returns the job's committed and staged bodies, for
// ApplyJobVerified: a transition then compares them rather than hashing.
func (s *JobStore) VerifiedBodies(requestID string) []approvalplan.VerifiedBody {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := approvalplan.JobKey(requestID)
	bodies := slices.Clone(s.files[key].bodies)
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	for _, staged := range s.staged[key] {
		bodies = append(bodies, staged.body)
	}
	return bodies
}

// List returns metadata sorted by storage key, without disk reads or writes.
func (s *JobStore) List() ([]JobFile, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.available(); err != nil {
		return nil, err
	}
	files := make([]JobFile, 0, len(s.files))
	for _, entry := range s.files {
		files = append(files, entry.JobFile)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Key < files[j].Key })
	return files, nil
}

// Commit validates schema, authority, lifecycle and result consistency before replacing
// one R2. The caller owns admission and applies approvalplan transitions first.
// Every retained body must be committed already or staged (StageBodies): the
// record names it by digest and only the job file is written here.
func (s *JobStore) Commit(job approvalplan.R2) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	key := approvalplan.JobKey(job.RequestID)
	old := s.files[key]
	if old.Quarantined {
		return ErrReportAuthLost
	}
	if err := validateStoredJob(job); err != nil {
		return err
	}
	s.bodyMu.Lock()
	staged := slices.Clone(s.staged[key])
	s.bodyMu.Unlock()
	verified := slices.Clone(old.bodies)
	for _, b := range staged {
		verified = append(verified, b.body)
	}
	record, err := approvalplan.EncodeR2Stored(job, verified, old.lost)
	if err != nil {
		return err
	}
	available := make(map[string]bool, len(old.names)+len(staged))
	for _, name := range old.names {
		available[name] = true
	}
	for _, b := range staged {
		available[b.name] = true
	}
	next, err := servedEntry(key, job, record, verified, available)
	if err != nil {
		return err
	}
	return s.writeCommittedLocked(key, old, job, record, next)
}

// commitPrepared writes an off-lock prepared record only if the job's
// generation still matches p.baseGen. Returns (false, nil) when a concurrent
// commit (such as retention on a final job) advanced the generation so the
// caller retries against the fresh record.
func (s *JobStore) commitPrepared(p preparedCommit) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return false, err
	}
	old, ok := s.files[p.key]
	if !ok {
		return false, securestate.ErrNotFound
	}
	if old.Quarantined {
		return false, ErrReportAuthLost
	}
	if old.gen != p.baseGen {
		return false, nil
	}
	if err := s.writeCommittedLocked(p.key, old, p.job, p.record, p.next); err != nil {
		return false, err
	}
	return true, nil
}

func (s *JobStore) writeCommittedLocked(key string, old storedJob, job approvalplan.R2, record []byte, next storedJob) error {
	// Uncertain marker-commit cuts (README "Fault cutpoints"): the store is
	// poisoned for real, before or after the write lands.
	if fault := faultpoint.Error("executor.marker-uncertain-unlanded", securestate.ErrCommitUncertain); fault != nil && pendingMarker(job) {
		return s.mutationError(fault)
	}
	err := s.update(func(tx *securestate.Transaction) error { return tx.WriteFile(key, record, approvalplan.R2Max) })
	if fault := faultpoint.Error("executor.marker-uncertain-landed", securestate.ErrCommitUncertain); err == nil && fault != nil && pendingMarker(job) {
		err = fault
	}
	if err != nil {
		return s.mutationError(err)
	}
	// The record now says what the lost view said: no lost set remains,
	// and a lost result's other file is named by nothing. The files this
	// record no longer names are unlinked later (§7): the old record's, the
	// kept ones, and those staged for a step that now has a result.
	unlink := make(map[string]int64)
	for i, name := range old.names {
		unlink[name] = int64(old.bodies[i].Len())
	}
	for name, size := range old.kept {
		unlink[name] = size
	}
	s.keptBytes -= keptSize(old.kept)
	s.bodyMu.Lock()
	var waiting []stagedBody
	for _, b := range s.staged[key] {
		if job.Steps[b.ordinal-1].Result == nil {
			waiting = append(waiting, b)
		} else {
			unlink[b.name] = int64(b.body.Len())
		}
	}
	s.setStagedLocked(key, waiting)
	for _, name := range next.names {
		delete(unlink, name)
	}
	for name, size := range unlink {
		s.addPendingLocked(name, size)
	}
	s.bodyMu.Unlock()
	s.nextGen++
	next.gen = s.nextGen
	s.files[key] = next
	return nil
}

// servedEntry is the entry for record: the bodies job serves, each the
// verified body of its digest, and their file names, each of which must be
// committed already or staged (available): a body equal to another step's
// is not its file.
func servedEntry(key string, job approvalplan.R2, record []byte, verified []approvalplan.VerifiedBody, available map[string]bool) (storedJob, error) {
	byDigest := make(map[string]approvalplan.VerifiedBody, len(verified))
	for _, v := range verified {
		byDigest[v.Digest()] = v
	}
	entry := storedJob{JobFile: JobFile{Key: key, RequestID: job.RequestID, EncodedBytes: int64(len(record))}, record: record}
	for _, ref := range approvalplan.StoredBodies(job) {
		body, ok := byDigest[ref.Digest]
		name := bodyName(key, ref)
		if !ok || !available[name] {
			return storedJob{}, fmt.Errorf("executor: step %d's body %s was not staged", ref.Ordinal, name)
		}
		entry.bodies = append(entry.bodies, body)
		entry.names = append(entry.names, name)
		entry.BodyLengths = append(entry.BodyLengths, body.Len())
	}
	return entry, nil
}

// Remove deletes a job only after the caller has checked retention eligibility.
// Any body file the job still has is unlinked later.
func (s *JobStore) Remove(requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	key := approvalplan.JobKey(requestID)
	entry, ok := s.files[key]
	if !ok {
		return securestate.ErrNotFound
	}
	if entry.Quarantined {
		return ErrReportAuthLost
	}
	if err := s.update(func(tx *securestate.Transaction) error { return tx.Remove(key) }); err != nil {
		return s.mutationError(err)
	}
	delete(s.files, key)
	s.keptBytes -= keptSize(entry.kept)
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	for i, name := range entry.names {
		s.addPendingLocked(name, int64(entry.bodies[i].Len()))
	}
	for name, size := range entry.kept {
		s.addPendingLocked(name, size)
	}
	for _, b := range s.staged[key] {
		s.addPendingLocked(b.name, int64(b.body.Len()))
	}
	s.setStagedLocked(key, nil)
	return nil
}

// UncountedBytes is the body files on disk that no job's charge covers:
// pending unlinks, a lost result's other file and a quarantined job's files.
func (s *JobStore) UncountedBytes() (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.available(); err != nil {
		return 0, err
	}
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	return s.keptBytes + s.pendingBytes, nil
}

func keptSize(kept map[string]int64) int64 {
	var n int64
	for _, size := range kept {
		n += size
	}
	return n
}

// pendingMarker reports a step marked but without its result.
func pendingMarker(job approvalplan.R2) bool {
	for _, step := range job.Steps {
		if step.Marker != nil && step.Result == nil {
			return true
		}
	}
	return false
}

func (s *JobStore) mutationError(err error) error {
	if errors.Is(err, securestate.ErrCommitUncertain) {
		s.poisoned = true
		s.files = nil
	}
	return err
}

func (s *JobStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.files = nil
	s.bodyMu.Lock()
	s.bodyClosed = true
	s.staged, s.pending = nil, nil
	s.bodyMu.Unlock()
	return errors.Join(s.disk.Close(), s.bodyDisk.Close())
}

func validateStoredJob(job approvalplan.R2) error {
	// SA-3/SA-5: results form one prefix, followed by at most one
	// in-flight marker. A terminal result forbids all later evidence.
	closed, ended, hadBodies, hasBodies := false, false, false, false
	for i, step := range job.Steps {
		if closed && (step.Marker != nil || step.Result != nil) {
			return ErrReportAuthLost
		}
		if (step.Marker != nil || step.Result != nil) && job.SignerAck == "" {
			return ErrReportAuthLost
		}
		r := step.Result
		if r == nil {
			closed = true
			if step.Marker != nil && job.Outcome != nil && job.Outcome.Kind != approvalplan.OutcomeJobError {
				return ErrReportAuthLost
			}
			continue
		}
		route := approvalplan.Route("")
		if command := job.Draft.CommandJob; command != nil && i < len(command.Steps) {
			route = command.Steps[i].Route
		}
		if err := validateStepResult(*r, route); err != nil {
			return err
		}
		switch r.Status {
		case approvalplan.StepSucceeded, approvalplan.StepFailed, approvalplan.StepIndeterminate:
			if step.Marker == nil {
				return ErrReportAuthLost
			}
		case approvalplan.StepFailedNotStarted, approvalplan.StepExpiredUnexecuted, approvalplan.StepStaleTarget:
		default: // skipped and not_run are derived, never stored results.
			return ErrReportAuthLost
		}
		hasBodies = hasBodies || len(r.Stdout)+len(r.Stderr) > 0
		hadBodies = hadBodies || !r.BodiesUnstorable && (r.StdoutBytes > 0 || r.StderrBytes > 0)
		stop := true
		if command := job.Draft.CommandJob; command != nil && i < len(command.Steps) {
			stopSigned := command.StopPolicy != approvalplan.StopNever && command.Steps[i].Route.Signed()
			stop = command.StopPolicy == approvalplan.StopAnyNonzero || stopSigned
		}
		failedStop := r.Status == approvalplan.StepFailed && stop
		ended = r.Status.Abort() || failedStop || i == len(job.Steps)-1
		closed = ended
	}
	if outcome := job.Outcome; outcome != nil {
		lostAfterAck := outcome.Kind == approvalplan.OutcomeApprovalLost && job.SignerAck != ""
		missingAck := outcome.Kind != approvalplan.OutcomeApprovalLost && outcome.Kind != approvalplan.OutcomeJobError && job.SignerAck == ""
		if ended || lostAfterAck || missingAck {
			return ErrReportAuthLost
		}
	}
	final := ended || job.Outcome != nil
	hasFinalEvidence := job.ReportResult != nil || job.FirstDeliveredAt != nil || job.BodiesRemoved != nil
	hasOutcomeReport := job.Outcome != nil && job.ReportResult != nil
	if !final && hasFinalEvidence || hasOutcomeReport {
		return ErrReportAuthLost
	}
	if removed := job.BodiesRemoved; removed != nil {
		unknownCause := removed.Cause != approvalplan.BodiesRemovedAge && removed.Cause != approvalplan.BodiesRemovedBudget
		pressureBeforeDelivery := removed.Cause == approvalplan.BodiesRemovedBudget && job.FirstDeliveredAt == nil
		if hasBodies || !hadBodies || unknownCause || pressureBeforeDelivery {
			return ErrReportAuthLost
		}
	}
	if final != (job.FinalAt != nil) {
		return ErrReportAuthLost
	}
	if job.ClaimToken == "" {
		if !final || job.Outcome == nil && job.ReportResult == nil {
			return ErrReportAuthLost
		}
		if hasBodies {
			return ErrReportAuthLost
		}
		return nil
	}
	raw, err := hex.DecodeString(job.ClaimToken)
	if err != nil || len(raw) != 32 {
		return ErrReportAuthLost
	}
	var token [32]byte
	copy(token[:], raw)
	if approvalplan.ClaimTokenHash(token) != job.Draft.ExecutorClaimTokenHash {
		return ErrReportAuthLost
	}
	return nil
}

// validateStepResult accepts only exit-code shapes produced by jobplan's runner
// or approvalplan.NoOutputResult during recovery and pre-dispatch refusal.
func validateStepResult(result approvalplan.StepResult, route approvalplan.Route) error {
	exit := result.ExitCode
	allowed := map[approvalplan.StepStatus]bool{
		approvalplan.StepSucceeded:         exit != nil && *exit == 0,
		approvalplan.StepFailed:            exit != nil && *exit > 0,
		approvalplan.StepFailedNotStarted:  exit == nil || route == approvalplan.RouteUnsignedRead && *exit == 77,
		approvalplan.StepIndeterminate:     exit == nil,
		approvalplan.StepExpiredUnexecuted: exit == nil,
		approvalplan.StepStaleTarget:       exit == nil,
	}
	if !allowed[result.Status] {
		return ErrReportAuthLost
	}
	return nil
}
