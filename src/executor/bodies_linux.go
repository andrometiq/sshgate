//go:build linux

package executor

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/internal/securestate"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"golang.org/x/sys/unix"
)

// Output bodies live in executor-bodies/, one raw file per retained,
// non-empty stream, durable before the record that names them by digest
// (C2-bodyfile §2-§7). The record keeps every fact; a body file decides nothing.

// BodyCounts are the body store's counters, beside SA-8's quarantined count.
type BodyCounts struct {
	DiskRefusals   int   // bodies not stored for ENOSPC or EDQUOT; their results read bodies_unstorable
	Lost           int   // bodies found missing or damaged at startup
	UnlinkFailures int   // failed attempts to unlink a pending file; each stays pending
	PendingFiles   int   // files waiting to be unlinked
	PendingBytes   int64 // their bytes, still charged
}

type stagedBody struct {
	name    string
	ordinal int
	body    ap.VerifiedBody
}

// maxBodyFiles bounds the body directory's listing: two streams per step.
const maxBodyFiles = ap.ExecutorJobFiles * 2 * ap.MaxSteps

// bodyName is b-<the job key's base32>-<ordinal>-<o|e>-<SHA-256 of the body>.
func bodyName(key string, ref ap.StoredBody) string {
	stream := "o"
	if ref.Stderr {
		stream = "e"
	}
	return fmt.Sprintf("b-%s-%02d-%s-%s", strings.TrimPrefix(key, "j-"), ref.Ordinal, stream, ref.Digest)
}

// bodyKey is the job key of a well-formed body name.
func bodyKey(name string) (string, bool) {
	parts := strings.Split(name, "-")
	if len(parts) != 5 || parts[0] != "b" || len(parts[4]) != 64 || strings.Trim(parts[4], "0123456789abcdef") != "" {
		return "", false
	}
	key := "j-" + parts[1]
	ordinal, err := strconv.Atoi(parts[2])
	ok := validJobKey(key) && err == nil && ordinal >= 1 && ordinal <= ap.MaxSteps && (parts[3] == "o" || parts[3] == "e")
	return key, ok && bodyName(key, ap.StoredBody{Ordinal: ordinal, Stderr: parts[3] == "e", Digest: parts[4]}) == name
}

func (s *JobStore) bodyAvailableLocked() error {
	if s.bodyPoisoned {
		return securestate.ErrCommitUncertain
	}
	if s.bodyClosed {
		return securestate.ErrClosed
	}
	return nil
}

func (s *JobStore) setStagedLocked(key string, staged []stagedBody) {
	if len(staged) == 0 {
		delete(s.staged, key)
		return
	}
	s.staged[key] = staged
}

func (s *JobStore) addPendingLocked(name string, size int64) {
	if _, ok := s.pending[name]; !ok {
		s.pending[name] = size
		s.pendingBytes += size
	}
}

// isDiskRefusal reports ENOSPC or EDQUOT before a body's rename: nothing was
// installed, so its result may commit without bodies (§3).
func isDiskRefusal(err error) bool {
	return err != nil && !errors.Is(err, securestate.ErrCommitUncertain) && (errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT))
}

// StageBodies makes the result's retained bodies durable, each in its own
// file, before the result commits. It holds no executor lock: each body is
// copied and hashed once (ap.VerifyBody), written, then indexed for Commit.
// job supplies the ID and the draft's stream cap; Commit validates again.
// A body over the cap returns securestate.ErrTooLarge and a disk refusal its
// errno; both leave the result to commit without bodies. An uncertain write
// poisons the store.
func (s *JobStore) StageBodies(job ap.R2, ordinal int, result ap.StepResult) error {
	if ordinal < 1 || ordinal > len(job.Steps) {
		return fmt.Errorf("executor: no step %d to stage", ordinal)
	}
	if result.BodiesUnstorable {
		return nil
	}
	key := ap.JobKey(job.RequestID)
	limit := ap.StreamOutputCap(job.Draft)
	streams := []struct {
		ref  ap.StoredBody
		body []byte
	}{{ap.StoredBody{Ordinal: ordinal, Digest: result.StdoutSHA256}, result.Stdout}, {ap.StoredBody{Ordinal: ordinal, Stderr: true, Digest: result.StderrSHA256}, result.Stderr}}
	for _, stream := range streams {
		if len(stream.body) == 0 {
			continue
		}
		if int64(len(stream.body)) > limit {
			return fmt.Errorf("%w: step %d body is %d bytes; its cap is %d", securestate.ErrTooLarge, ordinal, len(stream.body), limit)
		}
		verified := ap.VerifyBody(stream.body)
		if verified.Digest() != stream.ref.Digest {
			return fmt.Errorf("executor: step %d body does not match its digest", ordinal)
		}
		name := bodyName(key, stream.ref)
		s.bodyMu.Lock()
		err := s.bodyAvailableLocked()
		s.bodyMu.Unlock()
		if err != nil {
			return err
		}
		err = s.bodyUpdate(func(tx *securestate.Transaction) error { return tx.WriteFile(name, verified.Bytes(), int(limit)) })
		if err = s.indexStaged(key, stagedBody{name: name, ordinal: ordinal, body: verified}, err); err != nil {
			return err
		}
	}
	return nil
}

func (s *JobStore) indexStaged(key string, staged stagedBody, err error) error {
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	switch {
	case errors.Is(err, securestate.ErrCommitUncertain):
		s.bodyPoisoned = true
		return err
	case isDiskRefusal(err):
		s.counts.DiskRefusals++
		s.logf("executor: %s step %d: body not stored (%v); the result commits without its bodies", staged.name, staged.ordinal, err)
		return err
	case err != nil:
		return err
	}
	// An owner stop or a poisoned store refuses the result commit; the file
	// is unreferenced and the next startup sweeps it.
	if err := s.bodyAvailableLocked(); err != nil {
		return err
	}
	list := slices.DeleteFunc(slices.Clone(s.staged[key]), func(b stagedBody) bool { return b.name == staged.name })
	s.setStagedLocked(key, append(list, staged))
	return nil
}

// DrainBodies unlinks the pending files in one batch with one directory
// fsync, holding only the body store's locks. A definite failure leaves its
// file pending, counted and logged, to be retried; an uncertain one poisons
// the store and is returned.
func (s *JobStore) DrainBodies() error {
	s.bodyMu.Lock()
	err := s.bodyAvailableLocked()
	names := make([]string, 0, len(s.pending))
	for name := range s.pending {
		names = append(names, name)
	}
	s.bodyMu.Unlock()
	if err != nil || len(names) == 0 {
		return err
	}
	slices.Sort(names)
	removed := names
	err = s.bodyUpdate(func(tx *securestate.Transaction) error { return tx.RemoveNames(names) })
	failed := map[string]error{}
	if err != nil && !errors.Is(err, securestate.ErrCommitUncertain) {
		// Nothing was unlinked. One at a time, so a bad file holds back no other.
		removed = nil
		err = s.bodyUpdate(func(tx *securestate.Transaction) error {
			for _, name := range names {
				switch err := tx.Remove(name); {
				case err == nil, errors.Is(err, securestate.ErrNotFound):
					removed = append(removed, name)
				case errors.Is(err, securestate.ErrCommitUncertain):
					return err
				default:
					failed[name] = err
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, securestate.ErrCommitUncertain) {
			for _, name := range names {
				if !slices.Contains(removed, name) {
					failed[name] = err
				}
			}
			err = nil
		}
	}
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	if errors.Is(err, securestate.ErrCommitUncertain) {
		s.bodyPoisoned = true
		return err
	}
	for _, name := range removed {
		if size, ok := s.pending[name]; ok {
			s.pendingBytes -= size
			delete(s.pending, name)
		}
	}
	for name, cause := range failed {
		s.counts.UnlinkFailures++
		s.logf("executor: %s: unlink failed (%v); it stays pending", name, cause)
	}
	return nil
}

// BodyCounts returns the counters.
func (s *JobStore) BodyCounts() BodyCounts {
	s.bodyMu.Lock()
	defer s.bodyMu.Unlock()
	counts := s.counts
	counts.PendingFiles, counts.PendingBytes = len(s.pending), s.pendingBytes
	return counts
}

// loadBodies verifies every body the records name, in one View, then removes
// every file no record names in one batch (§5). A missing, oversize or
// mismatched body makes its result read as bodies_unstorable; any other read
// error refuses startup. A quarantined job's files and a lost result's files
// are kept, and charged, until the job's files are deleted.
func (s *JobStore) loadBodies(l *Local, facts map[string]ap.R2) error {
	var names []string
	err := s.bodyDisk.View(func(tx *securestate.Transaction) error {
		var err error
		if names, err = tx.ListNames(maxBodyFiles); err != nil {
			return err
		}
		for _, name := range names {
			if _, ok := bodyKey(name); !ok {
				return fmt.Errorf("executor: unexpected body entry %q", name)
			}
		}
		for key, job := range facts {
			if err := s.verifyBodies(tx, key, job, names); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	var sweep []string
	for _, name := range names {
		key, _ := bodyKey(name)
		entry, ok := s.files[key]
		switch {
		case !ok || !entry.Quarantined && !referenced(key, facts[key], name):
			sweep = append(sweep, name)
		case entry.Quarantined || !slices.Contains(entry.names, name):
			var stat unix.Stat_t
			if err := unix.Fstatat(int(l.bodies.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if entry.kept == nil {
				entry.kept = make(map[string]int64)
				s.files[key] = entry
			}
			entry.kept[name] = stat.Size
			s.keptBytes += stat.Size
		}
	}
	if len(sweep) == 0 {
		return nil
	}
	return s.bodyDisk.Update(func(tx *securestate.Transaction) error { return tx.RemoveNames(sweep) })
}

func referenced(key string, job ap.R2, name string) bool {
	return slices.ContainsFunc(ap.StoredBodies(job), func(ref ap.StoredBody) bool { return bodyName(key, ref) == name })
}

// verifyBodies reads and checks one job's body files, then installs its entry,
// or quarantines the job if its record, read with its lost results, fails.
func (s *JobStore) verifyBodies(tx *securestate.Transaction, key string, job ap.R2, listed []string) error {
	limit := max(int(ap.StreamOutputCap(job.Draft)), 1)
	lost := map[int]bool{}
	type found struct {
		ref  ap.StoredBody
		name string
		body ap.VerifiedBody
	}
	var good []found
	for _, ref := range ap.StoredBodies(job) {
		name := bodyName(key, ref)
		reason := "missing"
		if _, ok := slices.BinarySearch(listed, name); ok {
			body, err := tx.ReadFile(name, limit)
			switch {
			case errors.Is(err, securestate.ErrTooLarge):
				reason = "over its cap"
			case errors.Is(err, securestate.ErrNotFound):
			case err != nil:
				return err
			default:
				verified := ap.VerifyBody(body)
				if err := ap.CheckStoredBody(job, ref, verified); err != nil {
					reason = err.Error()
				} else {
					reason = ""
					good = append(good, found{ref, name, verified})
				}
			}
		}
		if reason != "" {
			lost[ref.Ordinal] = true
			s.counts.Lost++
			s.logf("executor: %s: body lost (%s); step %d reads bodies_unstorable", name, reason, ref.Ordinal)
		}
	}
	entry := s.files[key]
	for k := range lost {
		entry.lost = append(entry.lost, k)
	}
	slices.Sort(entry.lost)
	var bodies []ap.VerifiedBody
	for _, f := range good {
		if !lost[f.ref.Ordinal] {
			bodies = append(bodies, f.body)
			entry.names = append(entry.names, f.name)
			entry.BodyLengths = append(entry.BodyLengths, f.body.Len())
		}
	}
	entry.bodies = bodies
	full, err := ap.AttachBodies(ap.LostView(job, entry.lost), bodies)
	if err != nil || validateStoredJob(full) != nil {
		s.files[key] = storedJob{JobFile: JobFile{Key: key, EncodedBytes: entry.EncodedBytes, Quarantined: true}}
		return nil
	}
	s.files[key] = entry
	return nil
}
