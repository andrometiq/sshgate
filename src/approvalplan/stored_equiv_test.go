package approvalplan_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
)

// rewound is job and its earlier states: each prefix of its step results,
// with and without the next step's marker, before any job-level slot.
func rewound(job ap.R2) []ap.R2 {
	out := []ap.R2{job}
	tok := st.Token(job.RequestID)
	for k := range job.Steps {
		for _, marked := range []bool{false, true} {
			j := job
			j.Outcome, j.ReportResult, j.FirstDeliveredAt, j.BodiesRemoved, j.FinalAt = nil, nil, nil, nil, nil
			j.ClaimToken = hex.EncodeToString(tok[:])
			j.Steps = slices.Clone(job.Steps)
			for i := k; i < len(j.Steps); i++ {
				j.Steps[i] = ap.JobStep{Ordinal: i + 1}
			}
			if marked {
				j.Steps[k].Marker = job.Steps[k].Marker
			}
			out = append(out, j)
		}
	}
	return out
}

func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.IntN(256))
	}
	return b
}

// outputResult is a result with random bodies, some empty, some truncated.
func outputResult(rng *rand.Rand, r ap.StepResult) ap.StepResult {
	r.Stdout, r.Stderr = randomBytes(rng, rng.IntN(300)), randomBytes(rng, rng.IntN(3)*rng.IntN(40))
	r.StdoutBytes, r.StderrBytes = int64(len(r.Stdout)), int64(len(r.Stderr))
	if r.Truncated = rng.IntN(5) == 0; r.Truncated {
		r.StdoutBytes += int64(rng.IntN(1000))
	}
	r.StdoutSHA256, r.StderrSHA256 = digest(r.Stdout), digest(r.Stderr)
	return r
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// withOutput gives most retained results of job output bodies.
func withOutput(rng *rand.Rand, job ap.R2) ap.R2 {
	job.Steps = slices.Clone(job.Steps)
	for i, s := range job.Steps {
		if s.Result != nil && job.BodiesRemoved == nil && !s.Result.BodiesUnstorable && rng.IntN(4) > 0 {
			r := outputResult(rng, *s.Result)
			job.Steps[i].Result = &r
		}
	}
	return job
}

// modelJobs is the A1b model's job records over a few seeds and their
// earlier states, given output bodies; only records EncodeR2 accepts, and
// one in four of those that hold no step result.
func modelJobs(t *testing.T, rng *rand.Rand) []ap.R2 {
	t.Helper()
	var out []ap.R2
	for seed := range uint64(5) {
		m := st.NewModel(seed)
		if err := m.Run(250); err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		keys := make([]string, 0, len(m.Exec.Jobs))
		for key := range m.Exec.Jobs {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			for _, job := range rewound(m.Exec.Jobs[key]) {
				job = withOutput(rng, job)
				ran := slices.ContainsFunc(job.Steps, func(s ap.JobStep) bool { return s.Result != nil })
				if _, err := ap.EncodeR2(job); err == nil && (ran || rng.IntN(4) == 0) {
					out = append(out, job)
				}
			}
		}
	}
	return out
}

func verified(job ap.R2) []ap.VerifiedBody {
	var out []ap.VerifiedBody
	for _, s := range job.Steps {
		if s.Result != nil {
			out = append(out, ap.VerifyBody(s.Result.Stdout), ap.VerifyBody(s.Result.Stderr))
		}
	}
	return out
}

// commands is every job command, the step commands at every ordinal and one
// past, with a fresh result and one whose body is not its digest's.
func commands(rng *rand.Rand, job ap.R2) ([]ap.JobCommand, []ap.VerifiedBody) {
	cmds := []ap.JobCommand{
		ap.SignerAck{PlanHash: job.SignerAck}, ap.SignerAck{PlanHash: hex.EncodeToString(randomBytes(rng, 32))},
		ap.SetOutcome{Outcome: ap.JobOutcome{Kind: ap.OutcomeCanceled}},
		ap.SetOutcome{Outcome: ap.JobOutcome{Kind: ap.OutcomeAdopted, Class: ap.ClassSucceeded}},
		ap.SettleReport{Result: ap.ReportResult{State: ap.ReportAcked}},
		ap.SettleReport{Result: ap.ReportResult{State: ap.ReportRefused, Code: ap.CodeInvalidReport}},
		ap.MarkDelivered{}, ap.DropToken{},
		ap.RemoveBodies{Cause: ap.BodiesRemovedAge}, ap.RemoveBodies{Cause: ap.BodiesRemovedBudget}, ap.RemoveBodies{Cause: "other"},
	}
	var bodies []ap.VerifiedBody
	exit := 0
	for k := 1; k <= len(job.Steps)+1; k++ {
		fresh := outputResult(rng, ap.StepResult{Status: ap.StepSucceeded, ExitCode: &exit})
		bodies = append(bodies, ap.VerifyBody(fresh.Stdout), ap.VerifyBody(fresh.Stderr))
		forged := fresh
		forged.Stdout = append(slices.Clone(fresh.Stdout), 'x')
		forged.StdoutBytes++
		cmds = append(cmds, ap.MarkStep{Ordinal: k}, ap.RecordResult{Ordinal: k, Result: fresh}, ap.RecordResult{Ordinal: k, Result: forged})
	}
	return cmds, bodies
}

// TestApplyJobVerifiedEquivalence applies every command to the A1b model's
// job records and checks that ApplyJobVerified answers and commits exactly
// what ApplyJob does, given all the bodies verified, half of them, or none
// (one set at random per command). It also round-trips each record through
// the stored codec.
func TestApplyJobVerifiedEquivalence(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(5, 9))
	jobs := modelJobs(t, rng)
	compared, changed, refused, withBodies := 0, 0, 0, 0
	for _, job := range jobs {
		bodies := verified(job)
		if checkStored(t, job, bodies) {
			withBodies++
		}
		base := job.CreatedAt
		if job.FinalAt != nil {
			base = *job.FinalAt
		}
		cmds, cmdBodies := commands(rng, job)
		all := append(slices.Clone(bodies), cmdBodies...)
		for _, now := range []ap.Now{{Wall: base.Add(time.Minute), Elapsed: time.Hour}, {Wall: base.Add(8 * 24 * time.Hour), Elapsed: 200 * time.Hour}} {
			for _, cmd := range cmds {
				want, wantAns := ap.ApplyJob(job, cmd, now, st.Epoch(9))
				set := [][]ap.VerifiedBody{all, all[:len(all)/2], nil}[rng.IntN(3)]
				got, gotAns := ap.ApplyJobVerified(job, cmd, now, st.Epoch(9), set)
				if gotAns != wantAns || !bytes.Equal(canonical(t, got), canonical(t, want)) {
					t.Fatalf("%T on %s: ApplyJobVerified %+v, ApplyJob %+v", cmd, job.RequestID, gotAns, wantAns)
				}
				compared++
				if wantAns.Changed {
					changed++
				} else if wantAns.Refused != "" {
					refused++
				}
			}
		}
	}
	t.Logf("%d records (%d with bodies), %d comparisons, %d commits, %d refusals", len(jobs), withBodies, compared, changed, refused)
	if len(jobs) < 250 || withBodies < 100 || changed < 1000 || refused < 5000 {
		t.Fatal("the generated records cover too little")
	}
}

func canonical(t *testing.T, job ap.R2) []byte {
	t.Helper()
	b, err := ap.Canonical(job)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkStored round-trips job through the stored codec and pins
// R2EncodedSize to EncodeR2's length. It reports whether job holds a body.
func checkStored(t *testing.T, job ap.R2, bodies []ap.VerifiedBody) bool {
	t.Helper()
	full, err := ap.EncodeR2(job)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := ap.EncodeR2Stored(job, bodies, nil)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ap.DecodeR2Stored(stored)
	if err != nil {
		t.Fatal(err)
	}
	byDigest := map[string]ap.VerifiedBody{}
	var lengths []int
	for _, v := range bodies {
		byDigest[v.Digest()] = v
		lengths = append(lengths, v.Len())
	}
	refs := ap.StoredBodies(facts)
	for _, ref := range refs {
		if err := ap.CheckStoredBody(facts, ref, byDigest[ref.Digest]); err != nil {
			t.Fatalf("%s %+v: %v", job.RequestID, ref, err)
		}
	}
	back, err := ap.AttachBodies(facts, bodies)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canonical(t, back), full) {
		t.Fatalf("%s: the stored form does not rebuild the record", job.RequestID)
	}
	if n, err := ap.R2EncodedSize(facts, lengths); err != nil || n != int64(len(full)) {
		t.Fatalf("%s: R2EncodedSize = %d, %v; EncodeR2 is %d bytes", job.RequestID, n, err, len(full))
	}
	return len(refs) > 0
}
