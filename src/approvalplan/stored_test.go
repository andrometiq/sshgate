package approvalplan

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bodiesJob is the three-step mixed-batch job whose first results hold the
// given stdout and stderr bodies, a pair per step.
func bodiesJob(t testing.TB, bodies ...[]byte) R2 {
	t.Helper()
	d := *fixtures()[1].draft
	h, err := DraftHash(d)
	if err != nil {
		t.Fatal(err)
	}
	job := R2{Version: R2Version, RequestID: d.RequestID, InputHash: digestA, Draft: d, DraftHash: h, CreatedAt: t0,
		Reservation: int64(R2Reservation(d, PermittedOutputBytes(d))), Steps: []JobStep{{Ordinal: 1}, {Ordinal: 2}, {Ordinal: 3}}}
	for i := 0; i+1 < len(bodies); i += 2 {
		job.Steps[i/2].Result = retained(bodies[i], bodies[i+1])
	}
	return job
}

// verifiedOf verifies every inline body of job.
func verifiedOf(job R2) []VerifiedBody {
	var out []VerifiedBody
	for _, s := range job.Steps {
		if s.Result != nil {
			out = append(out, VerifyBody(s.Result.Stdout), VerifyBody(s.Result.Stderr))
		}
	}
	return out
}

func storeAndDecode(t *testing.T, job R2, bodies []VerifiedBody, lost []int) ([]byte, R2) {
	t.Helper()
	stored, err := EncodeR2Stored(job, bodies, lost)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := DecodeR2Stored(stored)
	if err != nil {
		t.Fatal(err)
	}
	return stored, facts
}

func TestStoredWorstCaseRoundTrip(t *testing.T) {
	t.Parallel()
	job := worstJob(t)
	full, err := EncodeR2(job)
	if err != nil {
		t.Fatal(err)
	}
	body := job.Steps[0].Result.Stdout
	bodies := []VerifiedBody{VerifyBody(body)}
	stored, facts := storeAndDecode(t, job, bodies, nil)
	if bytes.Contains(stored, []byte(`"stdout":`)) || bytes.Contains(stored, []byte(`"stderr":`)) || len(stored) > R2NonBodyMax {
		t.Fatalf("the stored form (%d bytes) holds a body or exceeds R2NonBodyMax", len(stored))
	}
	refs := StoredBodies(facts)
	if len(refs) != 2*len(job.Steps) {
		t.Fatalf("%d referenced bodies, want %d", len(refs), 2*len(job.Steps))
	}
	lengths := make([]int, len(refs))
	for i, ref := range refs {
		if err := CheckStoredBody(facts, ref, bodies[0]); err != nil {
			t.Fatalf("%+v: %v", ref, err)
		}
		lengths[i] = len(body)
	}
	back, err := AttachBodies(facts, bodies)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := EncodeR2(back); err != nil || !bytes.Equal(again, full) {
		t.Fatalf("the stored form and its bodies do not rebuild the record byte-exactly: %v", err)
	}
	for name, f := range map[string]R2{"facts": facts, "full record": job} {
		if n, err := R2EncodedSize(f, lengths); err != nil || n != int64(len(full)) {
			t.Fatalf("R2EncodedSize(%s) = %d, %v; EncodeR2 is %d bytes", name, n, err, len(full))
		}
	}
}

// The frozen r2-write golden is the full form; its stored form is the same
// bytes without the one body.
func TestStoredFormOfTheGolden(t *testing.T) {
	t.Parallel()
	golden, err := os.ReadFile(filepath.Join("testdata", "r2-write.json"))
	if err != nil {
		t.Fatal(err)
	}
	job, err := DecodeR2(golden)
	if err != nil {
		t.Fatal(err)
	}
	bodies := verifiedOf(job)
	stored, facts := storeAndDecode(t, job, bodies, nil)
	if want := bytes.Replace(golden, []byte(`,"stdout":"b2sgPP8+Cg=="`), nil, 1); !bytes.Equal(stored, want) {
		t.Fatalf("stored form\n got %s\nwant %s", stored, want)
	}
	if n, err := R2EncodedSize(facts, []int{len(job.Steps[0].Result.Stdout)}); err != nil || n != int64(len(golden)) {
		t.Fatalf("R2EncodedSize = %d, %v; the golden is %d bytes", n, err, len(golden))
	}
	back, err := AttachBodies(facts, bodies)
	if err != nil || !bytes.Equal(mustCanon(t, back), golden) {
		t.Fatalf("AttachBodies does not rebuild the golden: %v", err)
	}
	// A record with no retained body is the same bytes in both forms.
	none := bodiesJob(t)
	none.Steps[0].Result = &StepResult{Status: StepSucceeded, StdoutSHA256: emptySHA256, StderrSHA256: emptySHA256}
	full, err := EncodeR2(none)
	if err != nil {
		t.Fatal(err)
	}
	if stored, _ := storeAndDecode(t, none, nil, nil); !bytes.Equal(stored, full) {
		t.Fatal("a record without bodies differs between the two forms")
	}
}

func TestR2EncodedSizeIsTheEncodedLength(t *testing.T) {
	t.Parallel()
	for n := range 40 {
		m := n * 7 % 13
		job := bodiesJob(t, bytes.Repeat([]byte("<"), n), bytes.Repeat([]byte{0xff}, m), []byte("x"), nil)
		full, err := EncodeR2(job)
		if err != nil {
			t.Fatal(err)
		}
		_, facts := storeAndDecode(t, job, verifiedOf(job), nil)
		if got, err := R2EncodedSize(facts, []int{n, m, 1, 0}); err != nil || got != int64(len(full)) {
			t.Fatalf("bodies %d and %d: R2EncodedSize = %d, %v; EncodeR2 is %d bytes", n, m, got, err, len(full))
		}
	}
	// R2FinalCharge sizes placeholders it never validates.
	charge := worstJob(t)
	charge.BodiesRemoved = &BodiesRemoved{Cause: strings.Repeat("x", MaxReasonTokenBytes)}
	lengths := make([]int, 2*len(charge.Steps))
	for i := range lengths {
		lengths[i] = len(charge.Steps[0].Result.Stdout)
	}
	if got, err := R2EncodedSize(charge, lengths); err != nil || got != int64(len(mustCanon(t, charge))) {
		t.Fatalf("R2EncodedSize of a charge record = %d, %v; want %d", got, err, len(mustCanon(t, charge)))
	}
}

// TestStoredSizeRefusalMatchesEncodeR2 probes each record's reservation at its
// encoded length. Normally the reservation floor keeps request_too_large out
// of reach and both encoders refuse the low probes as invalid; under the
// sshgate_sizefault reservation overlay (src/executor/README.md) both refuse
// request_too_large at exactly the same reservation.
func TestStoredSizeRefusalMatchesEncodeR2(t *testing.T) {
	t.Parallel()
	tooLarge := 0
	for _, job := range []R2{worstJob(t), bodiesJob(t, bytes.Repeat([]byte("<"), 4096), []byte("e"), nil, []byte("x"))} {
		full := mustCanon(t, job)
		bodies := verifiedOf(job)
		for _, r := range []int64{int64(len(full)) - 1, int64(len(full)), int64(len(full)) + 1} {
			probe := job
			probe.Reservation = r
			_, errFull := EncodeR2(probe)
			_, errStored := EncodeR2Stored(probe, bodies, nil)
			if codeOf(errFull) != codeOf(errStored) {
				t.Fatalf("reservation %d (encoded %d): EncodeR2 = %v, EncodeR2Stored = %v", r, len(full), errFull, errStored)
			}
			if codeOf(errStored) == CodeRequestTooLarge {
				tooLarge++
			}
		}
	}
	t.Logf("%d probes refused request_too_large", tooLarge)
}

func TestStoredRefusals(t *testing.T) {
	t.Parallel()
	body := []byte("ok <\xff>\n")
	job := bodiesJob(t, body, []byte("warn\n"))
	bodies := verifiedOf(job)
	_, facts := storeAndDecode(t, job, bodies, nil)

	// The stored encoder takes no body it has not verified.
	other := VerifyBody([]byte("other"))
	for name, set := range map[string][]VerifiedBody{
		"no verified bodies": nil,
		"another body":       {other, bodies[1]},
		"one of two":         bodies[1:],
	} {
		if _, err := EncodeR2Stored(job, set, nil); err == nil {
			t.Errorf("%s: EncodeR2Stored accepted it", name)
		}
	}
	if _, err := EncodeR2Stored(facts, bodies, nil); err == nil {
		t.Error("EncodeR2Stored accepted a record whose retained bodies are missing")
	}

	// The stored form holds no body inline, and its counts and digests must
	// fit some body within the cap.
	full, err := EncodeR2(job)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeR2Stored(full); codeOf(err) != CodeRecordCorrupt {
		t.Errorf("an inline body: DecodeR2Stored = %v", err)
	}
	streamCap := StreamOutputCap(job.Draft)
	for name, f := range map[string]func(*StepResult){
		"over the cap":                       func(r *StepResult) { r.StdoutBytes = streamCap + 1 },
		"empty digest with a count":          func(r *StepResult) { r.StdoutSHA256 = emptySHA256 },
		"no count with a body digest":        func(r *StepResult) { r.StdoutBytes = 0 },
		"truncated to nothing with a digest": func(r *StepResult) { r.Truncated, r.StdoutBytes, r.StderrBytes = true, 0, 5 },
	} {
		bad := withOwnResults(facts)
		f(bad.Steps[0].Result)
		if _, err := DecodeR2Stored(mustCanon(t, bad)); codeOf(err) != CodeRecordCorrupt {
			t.Errorf("%s: DecodeR2Stored = %v", name, err)
		}
	}
	// An untruncated count is its body's length, so the job's output bound
	// holds over the counts.
	worst := worstJob(t)
	_, worstFacts := storeAndDecode(t, worst, []VerifiedBody{VerifyBody(worst.Steps[0].Result.Stdout)}, nil)
	for counts, want := range map[int64]Code{int64(len(worst.Steps[0].Result.Stdout)): "", MaxStreamOutputBytes: CodeRecordCorrupt} {
		j := withOwnResults(worstFacts)
		for _, s := range j.Steps {
			s.Result.Truncated, s.Result.StdoutBytes, s.Result.StderrBytes = false, counts, counts
		}
		if _, err := DecodeR2Stored(mustCanon(t, j)); codeOf(err) != want || want != "" && fieldOf(err) != "r2.steps" {
			t.Errorf("untruncated counts of %d: DecodeR2Stored = %v", counts, err)
		}
	}
	if _, err := DecodeR2Stored(make([]byte, R2Max+1)); codeOf(err) != CodeRecordCorrupt {
		t.Error("an oversized stored record was not refused")
	}

	// A body file must be the body the record names.
	ref := StoredBodies(facts)[0]
	if err := CheckStoredBody(facts, ref, bodies[0]); err != nil {
		t.Fatal(err)
	}
	if err := CheckStoredBody(facts, ref, VerifyBody([]byte("ok >\xff<\n"))); err == nil {
		t.Error("a body file with another digest was accepted")
	}
	if err := CheckStoredBody(facts, StoredBody{Ordinal: 3, Digest: ref.Digest}, bodies[0]); err == nil {
		t.Error("a body for a step without a result was accepted")
	}
	// A record that stores facts no body file can meet: a 9-byte untruncated
	// count under the digest of 7 bytes, or 7 kept bytes over a 4-byte cap.
	miscount := withOwnResults(facts)
	miscount.Steps[0].Result.StdoutBytes = 9
	capped := smallCapJob(t, 4)
	capped.Steps[0].Result = &StepResult{Status: StepSucceeded, Truncated: true, StdoutBytes: 100, StdoutSHA256: sha256Hex(string(body)), StderrSHA256: emptySHA256}
	for name, j := range map[string]R2{"count": miscount, "cap": capped} {
		f, err := DecodeR2Stored(mustCanon(t, j))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := CheckStoredBody(f, StoredBodies(f)[0], bodies[0]); err == nil {
			t.Errorf("%s: a body file the record cannot hold was accepted", name)
		}
	}
	if _, err := AttachBodies(facts, bodies[1:]); err == nil {
		t.Error("AttachBodies without a named body succeeded")
	}
}

func TestVerifiedBodyIsAPrivateCopy(t *testing.T) {
	t.Parallel()
	src := []byte("secret\n")
	v := VerifyBody(src)
	src[0] = 'X'
	out := v.Bytes()
	out[1] = 'Y'
	if v.Digest() != sha256Hex("secret\n") || string(v.Bytes()) != "secret\n" || v.Len() != 7 {
		t.Fatal("a VerifiedBody changed with the caller's slice or its copy")
	}
	job := bodiesJob(t, []byte("secret\n"), nil)
	_, facts := storeAndDecode(t, job, []VerifiedBody{v}, nil)
	loaded, err := AttachBodies(facts, []VerifiedBody{v})
	if err != nil {
		t.Fatal(err)
	}
	loaded.Steps[0].Result.Stdout[0] = 'Z'
	if string(v.Bytes()) != "secret\n" {
		t.Fatal("changing a loaded body changed the verified body")
	}
	if _, err := EncodeR2Stored(loaded, []VerifiedBody{v}, nil); err == nil {
		t.Error("the stored encoder accepted a changed loaded body")
	}
	if _, ans := ApplyJobVerified(loaded, MarkStep{Ordinal: 2}, Now{Wall: t0}, epochA, []VerifiedBody{v}); ans.Refused == "" {
		t.Error("a transition accepted a changed loaded body")
	}
}

func TestApplyJobVerifiedRefusesChangedBodies(t *testing.T) {
	t.Parallel()
	body := []byte("ok <\xff>\n")
	job := bodiesJob(t, body, nil)
	verified := []VerifiedBody{VerifyBody(body)}
	now := Now{Wall: t0.Add(time.Minute)}
	second := []byte("step two\n")
	next := retained(second, nil)
	verified2 := append(verified, VerifyBody(second))
	if _, ans := ApplyJobVerified(job, RecordResult{Ordinal: 2, Result: *next}, now, epochA, verified2); !ans.Changed {
		t.Fatalf("a verified result was refused: %+v", ans)
	}

	// A carried result whose body changed under its digest.
	changed := withOwnResults(job)
	changed.Steps[0].Result.Stdout = []byte("ok >\xff<\n")
	for _, cmd := range []JobCommand{MarkStep{Ordinal: 2}, RecordResult{Ordinal: 2, Result: *next}} {
		_, plain := ApplyJob(changed, cmd, now, epochA)
		_, ans := ApplyJobVerified(changed, cmd, now, epochA, verified2)
		if ans.Refused == "" || ans != plain {
			t.Errorf("%T on a changed carried body: %+v, ApplyJob %+v", cmd, ans, plain)
		}
	}
	// A new result whose bytes differ from the verified body of its digest.
	forged := *next
	forged.Stdout = []byte("step tw0\n")
	if _, ans := ApplyJobVerified(job, RecordResult{Ordinal: 2, Result: forged}, now, epochA, verified2); ans.Refused == "" {
		t.Error("a result differing from its verified body was accepted")
	}

	// The skip is real: a verified value is trusted without hashing. Only
	// this package can build one whose digest is not its body's.
	trusted := VerifiedBody{body: []byte("step tw0\n"), digest: next.StdoutSHA256}
	if _, ans := ApplyJobVerified(job, RecordResult{Ordinal: 2, Result: forged}, now, epochA, append(verified, trusted)); !ans.Changed {
		t.Errorf("a verified body was hashed again: %+v", ans)
	}
	if _, ans := ApplyJob(job, RecordResult{Ordinal: 2, Result: forged}, now, epochA); ans.Refused == "" {
		t.Error("ApplyJob accepted a body that is not its digest's")
	}
}

func TestLostView(t *testing.T) {
	t.Parallel()
	first, second := []byte("first\n"), []byte("second\n")
	job := bodiesJob(t, first, []byte("err\n"), second, nil)
	all := verifiedOf(job)
	committed, _ := storeAndDecode(t, job, all, nil)

	view := LostView(job, []int{1})
	r, kept := view.Steps[0].Result, job.Steps[0].Result
	if !r.BodiesUnstorable || r.Stdout != nil || r.Stderr != nil || r.StdoutSHA256 != kept.StdoutSHA256 || r.StderrBytes != kept.StderrBytes {
		t.Fatalf("the lost result reads %+v", r)
	}
	if kept.BodiesUnstorable || kept.Stdout == nil {
		t.Fatal("LostView changed the job it was given")
	}
	// A commit on the view records the loss: the lost result is stored as
	// bodies_unstorable, sizes and digests kept, and names no file.
	rest := []VerifiedBody{VerifyBody(second)}
	next, ans := ApplyJobVerified(view, MarkStep{Ordinal: 3}, Now{Wall: t0}, epochA, rest)
	if !ans.Changed {
		t.Fatal(ans)
	}
	stored, facts := storeAndDecode(t, next, rest, []int{1})
	got := facts.Steps[0].Result
	if !got.BodiesUnstorable || got.StdoutSHA256 != kept.StdoutSHA256 || got.StderrBytes != kept.StderrBytes || len(StoredBodies(facts)) != 1 {
		t.Fatalf("a commit on the lost view stored %+v, %d bodies", got, len(StoredBodies(facts)))
	}
	if bytes.Equal(stored, committed) {
		t.Fatal("the lost view encoded as committed")
	}
	// The recorded loss needs no lost set from then on.
	loadedNext, err := AttachBodies(facts, rest)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := EncodeR2Stored(loadedNext, rest, nil); err != nil || !bytes.Equal(again, stored) {
		t.Fatalf("the recorded loss does not round-trip: %v", err)
	}
	// A lost result names no body file, so the view loads with only the
	// bodies still on disk.
	committedFacts, err := DecodeR2Stored(committed)
	if err != nil {
		t.Fatal(err)
	}
	lostFacts := LostView(committedFacts, []int{1})
	loaded, err := AttachBodies(lostFacts, rest)
	if err != nil || len(StoredBodies(lostFacts)) != 1 || !bytes.Equal(loaded.Steps[1].Result.Stdout, second) || loaded.Steps[0].Result.Stdout != nil {
		t.Fatalf("the lost view names %d bodies and loads with %v", len(StoredBodies(lostFacts)), err)
	}
	// lost must name a result the view shows unstorable.
	for name, c := range map[string]struct {
		job  R2
		lost []int
	}{
		"retained":  {job, []int{1}},
		"no result": {view, []int{1, 3}},
		"zero":      {view, []int{0}},
		"past":      {view, []int{1, 9}},
	} {
		if _, err := EncodeR2Stored(c.job, all, c.lost); err == nil {
			t.Errorf("%s: EncodeR2Stored accepted lost %v", name, c.lost)
		}
	}
}

// A lost result's counts leave the output total once the loss is
// recorded, so later output up to the job's cap still decodes at startup.
func TestLostBodyThenOutputToTheCap(t *testing.T) {
	t.Parallel()
	job := worstJob(t)
	mib := 1 << 20
	if PermittedOutputBytes(job.Draft) != int64(8*mib) || StreamOutputCap(job.Draft) != int64(mib) {
		t.Fatal("worstJob no longer holds 8 MiB in 1 MiB streams")
	}
	var verified []VerifiedBody
	for i := range job.Steps {
		var out []byte
		if i < 9 { // step 1, then lost; steps 2-9 fill the 8 MiB the view leaves
			out = bytes.Repeat([]byte{byte('a' + i)}, mib)
		}
		r := retained(out, nil)
		r.Status, r.ExitCode = job.Steps[i].Result.Status, job.Steps[i].Result.ExitCode
		job.Steps[i].Result = r
		if i >= 1 && len(out) > 0 {
			verified = append(verified, VerifyBody(out))
		}
	}
	stored, err := EncodeR2Stored(LostView(job, []int{1}), verified, []int{1})
	if err != nil {
		t.Fatalf("EncodeR2Stored refused the view: %v", err)
	}
	facts, err := DecodeR2Stored(stored)
	if err != nil {
		t.Fatalf("EncodeR2Stored wrote a record DecodeR2Stored refuses: %v", err)
	}
	if !facts.Steps[0].Result.BodiesUnstorable || facts.Steps[0].Result.StdoutBytes != int64(mib) {
		t.Fatal("the loss was not recorded with its counts")
	}
}
