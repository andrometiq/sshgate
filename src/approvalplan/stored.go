package approvalplan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
)

// R2's stored form is its canonical encoding with every stdout and stderr
// body left out; each retained, non-empty body lives in a file of its own,
// written before the record that names it by digest. The record keeps every
// fact (design C2-bodyfile §2).

// VerifiedBody is one output body that approvalplan has hashed: a private
// copy of the bytes and their SHA-256. Only VerifyBody builds one, so a
// transition or the stored encoder that meets an equal body under the same
// digest need not hash it again.
type VerifiedBody struct {
	body   []byte
	digest string
}

// VerifyBody copies body and hashes the copy.
func VerifyBody(body []byte) VerifiedBody {
	own := bytes.Clone(body)
	sum := sha256.Sum256(own)
	return VerifiedBody{body: own, digest: hex.EncodeToString(sum[:])}
}

// Digest is the body's SHA-256 in lowercase hex.
func (v VerifiedBody) Digest() string { return v.digest }

// Len is the body's length in bytes.
func (v VerifiedBody) Len() int { return len(v.body) }

// Bytes returns a copy of the body.
func (v VerifiedBody) Bytes() []byte { return bytes.Clone(v.body) }

// verifiedSet maps a digest to the bytes VerifyBody hashed to it.
type verifiedSet map[string][]byte

func newVerifiedSet(bodies []VerifiedBody) verifiedSet {
	set := make(verifiedSet, len(bodies))
	for _, v := range bodies {
		if v.digest != "" {
			set[v.digest] = v.body
		}
	}
	return set
}

// holds reports whether body equals a verified body of digest, which proves
// the digest without hashing body.
func (s verifiedSet) holds(digest string, body []byte) bool {
	v, ok := s[digest]
	return ok && bytes.Equal(v, body)
}

// bodyCheck is how R2 validation proves a retained body. The zero value
// hashes every body. verified bodies are compared, not hashed; required
// refuses any other non-empty body; stored validates the stored form, whose
// bodies are not inline.
type bodyCheck struct {
	verified verifiedSet
	required bool
	stored   bool
}

// bodyBytes is how many raw bytes r's retained bodies are known to hold: the
// inline bodies, or in the stored form the counts of untruncated streams (a
// truncated body's length is known only from its file).
func (c bodyCheck) bodyBytes(r StepResult, bodiesRemoved bool) int64 {
	switch {
	case !c.stored:
		return int64(len(r.Stdout) + len(r.Stderr))
	case bodiesRemoved || r.BodiesUnstorable || r.Truncated:
		return 0
	}
	return r.StdoutBytes + r.StderrBytes
}

// storedFacts checks one retained stream of the stored form: no body inline,
// and a count and digest that a body within the stream cap can match. The
// empty body has no file, so its digest means a length of 0.
func storedFacts(field string, body []byte, count int64, digest string, truncated bool, streamCap int64) error {
	empty := digest == emptySHA256
	switch {
	case len(body) > 0:
		return invalid(field, "the stored form holds no body inline")
	case !truncated && (count > streamCap || (count == 0) != empty):
		return invalid(field+"_bytes", "%d cannot be the length of a body with this digest under the stream cap %d", count, streamCap)
	case truncated && !empty && count < 1:
		return invalid(field+"_bytes", "a truncated stream produced at least the byte it kept")
	}
	return nil
}

// withOwnResults is job with its steps and results copied, so the caller can
// change them.
func withOwnResults(job R2) R2 {
	job.Steps = slices.Clone(job.Steps)
	for i, s := range job.Steps {
		if s.Result != nil {
			r := *s.Result
			job.Steps[i].Result = &r
		}
	}
	return job
}

func storedForm(job R2) R2 {
	job = withOwnResults(job)
	for _, s := range job.Steps {
		if s.Result != nil {
			s.Result.Stdout, s.Result.Stderr = nil, nil
		}
	}
	return job
}

// bodyFieldBytes is what one non-empty body adds to an encoded record around
// its base64: `,"stdout":""`, or the same for stderr.
const bodyFieldBytes = len(`,"stdout":""`)

func encodedSize(storedBytes int, bodyLengths []int) int64 {
	n := int64(storedBytes)
	for _, l := range bodyLengths {
		if l > 0 {
			n += int64(bodyFieldBytes) + 4*((int64(l)+2)/3)
		}
	}
	return n
}

// R2EncodedSize is the length of the canonical encoding of the job whose
// facts are facts and whose bodies have the given lengths, computed without
// the bodies: the stored form's length plus each non-empty body's field and
// base64. Any inline body of facts is left out and must be in bodyLengths.
func R2EncodedSize(facts R2, bodyLengths []int) (int64, error) {
	b, err := Canonical(storedForm(facts))
	if err != nil {
		return 0, err
	}
	return encodedSize(len(b), bodyLengths), nil
}

// EncodeR2Stored validates job as EncodeR2 does and returns its stored form.
// Every retained non-empty body must equal one of bodies, so none is hashed
// again. lost names the results that LostView shows as bodies_unstorable
// because their body files were lost; each was committed with its bodies
// retained, and the stored form keeps it so. It refuses request_too_large
// exactly where EncodeR2 does.
func EncodeR2Stored(job R2, bodies []VerifiedBody, lost []int) ([]byte, error) {
	if err := job.validateWith(bodyCheck{verified: newVerifiedSet(bodies), required: true}); err != nil {
		return nil, err
	}
	for _, k := range lost {
		if k < 1 || k > len(job.Steps) || job.Steps[k-1].Result == nil || !job.Steps[k-1].Result.BodiesUnstorable {
			return nil, invalid("steps", "lost step %d does not read as bodies_unstorable", k)
		}
	}
	stored := storedForm(job)
	b, err := Canonical(stored)
	if err != nil {
		return nil, err
	}
	var lengths []int
	for _, s := range job.Steps {
		if s.Result != nil {
			lengths = append(lengths, len(s.Result.Stdout), len(s.Result.Stderr))
		}
	}
	if n := encodedSize(len(b), lengths); n > job.Reservation {
		return nil, codeErr(CodeRequestTooLarge, "r2", "is %d bytes encoded; its reservation is %d", n, job.Reservation)
	}
	if len(lost) == 0 {
		return b, nil
	}
	for _, k := range lost {
		stored.Steps[k-1].Result.BodiesUnstorable = false
	}
	return Canonical(stored)
}

// DecodeR2Stored decodes and validates one stored R2 record: its canonical
// form, every rule DecodeR2 applies except those on body bytes, and no body
// inline. It returns the record's facts; CheckStoredBody checks each body
// file and AttachBodies adds the bodies.
func DecodeR2Stored(b []byte) (R2, error) {
	if len(b) > R2Max {
		return R2{}, codeErr(CodeRecordCorrupt, "r2", "is %d bytes; maximum is %d", len(b), R2Max)
	}
	var job R2
	if err := decodeCanonical(b, &job); err != nil {
		return R2{}, codeErr(CodeRecordCorrupt, "r2", "%v", err)
	}
	if err := job.validateWith(bodyCheck{stored: true}); err != nil {
		return R2{}, corrupt("r2", err)
	}
	if int64(len(b)) > job.Reservation {
		return R2{}, codeErr(CodeRecordCorrupt, "r2", "is %d bytes; its reservation is %d", len(b), job.Reservation)
	}
	return job, nil
}

// StoredBody names one body a record references: a stream of a retained
// result (no bodies_removed, not bodies_unstorable) whose digest is not the
// empty body's. Each has exactly one file.
type StoredBody struct {
	Ordinal int
	Stderr  bool
	Digest  string
}

// StoredBodies lists the bodies job references, in step order, stdout first.
func StoredBodies(job R2) []StoredBody {
	if job.BodiesRemoved != nil {
		return nil
	}
	var refs []StoredBody
	for i, s := range job.Steps {
		r := s.Result
		if r == nil || r.BodiesUnstorable {
			continue
		}
		if r.StdoutSHA256 != emptySHA256 {
			refs = append(refs, StoredBody{Ordinal: i + 1, Digest: r.StdoutSHA256})
		}
		if r.StderrSHA256 != emptySHA256 {
			refs = append(refs, StoredBody{Ordinal: i + 1, Stderr: true, Digest: r.StderrSHA256})
		}
	}
	return refs
}

func streamField(stderr bool) string {
	if stderr {
		return "stderr"
	}
	return "stdout"
}

// CheckStoredBody checks that body, read from its file, is the body ref names
// in the stored record job: of its digest, within the draft's stream cap, and
// of a length its count accounts for. A failure means the file does not hold
// that body, and the step reads as LostView shows it.
func CheckStoredBody(job R2, ref StoredBody, body VerifiedBody) error {
	field := streamField(ref.Stderr)
	if ref.Ordinal < 1 || ref.Ordinal > len(job.Steps) || job.Steps[ref.Ordinal-1].Result == nil {
		return invalid("steps", "step %d has no result", ref.Ordinal)
	}
	r := job.Steps[ref.Ordinal-1].Result
	count, digest := r.StdoutBytes, r.StdoutSHA256
	if ref.Stderr {
		count, digest = r.StderrBytes, r.StderrSHA256
	}
	return retainedBody(field, body.body, count, digest, r.Truncated, StreamOutputCap(job.Draft), bodyCheck{verified: newVerifiedSet([]VerifiedBody{body})})
}

// AttachBodies is the full record of facts (a stored record, or its LostView):
// each body StoredBodies names becomes a private copy of the verified body of
// its digest. A named body missing from bodies is an error.
func AttachBodies(facts R2, bodies []VerifiedBody) (R2, error) {
	refs := StoredBodies(facts)
	if len(refs) == 0 {
		return facts, nil
	}
	set := newVerifiedSet(bodies)
	job := withOwnResults(facts)
	for _, ref := range refs {
		body, ok := set[ref.Digest]
		if !ok {
			return R2{}, invalid(fmt.Sprintf("steps[%d].result.%s", ref.Ordinal-1, streamField(ref.Stderr)), "has no verified body")
		}
		r := job.Steps[ref.Ordinal-1].Result
		if ref.Stderr {
			r.Stderr = bytes.Clone(body)
		} else {
			r.Stdout = bytes.Clone(body)
		}
	}
	return job, nil
}

// LostView is job as it reads while the body files of the results at the lost
// ordinals are missing or damaged: each such result shows bodies_unstorable
// with no bodies, its sizes and digests kept, so the job runs and reports as
// before. The record is never rewritten for it (EncodeR2Stored).
func LostView(job R2, lost []int) R2 {
	if len(lost) == 0 {
		return job
	}
	job = withOwnResults(job)
	for _, k := range lost {
		if k >= 1 && k <= len(job.Steps) && job.Steps[k-1].Result != nil {
			r := job.Steps[k-1].Result
			r.Stdout, r.Stderr, r.BodiesUnstorable = nil, nil, true
		}
	}
	return job
}
