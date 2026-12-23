// Package capability decodes, validates, normalizes, and projects host read-jail
// capability observations from the gate's SSHGATE_JAIL verb.
//
// Separation invariant:
//   - ParseRouting implements Phase 4's narrow 5-field routing contract for the
//     volatile netcap cache.
//   - ParseSnapshot implements Phase 5's rich completeness contract for stored
//     host_capability snapshots and tool-facing reporting.
//   - A host capability observation NEVER establishes how a particular command
//     ran; command-level read enforcement remains literal "unknown" until P5.3.
package capability

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	EnforcementKernel      = "kernel"
	EnforcementClassifier  = "classifier"
	EnforcementUnavailable = "unavailable"
	EnforcementUnknown     = "unknown"

	MaxWireLineBytes  = 8192
	MaxLabelBytes     = 256
	MaxUnmetItems     = 64
	MaxUnmetItemBytes = 128
	MaxErrorBytes     = 512
)

// Routing is the narrow Phase-4 network-routing observation parsed from
// SSHGATE_JAIL. It intentionally stays decoupled from rich snapshot fields.
type Routing struct {
	V                      int
	Enforcement            string
	Pinned, Net, NetGrants bool
	Label, Reason          string
}

// Snapshot is a complete, timestamped host capability observation persisted in
// servers.json (Entry.HostCapability). Incomplete observations are never stored.
type Snapshot struct {
	Enforcement      string   `json:"enforcement"`
	Pinned           bool     `json:"pinned"`
	Net              bool     `json:"net"`
	Label            string   `json:"label"`
	LabelClauseUnmet []string `json:"label_clause_unmet"`
	ProbedAt         string   `json:"probed_at"`
}

// View is the tool-facing host_capability projection.
//
// Enforcement is required in JSON Schema; the remaining five fields carry
// omitempty so unknown hosts marshal literally as {"enforcement":"unknown"}
// while passing mcpsdk's OutputSchema validation. Complete observations always
// emit all six keys (including explicit false booleans and non-nil []).
type View struct {
	Enforcement      string    `json:"enforcement"`
	Pinned           *bool     `json:"pinned,omitempty"`
	Net              *bool     `json:"net,omitempty"`
	Label            string    `json:"label,omitempty"`
	LabelClauseUnmet *[]string `json:"label_clause_unmet,omitempty"`
	ProbedAt         string    `json:"probed_at,omitempty"`
}

// UnknownView returns the canonical tool-facing unknown capability view.
func UnknownView() View {
	return View{Enforcement: EnforcementUnknown}
}

// Clone returns a deep copy of s (preserving non-nil empty slices).
func (s *Snapshot) Clone() *Snapshot {
	if s == nil {
		return nil
	}
	cp := *s
	if s.LabelClauseUnmet != nil {
		cp.LabelClauseUnmet = make([]string, len(s.LabelClauseUnmet))
		copy(cp.LabelClauseUnmet, s.LabelClauseUnmet)
	}
	return &cp
}

// Equal reports whether two snapshots carry identical values.
func (s *Snapshot) Equal(other *Snapshot) bool {
	if s == nil || other == nil {
		return s == other
	}
	return s.Enforcement == other.Enforcement &&
		s.Pinned == other.Pinned &&
		s.Net == other.Net &&
		s.Label == other.Label &&
		s.ProbedAt == other.ProbedAt &&
		(s.LabelClauseUnmet == nil) == (other.LabelClauseUnmet == nil) &&
		slices.Equal(s.LabelClauseUnmet, other.LabelClauseUnmet)
}

// ProbedTime parses s.ProbedAt as a canonical UTC RFC3339 timestamp.
func (s *Snapshot) ProbedTime() (time.Time, bool) {
	if s == nil || s.ProbedAt == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s.ProbedAt)
	if err != nil {
		return time.Time{}, false
	}
	if t.UTC().Format(time.RFC3339) != s.ProbedAt {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// Complete reports whether s satisfies every rich snapshot invariant.
func (s *Snapshot) Complete() bool {
	if s == nil {
		return false
	}
	if !validProducerEnforcement(s.Enforcement) {
		return false
	}
	if !validLabel(s.Label) {
		return false
	}
	if !validUnmet(s.LabelClauseUnmet) {
		return false
	}
	_, ok := s.ProbedTime()
	return ok
}

// Normalize validates completeness and returns a deep copy guaranteed to have a
// non-nil LabelClauseUnmet slice, or nil if s is incomplete.
func (s *Snapshot) Normalize() *Snapshot {
	if !s.Complete() {
		return nil
	}
	return s.Clone()
}

// ViewFromSnapshot projects a stored or freshly probed Snapshot into a
// tool-facing View. Nil or incomplete snapshots project to UnknownView.
func ViewFromSnapshot(s *Snapshot) View {
	if s == nil || !s.Complete() {
		return UnknownView()
	}
	pinned := s.Pinned
	net := s.Net
	unmet := make([]string, len(s.LabelClauseUnmet))
	copy(unmet, s.LabelClauseUnmet)
	return View{
		Enforcement:      s.Enforcement,
		Pinned:           &pinned,
		Net:              &net,
		Label:            copyProducerLabel(s.Label, s.Enforcement),
		LabelClauseUnmet: &unmet,
		ProbedAt:         s.ProbedAt,
	}
}

// IsComplete reports whether v carries a complete producer observation.
func (v View) IsComplete() bool {
	if !validProducerEnforcement(v.Enforcement) {
		return false
	}
	if v.Pinned == nil || v.Net == nil || v.LabelClauseUnmet == nil {
		return false
	}
	s := Snapshot{
		Enforcement:      v.Enforcement,
		Pinned:           *v.Pinned,
		Net:              *v.Net,
		Label:            v.Label,
		LabelClauseUnmet: *v.LabelClauseUnmet,
		ProbedAt:         v.ProbedAt,
	}
	return s.Complete()
}

// Clone returns a deep copy of v.
func (v View) Clone() View {
	if !v.IsComplete() {
		return UnknownView()
	}
	pinned := *v.Pinned
	net := *v.Net
	unmet := make([]string, len(*v.LabelClauseUnmet))
	copy(unmet, *v.LabelClauseUnmet)
	return View{
		Enforcement:      v.Enforcement,
		Pinned:           &pinned,
		Net:              &net,
		Label:            v.Label,
		LabelClauseUnmet: &unmet,
		ProbedAt:         v.ProbedAt,
	}
}

// MarshalJSON uses a value receiver so both View and *View serialize identically:
// incomplete/zero views marshal literally as {"enforcement":"unknown"}, while
// complete views emit all six fields (including false booleans and []).
func (v View) MarshalJSON() ([]byte, error) {
	if !v.IsComplete() {
		return json.Marshal(struct {
			Enforcement string `json:"enforcement"`
		}{Enforcement: EnforcementUnknown})
	}
	unmet := *v.LabelClauseUnmet
	return json.Marshal(Snapshot{
		Enforcement:      v.Enforcement,
		Pinned:           *v.Pinned,
		Net:              *v.Net,
		Label:            v.Label,
		LabelClauseUnmet: unmet,
		ProbedAt:         v.ProbedAt,
	})
}

// UnmarshalJSON decodes a tool-facing View, normalizing missing/incomplete shapes
// to UnknownView while preserving complete observations.
func (v *View) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*v = UnknownView()
		return nil
	}
	var raw struct {
		Enforcement *string `json:"enforcement"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	if raw.Enforcement != nil && *raw.Enforcement == EnforcementUnknown {
		*v = UnknownView()
		return nil
	}
	if snap := ParseStoredSnapshot(trimmed); snap != nil {
		*v = ViewFromSnapshot(snap)
		return nil
	}
	*v = UnknownView()
	return nil
}

// copyProducerLabel returns the producer's verbatim label string. It exists as
// the single site preserving the invariant that MCP never synthesizes labels
// from enforcement or tier.
func copyProducerLabel(wireLabel, enforcement string) string {
	_ = enforcement
	return wireLabel
}

func validProducerEnforcement(e string) bool {
	switch e {
	case EnforcementKernel, EnforcementClassifier, EnforcementUnavailable:
		return true
	default:
		return false
	}
}

// PrintableUTF8 reports whether s is valid UTF-8, fits within maxBytes, and
// contains only printable runes (excluding Unicode Cf BiDi/format controls).
func PrintableUTF8(s string, maxBytes int) bool {
	if len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	return strings.TrimSpace(s) != "" && PrintableUTF8(s, MaxLabelBytes)
}

func validUnmet(items []string) bool {
	if items == nil || len(items) > MaxUnmetItems {
		return false
	}
	for _, item := range items {
		if strings.TrimSpace(item) == "" || !PrintableUTF8(item, MaxUnmetItemBytes) {
			return false
		}
	}
	return true
}

// BoundError sanitizes non-printable / BiDi characters and caps transient
// capability_error text to MaxErrorBytes on a valid UTF-8 boundary.
func BoundError(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), MaxErrorBytes))
	for _, r := range s {
		if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > MaxErrorBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// extractSingleLine validates single-line framing and single-JSON-value bounds.
func extractSingleLine(stdout []byte) ([]byte, bool) {
	line := bytes.TrimSuffix(stdout, []byte("\n"))
	if len(line) == 0 || len(line) > MaxWireLineBytes || bytes.ContainsAny(line, "\r\n") {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	var first json.RawMessage
	if err := dec.Decode(&first); err != nil {
		return nil, false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, false
	}
	if len(first) == 0 || first[0] != '{' {
		return nil, false
	}
	return line, true
}

// ParseRouting parses SSHGATE_JAIL stdout under Phase 4's narrow 5-field
// routing contract (v, enforcement, pinned, net, net_grants). Returns nil on
// any invalid or unsupported reply.
func ParseRouting(stdout []byte) *Routing {
	line, ok := extractSingleLine(stdout)
	if !ok {
		return nil
	}
	var wire struct {
		V           *int    `json:"v"`
		Enforcement *string `json:"enforcement"`
		Pinned      *bool   `json:"pinned"`
		Net         *bool   `json:"net"`
		NetGrants   *bool   `json:"net_grants"`
		Label       string  `json:"label"`
		Reason      string  `json:"reason"`
	}
	if json.Unmarshal(line, &wire) != nil || wire.V == nil || *wire.V != 1 ||
		wire.Enforcement == nil || wire.Pinned == nil || wire.Net == nil || wire.NetGrants == nil {
		return nil
	}
	if !validProducerEnforcement(*wire.Enforcement) {
		return nil
	}
	return &Routing{
		V:           *wire.V,
		Enforcement: *wire.Enforcement,
		Pinned:      *wire.Pinned,
		Net:         *wire.Net,
		NetGrants:   *wire.NetGrants,
		Label:       wire.Label,
		Reason:      wire.Reason,
	}
}

// ParseSigV2 reads whether the gate accepts v2 signature envelopes, and the
// account it runs as: nil when the reply names none, as from a gate that
// accepts v2 but does not check the account. The name is the host's word. answered
// is false when stdout is no SSHGATE_JAIL reply, or its sig_v2 is no boolean.
// It ignores every other field: gates older than net_grants have no Routing,
// and their answer still means false.
func ParseSigV2(stdout []byte) (sigV2 bool, account *string, answered bool) {
	line, ok := extractSingleLine(stdout)
	if !ok {
		return false, nil, false
	}
	var wire struct {
		SigV2   bool    `json:"sig_v2"`
		Account *string `json:"account"`
	}
	if json.Unmarshal(line, &wire) != nil {
		return false, nil, false
	}
	return wire.SigV2, wire.Account, true
}

// ParseSnapshot parses SSHGATE_JAIL stdout under Phase 5's rich completeness
// contract and stamps the local UTC probedAt timestamp.
func ParseSnapshot(stdout []byte, probedAt time.Time) (*Snapshot, error) {
	line, ok := extractSingleLine(stdout)
	if !ok {
		return nil, errors.New("capability: malformed or oversized SSHGATE_JAIL reply")
	}
	if probedAt.IsZero() {
		return nil, errors.New("capability: zero probed_at timestamp")
	}
	var wire struct {
		V           *int      `json:"v"`
		Enforcement *string   `json:"enforcement"`
		Pinned      *bool     `json:"pinned"`
		Net         *bool     `json:"net"`
		Label       *string   `json:"label"`
		Unmet       *[]string `json:"unmet"`
	}
	if err := json.Unmarshal(line, &wire); err != nil {
		return nil, fmt.Errorf("capability: decode reply: %w", err)
	}
	if !richWireComplete(wire.V, wire.Enforcement, wire.Pinned, wire.Net, wire.Label, wire.Unmet) {
		return nil, errors.New("capability: incomplete SSHGATE_JAIL snapshot")
	}
	unmet := make([]string, len(*wire.Unmet))
	copy(unmet, *wire.Unmet)
	snap := &Snapshot{
		Enforcement:      *wire.Enforcement,
		Pinned:           *wire.Pinned,
		Net:              *wire.Net,
		Label:            copyProducerLabel(*wire.Label, *wire.Enforcement),
		LabelClauseUnmet: unmet,
		ProbedAt:         probedAt.UTC().Format(time.RFC3339),
	}
	if !snap.Complete() {
		return nil, errors.New("capability: snapshot failed validation")
	}
	return snap, nil
}

// richWireComplete enforces every required field of a rich SSHGATE_JAIL reply.
func richWireComplete(v *int, enforcement *string, pinned, net *bool, label *string, unmet *[]string) bool {
	if v == nil || *v != 1 {
		return false
	}
	if enforcement == nil || !validProducerEnforcement(*enforcement) {
		return false
	}
	if pinned == nil || net == nil {
		return false
	}
	if label == nil || !validLabel(*label) {
		return false
	}
	if unmet == nil || !validUnmet(*unmet) {
		return false
	}
	return true
}

// ParseStoredSnapshot decodes a stored host_capability JSON object from
// servers.json. Any missing, null, wrong-type, or invalid field returns nil
// (downgrading to unknown without failing registry load).
func ParseStoredSnapshot(raw json.RawMessage) *Snapshot {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var wire struct {
		Enforcement      *string   `json:"enforcement"`
		Pinned           *bool     `json:"pinned"`
		Net              *bool     `json:"net"`
		Label            *string   `json:"label"`
		LabelClauseUnmet *[]string `json:"label_clause_unmet"`
		ProbedAt         *string   `json:"probed_at"`
	}
	if json.Unmarshal(trimmed, &wire) != nil {
		return nil
	}
	if wire.Enforcement == nil || wire.Pinned == nil || wire.Net == nil ||
		wire.Label == nil || wire.LabelClauseUnmet == nil || wire.ProbedAt == nil {
		return nil
	}
	unmet := make([]string, len(*wire.LabelClauseUnmet))
	copy(unmet, *wire.LabelClauseUnmet)
	snap := &Snapshot{
		Enforcement:      *wire.Enforcement,
		Pinned:           *wire.Pinned,
		Net:              *wire.Net,
		Label:            copyProducerLabel(*wire.Label, *wire.Enforcement),
		LabelClauseUnmet: unmet,
		ProbedAt:         *wire.ProbedAt,
	}
	return snap.Normalize()
}
