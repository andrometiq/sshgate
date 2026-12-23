package approvalplan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxLiveHeadlineBytes bounds Live.Headline so operator lists stay compact
// across Telegram and hosted surfaces without splitting escape tokens or
// hidden-span markers.
const MaxLiveHeadlineBytes = 120

// LiveState names the authority state of a live approved record (SA-6.7,
// v0.4 SLC-9).
type LiveState string

const (
	LiveAwaitingPickup LiveState = "awaiting_pickup"
	LiveAwaitingClaim  LiveState = "awaiting_claim"
	LiveSigned         LiveState = "signed"
	LiveGrant          LiveState = "grant"
)

// Valid reports whether s is one of the four live states.
func (s LiveState) Valid() bool {
	switch s {
	case LiveAwaitingPickup, LiveAwaitingClaim, LiveSigned, LiveGrant:
		return true
	}
	return false
}

// Live is the pure live-authority view of one approved, still-live record
// (SA-6.7, v0.4 SLC-9). Callers apply pure Clock(rec, now, epoch) in memory
// first and commit nothing. Requester is the stored client on a hosted signer;
// a local one serves only its own machine and leaves it empty.
type Live struct {
	RecordHandle       string        `json:"record_handle"`
	Requester          string        `json:"requester,omitempty"`
	Kind               Kind          `json:"kind"`
	Aliases            []string      `json:"aliases"`
	Headline           string        `json:"headline"`
	ValidityCapSeconds int           `json:"validity_cap_seconds,omitempty"`
	DecidedBy          string        `json:"decided_by"`
	DecidedAt          time.Time     `json:"decided_at"`
	State              LiveState     `json:"state"`
	ExpiresAt          time.Time     `json:"expires_at"`
	TimeLeft           time.Duration `json:"-"`
	TimeLeftSeconds    int64         `json:"time_left_seconds"`
	GateSkewNote       bool          `json:"gate_skew_note,omitempty"`
}

// LiveEntry returns rec's live-authority entry if and only if rec's decision
// is approved and its retention class is live (SA-6.7, v0.4 SLC-9).
//
// Precondition: the caller has already applied pure Clock(rec, now, epoch) in
// memory without committing (SA-1 rule 3: views never derive closures from
// time and never write). grantLive is the grant projection's verdict on rec.
func LiveEntry(rec R1, now Now, s Settings, grantLive bool) (Live, bool) {
	now = now.norm()
	h := rec.Header
	d := h.Decision
	if d == nil || d.Status != ApprovalApproved || h.RevokedAt != nil {
		return Live{}, false
	}
	if Class(rec, now, s, grantLive) != ClassLive {
		return Live{}, false
	}
	var (
		state        LiveState
		expiresAt    time.Time
		gateSkewNote bool
	)
	switch {
	case h.Kind == KindStandingGrant:
		state = LiveGrant
		expiresAt = GrantExpiresAt(h)
	case h.Mint == nil:
		end, ok := ClaimEnd(rec)
		if !ok {
			return Live{}, false
		}
		if h.PickupSeconds > 0 {
			state = LiveAwaitingPickup
		} else {
			state = LiveAwaitingClaim
		}
		expiresAt = end
	case bytesHeld(rec):
		last, ok := LastEnd(rec)
		if !ok {
			return Live{}, false
		}
		state = LiveSigned
		expiresAt = last
		gateSkewNote = true
	default:
		return Live{}, false
	}
	requester := ""
	if s.Hosted {
		requester = h.Principal
	}
	timeLeft := expiresAt.Sub(now.Wall)
	if timeLeft < 0 {
		timeLeft = 0
	}
	return Live{
		RecordHandle:       RecordHandle(RecordKeyOf(h, s.Hosted)),
		Requester:          requester,
		Kind:               h.Kind,
		Aliases:            liveAliases(rec),
		Headline:           liveHeadline(rec),
		ValidityCapSeconds: d.ValidityCapSeconds,
		DecidedBy:          d.DecidedBy,
		DecidedAt:          d.DecidedAt,
		State:              state,
		ExpiresAt:          expiresAt,
		TimeLeft:           timeLeft,
		TimeLeftSeconds:    int64(timeLeft / time.Second),
		GateSkewNote:       gateSkewNote,
	}, true
}

// UnlistedPrefix stands before the client's name for a server that isn't on the
// signer's list.
const UnlistedPrefix = "not on your list: "

// liveNames is how an operator list names a checked server: by the signer's own
// list. A gate can be removed from a server that isn't on it.
func (t CheckedServer) liveNames() []string {
	if len(t.Names) == 0 {
		return []string{UnlistedPrefix + t.CalledAs}
	}
	return t.Names
}

func liveAliases(rec R1) []string {
	h := rec.Header
	out := []string{}
	add := func(alias string) {
		if alias != "" && !slices.Contains(out, alias) {
			out = append(out, alias)
		}
	}
	if rec.Payload != nil && rec.Payload.Plan.ServerCheck != nil {
		for _, t := range rec.Payload.Plan.ServerCheck.Targets {
			for _, name := range t.liveNames() {
				add(name)
			}
		}
		return out
	}
	if h.Kind == KindStandingGrant {
		add(h.GrantAlias)
		return out
	}
	if rec.Payload == nil {
		return out
	}
	p := rec.Payload.Plan
	switch h.Kind {
	case KindCommandJob:
		if p.CommandJob != nil {
			for _, step := range p.CommandJob.Steps {
				add(step.Target.ServerAlias)
			}
		}
	case KindTransfer:
		if p.Transfer != nil {
			add(p.Transfer.Source.Target.ServerAlias)
			add(p.Transfer.Destination.Target.ServerAlias)
		}
	}
	return out
}

// liveSnapshot mirrors the display subset of approvalreview.ReviewSnapshot so
// LiveEntry prefers pre-redacted review displays without importing approvalreview.
type liveSnapshot struct {
	Steps []struct {
		Command liveDisplay `json:"command"`
	} `json:"steps"`
	Grant *struct {
		Scope    string        `json:"scope"`
		Commands []liveDisplay `json:"commands"`
	} `json:"grant"`
	Transfer *struct {
		Source      liveTransferEnd `json:"source"`
		Destination liveTransferEnd `json:"destination"`
	} `json:"transfer"`
}

type liveTransferEnd struct {
	Target *struct {
		Alias string `json:"alias"`
	} `json:"target"`
	Path liveDisplay `json:"path"`
}

type liveDisplay struct {
	Segments []liveSegment `json:"segments"`
}

type liveSegment struct {
	Text    string   `json:"text"`
	Hidden  int      `json:"hidden"`
	RuleIDs []string `json:"rule_ids"`
}

func parseLiveSnapshot(raw json.RawMessage) *liveSnapshot {
	if len(raw) == 0 {
		return nil
	}
	var snap liveSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil
	}
	return &snap
}

func liveHeadline(rec R1) string {
	if rec.Payload == nil {
		return ""
	}
	snap := parseLiveSnapshot(rec.Payload.ReviewSnapshot)
	p := rec.Payload.Plan
	var b headlineBuilder
	switch rec.Header.Kind {
	case KindCommandJob:
		if snap != nil && len(snap.Steps) > 0 {
			b.addDisplay(snap.Steps[0].Command)
			return b.String()
		}
		if p.CommandJob != nil && len(p.CommandJob.Steps) > 0 {
			b.addEscapedText(escapeHeadlineBytes(p.CommandJob.Steps[0].ExactCommand))
		}
		return b.String()
	case KindTransfer:
		if p.Transfer == nil {
			return ""
		}
		srcAlias := p.Transfer.Source.Target.ServerAlias
		dstAlias := p.Transfer.Destination.Target.ServerAlias
		if c := p.ServerCheck; c != nil && len(c.Targets) == 2 {
			srcAlias, dstAlias = strings.Join(c.Targets[0].liveNames(), ","), strings.Join(c.Targets[1].liveNames(), ",")
		}
		if snap != nil && snap.Transfer != nil {
			b.addEscapedText(escapeHeadlineBytes(srcAlias) + ":")
			b.addDisplay(snap.Transfer.Source.Path)
			b.addEscapedText(" -> " + escapeHeadlineBytes(dstAlias) + ":")
			b.addDisplay(snap.Transfer.Destination.Path)
			return b.String()
		}
		b.addEscapedText(escapeHeadlineBytes(srcAlias) + ":" + escapeHeadlineBytes(p.Transfer.Source.Path) + " -> " + escapeHeadlineBytes(dstAlias) + ":" + escapeHeadlineBytes(p.Transfer.Destination.Path))
		return b.String()
	case KindStandingGrant:
		if p.StandingGrant == nil {
			return ""
		}
		g := p.StandingGrant
		if g.Scope == GrantScopeAll {
			return "scope: all"
		}
		if g.Scope == GrantScopeCommands {
			n := len(g.Commands)
			if snap != nil && snap.Grant != nil && len(snap.Grant.Commands) > 0 {
				prefix := "scope: commands: "
				if len(snap.Grant.Commands) > 1 {
					prefix = fmt.Sprintf("scope: commands (%d): ", len(snap.Grant.Commands))
				}
				b.addEscapedText(prefix)
				b.addDisplay(snap.Grant.Commands[0])
				return b.String()
			}
			if n > 0 {
				prefix := "scope: commands: "
				if n > 1 {
					prefix = fmt.Sprintf("scope: commands (%d): ", n)
				}
				b.addEscapedText(prefix)
				b.addEscapedText(escapeHeadlineBytes(g.Commands[0]))
				return b.String()
			}
			return "scope: commands"
		}
		return "scope: " + escapeHeadlineBytes(string(g.Scope))
	}
	return ""
}

type headlineBuilder struct {
	tokens []string
	total  int
	cut    bool
}

func (b *headlineBuilder) addToken(tok string) bool {
	if b.cut || tok == "" {
		return false
	}
	if b.total+len(tok) > MaxLiveHeadlineBytes {
		b.cut = true
		return false
	}
	b.tokens = append(b.tokens, tok)
	b.total += len(tok)
	return true
}

func (b *headlineBuilder) addDisplay(d liveDisplay) {
	for _, seg := range d.Segments {
		if b.cut {
			return
		}
		if seg.Hidden > 0 {
			ids := make([]string, 0, len(seg.RuleIDs))
			for _, id := range seg.RuleIDs {
				if id != "" {
					ids = append(ids, strings.ReplaceAll(escapeHeadlineBytes(id), " ", `\x20`))
				}
			}
			marker := HiddenMarker(seg.Hidden, ids)
			if len(b.tokens) == 0 && len(marker) > MaxLiveHeadlineBytes {
				marker = HiddenMarker(seg.Hidden, nil)
			}
			b.addToken(marker)
			continue
		}
		b.addSnapshotText(seg.Text)
	}
}

// addSnapshotText consumes already-escaped ReviewSnapshot text token by token,
// escaping any unexpected non-printable or non-ASCII byte defensively.
func (b *headlineBuilder) addSnapshotText(s string) {
	for i := 0; i < len(s) && !b.cut; {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && size <= 1 {
				b.addToken(fmt.Sprintf(`\x%02x`, c))
				i++
			} else if r < utf8.RuneSelf {
				b.addToken(fmt.Sprintf(`\x%02x`, c))
				i++
			} else {
				b.addToken(fmt.Sprintf(`\u{%04X}`, r))
				i += size
			}
			continue
		}
		n := escapedTokenLen(s[i:])
		b.addToken(s[i : i+n])
		i += n
	}
}

func (b *headlineBuilder) addEscapedText(s string) {
	for i := 0; i < len(s) && !b.cut; {
		n := escapedTokenLen(s[i:])
		b.addToken(s[i : i+n])
		i += n
	}
}

func (b *headlineBuilder) String() string {
	if !b.cut {
		return strings.Join(b.tokens, "")
	}
	const ellipsis = "..."
	for len(b.tokens) > 0 && b.total+len(ellipsis) > MaxLiveHeadlineBytes {
		last := b.tokens[len(b.tokens)-1]
		b.total -= len(last)
		b.tokens = b.tokens[:len(b.tokens)-1]
	}
	return strings.Join(b.tokens, "") + ellipsis
}

// escapedTokenLen returns the length of the next indivisible token in an
// already-escaped ASCII string: \\, \xNN, \u{XXXX}, or one ASCII byte.
func escapedTokenLen(s string) int {
	switch {
	case strings.HasPrefix(s, `\\`):
		return 2
	case len(s) >= 4 && s[0] == '\\' && s[1] == 'x' && isLowerHex(s[2:4], 2):
		return 4
	case strings.HasPrefix(s, `\u{`):
		if end := strings.IndexByte(s, '}'); end > 3 {
			return end + 1
		}
	}
	return 1
}

// escapeHeadlineBytes neutralizes arbitrary bytes to single-line printable
// ASCII matching approvalreview.NeutralizeText: backslash becomes \\, ASCII
// controls and invalid UTF-8 bytes become \xNN, and non-ASCII runes become
// \u{XXXX}.
func escapeHeadlineBytes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
		case r == '\\':
			b.WriteString(`\\`)
			i++
		case r >= 0x20 && r <= 0x7e:
			b.WriteByte(s[i])
			i++
		case r < utf8.RuneSelf:
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
			i += size
		}
	}
	return b.String()
}
