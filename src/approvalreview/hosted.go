package approvalreview

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Renderer-authored labels and lines. The approvalplan labels are the
// contract's; these are this renderer's.
const (
	LabelRoute         = "Route (requester's registry; signer-unverified)"
	LabelExactCommand  = "Exact command (no hidden bytes)"
	LabelExactValue    = "Exact value (no hidden bytes)"
	LabelFullyHidden   = "Every byte of this value is hidden by display redaction"
	LabelPathSupplied  = "requester-supplied, signer-validated"
	LabelAIAdvice      = "AI advice"
	AlignmentLegacyMsg = "not assessed (legacy request carries no agent reason)"
	ApproveBase        = approvalplan.GlyphCheck + " Approve all displayed commands"
	DenyLabel          = approvalplan.GlyphCross + " Deny"
	// QuotePrefix opens every line that carries requester-, client- or
	// model-controlled text, so no such text ever starts a line.
	QuotePrefix = "│ "
)

// Kind headlines, carried over from the v1 banners (the parity table in
// telegram_test.go).
const (
	headlineReveal = "⚠️ SECRET-REVEAL — output will NOT be redacted; raw secret values go to the agent, the AI provider, and this chat."
	headlineUpdate = "⚠️ GATE BINARY UPDATE — approving this REPLACES the SSHGate gate binary on %s. The new gate governs every future command on this server. Only approve an update you initiated."
	// HeadlineGrantAutoSigns is the v2 grant headline: v2 grants auto-sign.
	HeadlineGrantAutoSigns = "⚠️ STANDING GRANT — approving this auto-signs the commands below for the whole window WITHOUT further taps."
	// HeadlineGrantLegacy replaces the auto-sign headline on a v1 grant,
	// which no longer auto-signs anything (OQ3 (b)).
	HeadlineGrantLegacy = "⚠️ STANDING GRANT — Older client: this grant will not auto-sign. Each write still asks for approval."
	headlineKeyset      = "⚠️ SIGNING KEY CHANGE — approving this makes %d server(s) %s. Only approve a rotation you started."
	lineGrantNoAccount  = "Account: the requester named none. The grant covers only the registry entry with this digest, whatever account that entry holds. A signature under it may be valid for every account of this server that trusts this signer."
	keysetCompareLine   = "It must be one of the two keys that --rotate-key printed on the signer's machine."
	// LineNoAccount stands on every approval of commands or a transfer that
	// yields v1 envelopes: v1 names no account.
	LineNoAccount    = "Not bound to one account: the signature is valid for every account of this server that trusts this signer."
	headlineTransfer = "⚠️ SECRET TRANSFER — approving this MOVES a secret file across hosts. The value is encrypted end-to-end; the agent only relays ciphertext."
	headlineRegister = "⚠️ XFER-KEY REGISTER — approving this %s. These keys let the signer build transfer legs to/from this host. Only approve keys you provisioned."
)

// Assist is the advisory state a card or page shows (K5, K6).
type Assist struct {
	State  approvalplan.AssistState
	Result *approvalplan.AssistResult // set exactly when State is ready
	Reason string                     // the unavailable reason
	Check  *Check                     // set on a request that a grant's AI check sent to a person
	// ReplacesChecked: the grant on this card would replace a live one with instructions.
	ReplacesChecked bool
}

// View is the surface-neutral review both surfaces render: the hosted JSON
// view model, and what the Telegram packer lays out. Every string is either
// renderer-authored or neutralized printable ASCII.
type View struct {
	RequestID   string     `json:"request_id"`
	PlanHash    string     `json:"plan_hash,omitempty"`
	Kind        string     `json:"kind"`
	Legacy      bool       `json:"legacy"`
	Headlines   []string   `json:"headlines,omitempty"`
	Requester   string     `json:"requester"`
	SubmittedAt string     `json:"submitted_at"`
	ExpiresAt   string     `json:"expires_at"`
	SyncNotice  string     `json:"sync_notice,omitempty"`
	ReasonLabel string     `json:"reason_label"`
	Reason      string     `json:"reason"`
	Summary     string     `json:"summary"`
	Items       []Item     `json:"items"`
	Assist      AssistView `json:"assist"`
	// Closing repeats the servers and their warnings. A surface prints it last,
	// after the model's text.
	Closing      []string `json:"closing,omitempty"`
	ApproveLabel string   `json:"approve_label"`
	DenyLabel    string   `json:"deny_label"`
}

// Item is one reviewed unit: a command, a grant, a transfer or a key
// registration. Heading and Notes are single lines; a Note that starts with
// QuotePrefix quotes untrusted text. An empty Heading prints no line. Text is the value's display (hidden
// spans as approvalplan.HiddenMarker) under TextLabel; Ref and SHA256 name
// it on every continuation chunk.
type Item struct {
	Heading     string   `json:"heading"`
	Notes       []string `json:"notes,omitempty"`
	TextLabel   string   `json:"text_label,omitempty"`
	Text        string   `json:"text,omitempty"`
	Ref         string   `json:"ref,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	HiddenBytes int      `json:"hidden_bytes"`
}

// AssistView is the advisory section, every model string neutralized. Verdict
// holds the signer's own lines. A text of Where can have two lines; as in
// Item.Notes, a line that starts with QuotePrefix quotes the model.
type AssistView struct {
	State    string   `json:"state"`
	Verdict  []string `json:"verdict,omitempty"`
	Where    []string `json:"where,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Concerns []string `json:"concerns,omitempty"`
	Effects  []string `json:"effects,omitempty"`
	Reason   string   `json:"reason,omitempty"`
}

// BuildView renders a snapshot and its advisory state. A ready state needs
// a result that passes approvalplan.ValidateAssist; a legacy record's
// alignment always reads not assessed (K3).
func BuildView(s ReviewSnapshot, assist Assist) (View, error) {
	av, err := assistView(s, assist)
	if err != nil {
		return View{}, err
	}
	v := View{
		RequestID: s.RequestID, PlanHash: s.PlanHash, Kind: string(s.Kind), Legacy: s.Legacy,
		Requester: s.Requester, SubmittedAt: stamp(s.SubmittedAt), ExpiresAt: stamp(s.ExpiresAt),
		ReasonLabel: reasonLabel(s.Origin), Reason: renderDisplay(s.Reason),
		Assist: av, ApproveLabel: approveLabel(s), DenyLabel: DenyLabel,
	}
	if s.SyncClaimDeadline != nil {
		v.SyncNotice = "Synchronous request: it runs only if approved while the agent is still waiting (until " + stamp(*s.SyncClaimDeadline) + ")"
	}
	switch {
	case s.Steps != nil:
		v.Items = stepItems(s)
	case s.Grant != nil:
		v.Items = grantItems(*s.Grant, s.checked(0))
	case s.Transfer != nil:
		v.Items = transferItems(*s.Transfer, s.checked(1), s.checked(2))
	case s.Register != nil:
		v.Items = []Item{registerItem(*s.Register, s.RegisterEffect, s.checked(0))}
	case s.Enroll != nil:
		v.Items = enrollItems(s.Enroll)
	}
	v.Summary = summary(s, v.Items)
	setLines(&v, s)
	addAdvice(&v, s, assist)
	return v, nil
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func reasonLabel(origin approvalplan.RationaleOrigin) string {
	switch origin {
	case approvalplan.OriginAgent:
		return approvalplan.LabelAgentReason
	case approvalplan.OriginTrustedHumanCLI:
		return approvalplan.LabelProgramReason
	}
	return approvalplan.LabelLegacyIntent
}

// renderDisplay joins a display's segments, each hidden span as its marker.
func renderDisplay(d Display) string {
	var b strings.Builder
	for _, seg := range d.Segments {
		if seg.Hidden > 0 {
			b.WriteString(approvalplan.HiddenMarker(seg.Hidden, seg.RuleIDs))
		} else {
			b.WriteString(seg.Text)
		}
	}
	return b.String()
}

// displayLabel is the label a display sits under: K20's whenever a byte is
// hidden in a command, a value label for other displays, and otherwise
// exact, the exact-command or exact-value label.
func displayLabel(d Display, exact string) string {
	switch {
	case d.HiddenBytes > 0:
		if exact == LabelExactValue {
			return "Display-redacted value — hidden bytes are not shown"
		}
		return approvalplan.LabelRedactedDisplay
	}
	return exact
}

func headlines(s ReviewSnapshot, d detail) []string {
	if s.Enroll != nil {
		return enrollLines(s.Enroll, d)
	}
	out := serverLines(s, d, 0)
	for _, step := range s.Steps {
		server := nameOr(s.checked(step.Ordinal), step.Target.Alias)
		if (step.Reveal || step.Route == approvalplan.RouteSignedReveal) && !slices.Contains(out, headlineReveal) {
			out = append(out, headlineReveal)
		}
		if step.Net {
			out = append(out, approvalplan.NetworkBanner(server))
		}
		if step.IsUpdate {
			out = append(out, fmt.Sprintf(headlineUpdate, server))
		}
	}
	if len(s.Steps) > 0 && s.Steps[0].KeysetChange {
		out = append(out, keysetHeadlines(s.Steps)...)
	}
	switch {
	case s.Grant != nil && s.Grant.AutoSigns:
		out = append(out, HeadlineGrantAutoSigns)
		if s.Grant.Instructions == nil {
			out = append(out, lineNoInstructions)
		}
	case s.Grant != nil:
		out = append(out, HeadlineGrantLegacy)
	case s.Transfer != nil:
		out = append(out, headlineTransfer)
	case s.Register != nil:
		out = append(out, registerHeadline(s))
	}
	if (s.Legacy && s.Kind.ExecutionApplicable()) || slices.ContainsFunc(s.Steps, alwaysV1) {
		out = append(out, LineNoAccount)
	}
	return out
}

// registerHeadline says so if the server loses the keys it has. Without a check
// its name can be only what a client once called it.
func registerHeadline(s ReviewSnapshot) string {
	name := s.Replaces
	if name == "" {
		return fmt.Sprintf(headlineRegister, "ADDS a box→box transfer trust anchor")
	}
	if s.Check == nil {
		name = `"` + name + `"`
	}
	return fmt.Sprintf(headlineRegister, "REPLACES the transfer keys of "+name)
}

// alwaysV1 reports whether the signer mints a v1 envelope for step even at a
// pickup. A key set step gets no envelope: its payload names the account.
func alwaysV1(step Step) bool {
	version, _ := sigwire.ExpectedEnvelope(renderDisplay(step.Command), true)
	return step.Route.Signed() && !step.KeysetChange && version == sigwire.EnvelopeV1
}

// keysetChange parses a step's displayed command.
func keysetChange(step Step) (approvalplan.KeysetChange, bool) {
	if !step.KeysetChange {
		return approvalplan.KeysetChange{}, false
	}
	return approvalplan.ParseKeysetChange(renderDisplay(step.Command))
}

// keysetHeadlines describes a key set job from its first step's command bytes:
// every step of such a job adds or removes the same key and leads to the same keys.
func keysetHeadlines(steps []Step) []string {
	change, ok := keysetChange(steps[0])
	if !ok {
		return nil
	}
	key, added := change.Changed()
	effect, verb := "STOP accepting a signing key", "REMOVE"
	if added {
		effect, verb = "ACCEPT a new signing key", "ADD"
	}
	accepted := make([]string, len(change.To))
	for i, k := range change.To {
		accepted[i] = base64.StdEncoding.EncodeToString(k)
	}
	return []string{
		fmt.Sprintf(headlineKeyset, len(steps), effect),
		verb + " key: " + base64.StdEncoding.EncodeToString(key),
		keysetCompareLine,
		"After this they accept signatures by: " + strings.Join(accepted, " and "),
	}
}

// ApproveSuffix returns E46's capability suffix for a snapshot's Approve
// button (for example " (SECRET-REVEAL)", " (SIGNING KEY CHANGE)", or
// " (STANDING GRANT)"), or "" when no capability suffix applies.
func ApproveSuffix(s ReviewSnapshot) string {
	var capabilities []string
	for _, step := range s.Steps {
		if (step.Reveal || step.Route == approvalplan.RouteSignedReveal) && !slices.Contains(capabilities, "SECRET-REVEAL") {
			capabilities = append(capabilities, "SECRET-REVEAL")
		}
		if step.Net {
			capability := "READ WITH NETWORK"
			if step.Reveal || step.Route == approvalplan.RouteSignedReveal {
				capability = "NETWORK"
			}
			if !slices.Contains(capabilities, capability) {
				capabilities = append(capabilities, capability)
			}
		}
		if step.IsUpdate && !slices.Contains(capabilities, "GATE UPDATE") {
			capabilities = append(capabilities, "GATE UPDATE")
		}
		if step.KeysetChange && !slices.Contains(capabilities, "SIGNING KEY CHANGE") {
			capabilities = append(capabilities, "SIGNING KEY CHANGE")
		}
	}
	if len(capabilities) > 0 {
		return " (" + strings.Join(capabilities, " + ") + ")"
	}
	switch {
	case s.Grant != nil:
		return " (STANDING GRANT)"
	case s.Transfer != nil:
		return " (SECRET TRANSFER)"
	case s.Register != nil:
		return " (XFER-KEY REGISTER)"
	}
	return ""
}

// approveLabel is E46's: a kind-specific variant of "Approve all displayed
// commands", so the operator cannot tap through on muscle memory. Once the
// signer checks the servers, the button names them.
func approveLabel(s ReviewSnapshot) string {
	switch {
	case s.Enroll != nil:
		return enrollLabel(s.Enroll)
	case s.Check != nil:
		return approveServers(s)
	}
	return ApproveBase + ApproveSuffix(s)
}

func summary(s ReviewSnapshot, items []Item) string {
	hidden := 0
	for _, it := range items {
		hidden += it.HiddenBytes
	}
	what, byteScope := "", "command"
	switch {
	case s.Steps != nil:
		signed := 0
		for _, step := range s.Steps {
			if step.Route.Signed() {
				signed++
			}
		}
		what = fmt.Sprintf("%d command(s): %d signed, %d unsigned read(s)", len(s.Steps), signed, len(s.Steps)-signed)
	case s.Grant != nil:
		what = fmt.Sprintf("standing grant with %d listed command(s)", len(s.Grant.Commands))
	case s.Transfer != nil:
		what, byteScope = "one transfer (two signed legs)", "path"
	case s.Enroll != nil:
		return fmt.Sprintf("enrollment of %d server(s)", len(s.Enroll.Servers))
	default:
		return "one transfer-key registration"
	}
	if hidden == 0 {
		return what + "; no " + byteScope + " bytes hidden"
	}
	return fmt.Sprintf("%s; %d %s byte(s) hidden by display redaction", what, hidden, byteScope)
}

func displayItem(heading, ref, exact string, notes []string, d Display) Item {
	if d.FullyHidden {
		notes = append(notes, LabelFullyHidden)
	}
	return Item{
		Heading: heading, Notes: notes, TextLabel: displayLabel(d, exact), Text: renderDisplay(d),
		Ref: ref, SHA256: d.SHA256, HiddenBytes: d.HiddenBytes,
	}
}

func routeText(r Route) string {
	var b strings.Builder
	b.WriteString(r.Alias)
	if r.Host != "" {
		fmt.Fprintf(&b, " → %s@%s:%d", r.User, r.Host, r.Port)
	}
	if r.Fingerprint != "" {
		b.WriteString(" fp=" + r.Fingerprint)
	}
	return b.String()
}

func stepItems(s ReviewSnapshot) []Item {
	items := make([]Item, len(s.Steps))
	for i, step := range s.Steps {
		ttl := "unsigned"
		if step.Route.Signed() {
			ttl = "ttl=" + strconv.Itoa(step.TTLSeconds) + "s"
		}
		heading := fmt.Sprintf("Command %d/%d [%s] %s sha256=%s",
			step.Ordinal, len(s.Steps), step.Route, ttl, step.Command.SHA256)
		notes := serverNotes(s.checked(step.Ordinal))
		if s.Check != nil && !step.Route.Signed() {
			notes = []string{lineReadNoTarget}
		}
		notes = append(notes, LabelRoute, routeText(step.Target))
		if step.IsUpdate {
			hash := step.UpdateSHA256
			if hash == "" {
				hash = "<malformed hash — the gate will reject this update>"
			}
			notes = append(notes, "New gate SHA-256 (from the signed command bytes): "+hash)
		}
		if b := step.Build; b != nil {
			notes = append(notes, approvalplan.LabelBuildMetadataClient+":",
				fmt.Sprintf("%sstaged_basename=%s staged_version=%s running_version=%s size=%d",
					QuotePrefix, renderDisplay(b.StagedBasename), renderDisplay(b.StagedVersion), renderDisplay(b.RunningVersion), b.Size))
		}
		if r := step.LegacyReason; r != nil {
			var labels []string
			switch {
			case step.IsUpdate:
				labels = []string{approvalplan.LabelBuildMetadataV1}
			case step.Reveal && step.Net:
				labels = []string{approvalplan.LabelRevealJustification, approvalplan.LabelNetworkJustification}
			case step.Net:
				labels = []string{approvalplan.LabelNetworkJustification}
			default:
				labels = []string{approvalplan.LabelRevealJustification}
			}
			for _, label := range labels {
				notes = append(notes, label+":")
			}
			notes = append(notes, QuotePrefix+renderDisplay(*r))
		}
		if step.ExpiryWarning {
			notes = append(notes, fmt.Sprintf("⚠️ Step %d is signed and runs after earlier work; its signature may expire before it starts.", step.Ordinal))
		}
		items[i] = displayItem(heading, "command "+strconv.Itoa(step.Ordinal), LabelExactCommand, notes, step.Command)
	}
	return items
}

func grantItems(g Grant, t *approvalplan.CheckedServer) []Item {
	server := nameOr(t, g.Alias)
	head := Item{Heading: "Standing grant on " + server, Notes: serverNotes(t)}
	if t != nil {
		head.Notes = append(head.Notes, LabelRoute, g.Alias)
	} else {
		head.Notes = append(head.Notes, LabelRoute)
	}
	if g.Fingerprint != "" {
		head.Notes = append(head.Notes, "Host fingerprint: "+g.Fingerprint)
	}
	if g.RegistryEntryDigest != "" {
		head.Notes = append(head.Notes, "Registry entry digest: "+g.RegistryEntryDigest)
	}
	switch {
	case g.User != "":
		head.Notes = append(head.Notes, "Account: "+g.User)
	case g.AutoSigns:
		head.Notes = append(head.Notes, lineGrantNoAccount)
	}
	switch g.Scope {
	case string(approvalplan.GrantScopeAll):
		head.Notes = append(head.Notes, "Scope: ALL commands on "+server)
	case string(approvalplan.GrantScopeCommands):
		head.Notes = append(head.Notes, fmt.Sprintf("Scope: ONLY the %d exact command(s) below", len(g.Commands)))
	default:
		head.Notes = append(head.Notes, "Scope: "+g.Scope)
	}
	duration := time.Duration(g.DurationSeconds) * time.Second
	head.Notes = append(head.Notes, fmt.Sprintf("Duration: %s (%d s), counted from approval", duration, g.DurationSeconds))
	items := []Item{head}
	if g.Instructions != nil {
		items = append(items, instructionItems(*g.Instructions)...)
	}
	for i, c := range g.Commands {
		heading := fmt.Sprintf("Grant command %d/%d sha256=%s", i+1, len(g.Commands), c.SHA256)
		items = append(items, displayItem(heading, "grant command "+strconv.Itoa(i+1), LabelExactCommand, nil, c))
	}
	return items
}

func transferItems(t Transfer, from, to *approvalplan.CheckedServer) []Item {
	endNotes := func(dir string, e TransferEnd, c *approvalplan.CheckedServer) []string {
		var notes []string
		for _, note := range serverNotes(c) {
			notes = append(notes, dir+" — "+note)
		}
		notes = append(notes, dir+": "+keyName(e), dir+" fingerprint ("+LabelPathSupplied+"): "+e.Fingerprint)
		if e.Target != nil {
			notes = append(notes, fmt.Sprintf("%s route %s: %s", dir, strings.TrimPrefix(LabelRoute, "Route "), routeText(*e.Target)))
		}
		if e.PublicKeySHA256 != "" {
			notes = append(notes, dir+" public key sha256="+e.PublicKeySHA256)
		}
		return notes
	}
	head := Item{Heading: "Secret transfer " + t.TransferID, Notes: append(endNotes("From", t.Source, from), endNotes("To", t.Destination, to)...)}
	head.Notes = append(head.Notes, "Mode: "+t.Mode)
	if t.SendSHA256 != "" {
		head.Notes = append(head.Notes,
			fmt.Sprintf("Signed SEND leg sha256=%s ttl=%ds (signer-built)", t.SendSHA256, t.TTLSeconds),
			fmt.Sprintf("Signed RECV leg sha256=%s ttl=%ds (signer-built)", t.RecvSHA256, t.TTLSeconds))
	}
	return []Item{
		head,
		displayItem("Source path ("+LabelPathSupplied+")", "source path", LabelExactValue, nil, t.Source.Path),
		displayItem("Destination path ("+LabelPathSupplied+")", "destination path", LabelExactValue, nil, t.Destination.Path),
	}
}

// keyName is the signer's word for whose key a transfer uses. A name that the
// key only was registered under must not read as a server on the list.
func keyName(e TransferEnd) string {
	registered := `registered as "` + calledAs(e.Label) + `"`
	switch e.KeyNote {
	case approvalplan.KeyNotListed:
		return "key of account " + routeWord(e.Target.User) + ", not on your list, " + registered
	case approvalplan.KeyNoAccount:
		return "key " + registered + ", for no account"
	}
	return "key " + e.Label + " (signer registry)"
}

func registerItem(r Register, effect RegisterEffect, t *approvalplan.CheckedServer) Item {
	account, as := "not named by the request", "as the account that ran the command"
	if r.Account != "" {
		account, as = routeWord(r.Account), "as "+routeWord(r.Account)
	}
	notes := append(serverNotes(t), fmt.Sprintf("Host: %s fp=%s", nameOr(t, r.Label), r.HostFingerprint), "Account: "+account)
	if effect.SavedAs != "" {
		notes = append(notes, "Your list has this server as "+effect.SavedAs+". The keys are saved under that name.")
	}
	if effect.Forgets != "" {
		notes = append(notes, forgetsLine(effect.Forgets))
	}
	notes = append(notes, "Box key: "+r.BoxPub, "ID key: "+r.IDPub)
	return Item{Heading: "Transfer-key registration", Notes: append(notes, keyCheck("On the server's own console, not over SSH", as, ".")...)}
}

func assistView(s ReviewSnapshot, a Assist) (AssistView, error) {
	v := AssistView{State: string(a.State)}
	switch a.State {
	case approvalplan.AssistPreparing:
		if a.Result != nil || a.Reason != "" {
			return AssistView{}, fmt.Errorf("approvalreview: a preparing assist carries no result or reason")
		}
	case approvalplan.AssistUnavailable:
		if a.Result != nil {
			return AssistView{}, fmt.Errorf("approvalreview: an unavailable assist carries no result")
		}
		v.Reason = NeutralizeText(a.Reason)
	case approvalplan.AssistReady:
		if a.Result == nil {
			return AssistView{}, fmt.Errorf("approvalreview: a ready assist needs its result")
		}
		if err := approvalplan.ValidateAssist(*a.Result); err != nil {
			return AssistView{}, err
		}
		readyView(&v, s, *a.Result)
	default:
		return AssistView{}, fmt.Errorf("approvalreview: assist state %q has no review rendering", a.State)
	}
	return v, nil
}

// readyView orders concerns by severity, high first, keeping the model's
// order within one severity.
func readyView(v *AssistView, s ReviewSnapshot, r approvalplan.AssistResult) {
	if s.Legacy {
		v.Verdict = []string{"Alignment: " + AlignmentLegacyMsg}
	} else {
		v.Verdict, v.Where = verdict(s.Kind, r), where(s.Kind, r)
	}
	v.Summary = NeutralizeText(r.Summary)
	for _, severity := range []approvalplan.Severity{approvalplan.SeverityHigh, approvalplan.SeverityCaution, approvalplan.SeverityInfo} {
		for _, c := range r.Concerns {
			if c.Severity == severity {
				v.Concerns = append(v.Concerns, "["+string(severity)+"] "+NeutralizeText(c.Text))
			}
		}
	}
	for _, e := range r.Effects {
		v.Effects = append(v.Effects, NeutralizeText(e))
	}
}
