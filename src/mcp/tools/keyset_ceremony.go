package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// This file is the work of the human-only `sshgate keyset` command (v0.4 slice
// 2b): it brings the signer's new key to every server and takes the old one
// away. No MCP tool may reach it (TestNoMCPToolReachesKeyset). It stores
// nothing: each run asks the signer and every server, and reports what the
// servers answer.

const (
	keysetProbes       = 8 // at a time
	keysetProbeTimeout = 30 * time.Second
	// stagedKeyTimeout bounds the question that `sshgate add` asks the signer
	// while it holds the server's lock.
	stagedKeyTimeout = 10 * time.Second

	keysetAddReason    = "sshgate keyset init: add a signing key"
	keysetRemoveReason = "sshgate keyset prune: remove a signing key"

	keysetBackupText = "Back up the signer's key directory now. prune makes servers accept only the new key, and a backup from before the rotation does not hold it."

	// keysetElsewhere is where this command also has to run: it sees one servers.json.
	keysetElsewhere = "on every other machine and login that uses this signer"
)

// SigningKeys is the signer's answer about its keys. All of it is public.
type SigningKeys = approvalwire.SigningKeys

// KeysetCeremony is what one `sshgate keyset` command works with. Runner needs
// Servers, Phased and Approvals.
type KeysetCeremony struct {
	Runner      *Runner
	SigningKeys func(context.Context) (SigningKeys, error)
	// Lookup asks what the signer's server list says about servers.
	Lookup func(context.Context, []approvalwire.ServerQuery) (approvalwire.ServerLookup, error)
	// Report tells the signer which keys servers accept, for a person who is
	// about to destroy the old one. nil: nobody is told.
	Report      func(context.Context, []approvalwire.ServerReport) (stored []bool, err error)
	GatePubPath string // the staged key that `sshgate add` installs
	Out         io.Writer
}

type rotationState int

const (
	rotationNone      rotationState = iota // S0: one key
	rotationReady                          // S1: the new key exists and does not sign yet
	rotationSwitched                       // S2: the new key signs, the old one still can
	rotationDestroyed                      // S3: only the other key's public half is left
)

type keysetClass string

// The classes of a server, as the totals name them.
const (
	keysetUnreachable keysetClass = "unreachable"
	keysetOldGate     keysetClass = "gate too old"
	keysetBroken      keysetClass = "gate.pub unusable"
	keysetForeign     keysetClass = "unknown key"
	keysetAccount     keysetClass = "another account name"
	keysetBoth        keysetClass = "accepts both keys"
	keysetActive      keysetClass = "accepts only the active key"
	keysetOther       keysetClass = "does not accept the active key"
)

type keysetHost struct {
	name  string // alias, safe to print
	alias string
	entry registry.Entry
	class keysetClass
	text  string // what is printed for class
	seq   uint64
	keys  []ed25519.PublicKey // in the server's order
	why   string              // why the last change did not reach it
	// unlisted: a card for the signer's server list has to come first.
	unlisted bool
}

type keysetRun struct {
	KeysetCeremony
	answer        SigningKeys
	active, other ed25519.PublicKey
	state         rotationState
	hosts         []*keysetHost // the servers that take writes, by alias
}

// KeysetCommand runs `sshgate keyset init`, `switch` or `prune` and returns its
// exit code.
func KeysetCommand(ctx context.Context, ceremony KeysetCeremony, verb string, forcePrune bool) int {
	c := &keysetRun{KeysetCeremony: ceremony}
	var err error
	if c.answer, err = c.SigningKeys(ctx); err != nil {
		c.say("%s", signingKeysRefusal(err))
		c.say("No server was asked or changed.")
		return 1
	}
	if c.answer.Unusable {
		c.say("The signer can't read its key file. Don't restart it: it would not start. Repair the file or put it back from the backup, then run this command again.")
		return 1
	}
	if c.answer.Restart {
		c.say("The signer has a new key on disk but still signs with the old one. Restart it, then run this command again.")
		return 1
	}
	if err := c.readSignerAnswer(); err != nil {
		c.say("The signer's answer about its keys makes no sense: %v. No server was asked or changed. Check the signer's version, then run this command again.", err)
		return 1
	}
	readOnly := 0
	for alias, entry := range c.Runner.Servers.List() {
		if entry.ReadOnly {
			readOnly++
			continue
		}
		name := alias
		if !aliasPattern.MatchString(alias) && !approvalplan.ValidServerName(alias) {
			name = fmt.Sprintf("%.40q", alias)
		}
		c.hosts = append(c.hosts, &keysetHost{name: name, alias: alias, entry: entry})
	}
	slices.SortFunc(c.hosts, func(a, b *keysetHost) int { return strings.Compare(a.alias, b.alias) })
	if len(c.hosts) > 0 {
		c.say("Checking %d server(s)...", len(c.hosts))
	}
	c.probeKeysets(ctx, c.hosts)
	defer c.reportKeys(ctx)
	if staged, _ := os.ReadFile(c.GatePubPath); !isStagedKey(staged, c.active) {
		if err := stageKey(c.GatePubPath, c.active); err != nil {
			c.say("Can't write the staged signing key: %v. No server was changed. Fix this, then run this command again.", err)
			return 1
		}
		c.say("%s now holds the active key. \"sshgate add\" installs it on new servers.", c.GatePubPath)
	}
	c.printKeysets(readOnly)
	switch verb {
	case "init":
		return c.keysetInit(ctx)
	case "switch":
		return c.keysetSwitch()
	case "prune":
		return c.keysetPrune(ctx, forcePrune)
	}
	c.say("unknown keyset command %q", verb)
	return 2
}

// signingKeysRefusal says why the signer did not name its keys, and what to do.
// An older hosted signer is ErrSignerIncompatible around a WireError, so that
// comes first.
func signingKeysRefusal(err error) string {
	var wire *approvalwire.WireError
	switch {
	case errors.Is(err, approvalwire.ErrSignerIncompatible) && errors.As(err, &wire):
		// The forwarder on this machine answered: it knows the request.
		return "The signer server is older than v0.4 and can't replace its key. Update the signer server, then run this command again."
	case errors.Is(err, approvalwire.ErrSignerIncompatible):
		return "The signer is older than v0.4 and can't replace its key. Update the signer, then run this command again."
	case wireCode(err, approvalplan.CodeInvalidRequest):
		return "Key rotation is off: the signer doesn't know the file of its signing key. Set it (key under [paths], or --signing-key-file on a signer server) and restart the signer, then run this command again."
	}
	if text := signerAccessRefusal(err); text != "" {
		return text
	}
	return "The signer did not say which keys it has: " + capability.BoundError(err.Error()) + ". Check the signer, then run this command again."
}

// signerAccessRefusal is the answer to a login or a setup that the signer
// serves no question at all, or "".
func signerAccessRefusal(err error) string {
	switch {
	case wireCode(err, approvalplan.CodeNotFound):
		return "This login isn't allowed to use the signer. Add its uid to allowed_uids in the signer's config and restart the signer, then run this command again."
	case wireCode(err, approvalplan.CodeLifecycleUnavailable):
		return "The signer runs without its approval store or without an Ed25519 signing key, or it can't reach the signer server (down, or a wrong API key). Fix that, then run this command again."
	}
	return ""
}

func (c *keysetRun) say(format string, args ...any) { fmt.Fprintf(c.Out, format+"\n", args...) }

// readSignerAnswer checks the keys as a gate would, which refuses more than
// approvalwire does, and finds the state.
func (c *keysetRun) readSignerAnswer() error {
	set := &keyset.Keyset{Seq: 1}
	for _, text := range []string{c.answer.Active, c.answer.Other} {
		if text == "" && len(set.Keys) == 1 {
			break
		}
		public, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return err
		}
		set.Keys = append(set.Keys, keyset.Key{Kid: sigwire.KeyID(public), Role: keyset.RoleSign, Pub: public})
	}
	if _, err := set.Digest(); err != nil {
		return err
	}
	c.active = set.Keys[0].Pub
	if len(set.Keys) == 2 {
		c.other = set.Keys[1].Pub
	}
	switch {
	case c.other == nil && c.answer.OtherSlot == "" && !c.answer.OtherPrivate:
		c.state = rotationNone
	case c.other != nil && c.answer.OtherSlot == "next":
		c.state = rotationReady
	case c.other != nil && c.answer.OtherSlot == "old" && c.answer.OtherPrivate:
		c.state = rotationSwitched
	case c.other != nil && c.answer.OtherSlot == "old":
		c.state = rotationDestroyed
	default:
		return errors.New("the second key and its slot do not match")
	}
	return nil
}

// isStagedKey reports whether a staged gate.pub holds active and nothing else.
func isStagedKey(staged []byte, active ed25519.PublicKey) bool {
	set, format, err := keyset.Parse(staged)
	return err == nil && format == keyset.FormatLegacy && set.Keys[0].Pub.Equal(active)
}

// stageKey replaces the staged gate.pub in the form the signer writes it.
func stageKey(path string, active ed25519.PublicKey) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "gate.pub-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(active)
	if err := errors.Join(err, f.Chmod(0o644), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// refuseRetiredStagedKey is the question of `sshgate add` before it uploads
// the staged key. A signer that does not answer refuses nothing.
func refuseRetiredStagedKey(ctx context.Context, signingKeys func(context.Context) (SigningKeys, error), staged []byte) error {
	if signingKeys == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, stagedKeyTimeout)
	defer cancel()
	answer, err := signingKeys(ctx)
	if err != nil {
		return nil
	}
	active, err := base64.StdEncoding.DecodeString(answer.Active)
	if err != nil || len(active) != ed25519.PublicKeySize || isStagedKey(staged, active) {
		return nil
	}
	return errors.New(`The staged signing key is not the one the signer uses. Run "sshgate keyset switch", then add the server again.`)
}

// probeKeysets asks each host which keys it accepts and classifies the answer.
func (c *keysetRun) probeKeysets(ctx context.Context, hosts []*keysetHost) {
	probeEach(hosts, func(h *keysetHost) {
		stdout, exit, err := askGate(ctx, c.Runner.Phased, h.entry, keyset.StatusVerb, capability.MaxWireLineBytes)
		c.classifyKeyset(h, stdout, exit, err)
	})
}

// probeEach runs probe for every host, a few at a time.
func probeEach[H any](hosts []H, probe func(H)) {
	slots := make(chan struct{}, keysetProbes)
	var wg sync.WaitGroup
	for _, h := range hosts {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			probe(h)
		})
	}
	wg.Wait()
}

// askGate runs one command that needs no signature. A compromised server can
// neither hold the caller for long nor fill its memory: an answer of more than
// limit bytes is an error.
func askGate(ctx context.Context, phased jobplan.PhasedRunner, server registry.Entry, command string, limit int) (stdout []byte, exit int, err error) {
	ctx, cancel := context.WithTimeout(ctx, keysetProbeTimeout)
	defer cancel()
	out, errOut := &gateAnswer{limit: limit, tooLong: cancel}, &gateAnswer{limit: limit, tooLong: cancel}
	exit, err = phased.RunPhasedTo(ctx, server.Host, server.User, server.Port, command, nil, nil, out, errOut)
	if max(out.kept.Len(), errOut.kept.Len()) > limit {
		err = fmt.Errorf("it answered the check with more than %d bytes", limit)
	}
	return out.kept.Bytes(), exit, err
}

// gateAnswer keeps one byte more than a server may answer and drops the rest:
// a compromised server can send without end. tooLong then ends the read.
type gateAnswer struct {
	kept    bytes.Buffer
	limit   int
	tooLong func()
}

func (a *gateAnswer) Write(p []byte) (int, error) {
	a.kept.Write(p[:min(len(p), a.limit+1-a.kept.Len())])
	if a.kept.Len() > a.limit {
		a.tooLong()
	}
	return len(p), nil
}

// unreachableText says why a server gave no answer. The text about a changed
// host key stays whole, as its next step comes last.
func unreachableText(err error) string {
	if sshpkg.IsHostKeyChanged(err) {
		return fmt.Sprintf("unreachable: %q", err.Error())
	}
	return fmt.Sprintf("unreachable: %.200q", capability.BoundError(err.Error()))
}

// classifyKeyset sets h's class from its answer; the first class that fits
// wins. Nothing the server wrote is printed but an SSH error, quoted, and a
// valid account name.
func (c *keysetRun) classifyKeyset(h *keysetHost, stdout []byte, exit int, err error) {
	is := func(class keysetClass, text string) { h.class, h.text = class, text }
	h.seq, h.keys = 0, nil
	var status struct {
		Format keyset.Format `json:"format"`
		Seq    uint64        `json:"seq"`
		Digest string        `json:"digest"`
		Keys   []struct {
			Kid  string      `json:"kid"`
			Role keyset.Role `json:"role"`
		} `json:"keys"`
		Account *string `json:"account"`
	}
	unreadable := fmt.Sprintf("unreachable: its gate gave no usable answer (exit %d)", exit)
	switch {
	case err != nil:
		is(keysetUnreachable, unreachableText(err))
		return
	case exit == 77:
		is(keysetOldGate, "gate is older than v0.4: update it first (sshgate.update_gate)")
		return
	case exit == 0 && json.Unmarshal(stdout, &status) != nil, exit != 0 && exit != 70:
		is(keysetUnreachable, unreadable)
		return
	case exit == 70, status.Format == keyset.FormatAbsent:
		is(keysetBroken, "its gate.pub is missing or cannot be read: repair it by hand")
		return
	}
	// The kids alone prove nothing: rebuild the set with the full keys, in the
	// server's order, and compare its digest.
	set := &keyset.Keyset{Seq: status.Seq}
	foreign := false
	for _, k := range status.Keys {
		public := c.active
		if c.other != nil && k.Kid == sigwire.KeyID(c.other) {
			public = c.other
		}
		foreign = foreign || k.Role != keyset.RoleSign || k.Kid != sigwire.KeyID(public)
		set.Keys = append(set.Keys, keyset.Key{Kid: k.Kid, Role: k.Role, Pub: public})
		h.keys = append(h.keys, public)
	}
	digest, err := set.Digest()
	accepts := func(key ed25519.PublicKey) bool {
		return slices.ContainsFunc(h.keys, func(k ed25519.PublicKey) bool { return bytes.Equal(k, key) })
	}
	h.seq = status.Seq
	switch {
	case !foreign && (err != nil || status.Seq >= keyset.MaxSeq):
		is(keysetUnreachable, unreadable) // no gate holds such a set, or its numbers are used up
	case foreign || digest != status.Digest:
		is(keysetForeign, "holds a key this signer does not know. If you did not put it there, treat this server as compromised")
	case status.Account == nil:
		is(keysetAccount, "its gate does not say which account it runs as: update it first (sshgate.update_gate)")
	case *status.Account != h.entry.User:
		cause, remedy := accountMismatch(h.name, h.entry, *status.Account)
		if remedy != "" {
			cause += " To fix this, " + remedy
		}
		is(keysetAccount, cause)
	case accepts(c.active) && accepts(c.other):
		is(keysetBoth, string(keysetBoth))
	case accepts(c.active):
		is(keysetActive, string(keysetActive))
	case c.answer.OtherPrivate:
		is(keysetOther, string(keysetOther))
	default:
		is(keysetOther, "accepts only a key that no longer exists: re-key it by hand")
	}
}

func (c *keysetRun) printKeysets(readOnly int) {
	count := map[keysetClass]int{}
	for _, h := range c.hosts {
		count[h.class]++
		c.say("  %s: %s", h.name, h.text)
	}
	var totals []string
	for _, class := range []keysetClass{keysetBoth, keysetActive, keysetOther, keysetAccount, keysetForeign, keysetBroken, keysetOldGate, keysetUnreachable} {
		if count[class] > 0 {
			totals = append(totals, fmt.Sprintf("%s: %d", class, count[class]))
		}
	}
	c.say("Servers: %d. %s", len(c.hosts), strings.Join(totals, ", "))
	if readOnly > 0 {
		c.say("Read-only servers, skipped: %d", readOnly)
	}
	if len(c.hosts) == 0 {
		c.say("No server that takes writes is registered in %s. If you expected some, check that path before you go on.", c.Runner.Servers.Path())
	}
	c.say("")
}

// reportKeys sends the signer the ids of the keys that each gate accepts, as its
// last answer shows them. An answer that doesn't prove its keys, or comes from
// another account, is not sent: the signer then names that server before the old
// key is destroyed. Nothing here changes what the command returns.
func (c *keysetRun) reportKeys(ctx context.Context) {
	if c.Report == nil || len(c.hosts) == 0 {
		return
	}
	var reports []approvalwire.ServerReport
	for _, h := range c.hosts {
		usable := h.class == keysetBoth || h.class == keysetActive || h.class == keysetOther
		// One that the signer's list can't hold would refuse the others' request.
		if !usable || !approvalplan.ValidServerAccount(h.entry.User) || !approvalplan.ValidListFingerprint(h.entry.Fingerprint) {
			continue
		}
		report := approvalwire.ServerReport{Account: h.entry.User, Fingerprint: h.entry.Fingerprint}
		for _, key := range h.keys {
			report.KeyIDs = append(report.KeyIDs, sigwire.KeyID(key))
		}
		reports = append(reports, report)
	}
	stored := 0
	for batch := range slices.Chunk(reports, approvalplan.MaxEnrollServers) {
		answer, err := c.Report(ctx, batch)
		if errors.Is(err, approvalwire.ErrSignerIncompatible) {
			return // it keeps no reports
		}
		if err != nil {
			c.say("The signer took no key ids: %s.", keyReportCause(err))
			if stored == 0 {
				return
			}
			break // it took those of the batches before
		}
		for _, ok := range answer {
			if ok {
				stored++
			}
		}
	}
	c.say("Key ids reported to the signer: %d of %d servers.", stored, len(c.hosts))
}

// keyReportCause is why the signer kept no reported keys.
func keyReportCause(err error) string {
	switch {
	case wireCode(err, approvalplan.CodeNotFound):
		return "this login isn't allowed to use the signer"
	case wireCode(err, approvalplan.CodeLifecycleUnavailable), wireCode(err, approvalplan.CodeStorageUncertain), wireCode(err, approvalplan.CodeBusy):
		return "it can't save them now. Its log says why"
	}
	return strings.TrimSuffix(addedCause(err), ".")
}

// keysetsNot is every host whose class is none of classes.
func (c *keysetRun) keysetsNot(classes ...keysetClass) []*keysetHost {
	return slices.DeleteFunc(slices.Clone(c.hosts), func(h *keysetHost) bool { return slices.Contains(classes, h.class) })
}

func (c *keysetRun) keysetsOf(class keysetClass) (hosts []*keysetHost) {
	for _, h := range c.hosts {
		if h.class == class {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func keysetNames(hosts []*keysetHost) string {
	if len(hosts) == 0 {
		return "none"
	}
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.name
	}
	return strings.Join(names, ", ")
}

// printKeysetsLeft lists what is not done, and why.
func (c *keysetRun) printKeysetsLeft(hosts []*keysetHost) {
	c.say("Not done: %d of %d", len(hosts), len(c.hosts))
	for _, h := range hosts {
		c.say("  %s: %s", h.name, h.text)
		if h.why != "" {
			c.say("    %s", h.why)
		}
	}
	if slices.ContainsFunc(hosts, func(h *keysetHost) bool { return h.class == keysetUnreachable }) {
		c.say("sshgate.ping says why a server is unreachable.")
	}
	var unlisted []string
	for _, h := range hosts {
		if h.unlisted {
			unlisted = append(unlisted, h.name)
		}
	}
	if len(unlisted) > 0 {
		c.say("Enroll these first: sshgate servers enroll %s", strings.Join(unlisted, " "))
	}
}

// sayOnSigner prints an action on the signer's key files for both signers.
func (c *keysetRun) sayOnSigner(action string, restart bool) {
	c.say("  local signer:   sudo -u sshgatesigner /usr/local/bin/sshgate-signer-telegram --config <config> --rotate-key=%s", action)
	if restart {
		c.say("                  sudo systemctl restart sshgate-signer-telegram")
	}
	files := "--signing-key-file <key file>"
	if strings.HasPrefix(action, "destroy-old") {
		files += " --db <database>" // it asks the server list
	}
	c.say("  signer server:  sudo /usr/local/bin/sshgate-signer-server %s --rotate-key=%s", files, action)
	if restart {
		c.say("                  sudo systemctl restart sshgate-signer-server")
	}
}

func (c *keysetRun) sayNewKey() {
	c.say("On the signer's machine, create the new key:")
	c.sayOnSigner("new", false)
	c.say("Then run: sshgate keyset init")
}

// sayGiveUp tells how to give up the new key. Its private half must stay as
// long as a server accepts no other key, unless force says to lose that server.
func (c *keysetRun) sayGiveUp(force bool) {
	if only := c.keysetsOf(keysetOther); len(only) > 0 && c.answer.OtherPrivate {
		if !force {
			c.say(`Run "sshgate keyset init" first: %s accept only the new key`, keysetNames(only))
			c.say(`If one of them never takes the change, "sshgate keyset prune --force-prune" prints how to give up the new key without it.`)
			return
		}
		c.say("These servers will need re-keying by hand once the new key is gone: %s", c.rekeyByHand())
		c.say("  %s", keysetNames(only))
	}
	if unknown := c.keysetsNot(keysetActive, keysetBoth, keysetOther, keysetBroken); len(unknown) > 0 {
		c.say("Not confirmed: %s. One that accepts only the new key needs re-keying by hand once that key is gone.", keysetNames(unknown))
	}
	if c.answer.OtherPrivate {
		c.say(`To give up the new key, run "sshgate keyset init" %s first: a server there that accepts only the new key needs re-keying by hand once that key is gone.`, keysetElsewhere)
		c.say("Then, on the signer's machine:")
	} else {
		c.say("To give up the new key, on the signer's machine:")
	}
	c.sayOnSigner("destroy-next", false)
	c.say("Then run: sshgate keyset prune")
}

func (c *keysetRun) keysetInit(ctx context.Context) int {
	done := []keysetClass{keysetBoth}
	switch c.state {
	case rotationNone, rotationDestroyed:
		c.say("The signer has no new key yet.")
		if late := c.keysetsNot(keysetActive, keysetBroken); c.state == rotationDestroyed && len(late) > 0 {
			c.say(`These servers may still accept the retired key. Run "sshgate keyset prune" first: after --rotate-key=new this signer can no longer remove it.`)
			c.say("  %s", keysetNames(late))
		}
		if c.state == rotationDestroyed {
			c.say(`Run "sshgate keyset prune" %s first: after --rotate-key=new their servers that still accept the retired key need re-keying by hand.`, keysetElsewhere)
		}
		c.sayNewKey()
		return 1
	case rotationSwitched:
		done = append(done, keysetActive)
	}
	if c.answer.OtherPrivate {
		// The signer adds no key that it can't sign with.
		sent := true
		if c.state == rotationReady {
			sent = c.changeKeysets(ctx, c.keysetsOf(keysetActive), c.other, true)
		}
		if sent {
			c.changeKeysets(ctx, c.keysetsOf(keysetOther), c.active, true)
		}
	}
	left := c.keysetsNot(done...)
	if len(left) > 0 {
		c.printKeysetsLeft(left)
	}
	switch {
	case !c.answer.OtherPrivate:
		c.say("The new key's private half is damaged or gone, so the rotation can't go on with it.")
		c.sayGiveUp(false)
		return 1
	case len(left) == 0:
		c.say("Next: sshgate keyset switch")
	default:
		if c.state == rotationReady {
			c.say(`A server that stays away, or never takes the change, does not block the rotation: "sshgate keyset switch" says what it loses.`)
		} else {
			c.say(`A server that never takes the change does not block the rotation: "sshgate keyset prune --force-prune" prints how to finish without it.`)
		}
		c.say("Then run: sshgate keyset init")
	}
	return exitUnless(len(left) == 0)
}

func exitUnless(done bool) int {
	if done {
		return 0
	}
	return 1
}

func (c *keysetRun) keysetSwitch() int {
	if c.state == rotationReady {
		if !c.answer.OtherPrivate {
			c.say("The new key's private half is damaged or gone, so the signer can't switch to it.")
			c.sayGiveUp(false)
			return 1
		}
		if left := c.keysetsNot(keysetBoth); len(left) > 0 {
			c.say("These servers are not ready for the switch:")
			for _, h := range left {
				c.say("  %s: %s", h.name, h.text)
				if loss := switchLoss[h.class]; loss != "" {
					c.say("    %s", loss)
				}
			}
		}
		c.say(`Run "sshgate keyset switch" %s first: it lists those of their servers that would refuse writes after the switch.`, keysetElsewhere)
		c.say("On the signer's machine, switch to the new key:")
		c.sayOnSigner("use-next", true)
		c.say("The restart ends live standing grants.")
		c.say("Then run: sshgate keyset switch")
		return 1
	}
	c.say("The signer signs with %s.", c.answer.Active)
	left := c.keysetsNot(keysetBoth, keysetActive)
	if len(left) > 0 {
		c.say("These servers are not known to accept it:")
		for _, h := range left {
			c.say("  %s: %s", h.name, h.text)
		}
	}
	switch {
	case c.state == rotationSwitched && len(c.keysetsOf(keysetOther)) > 0:
		c.say(keysetBackupText)
		c.say("Next: sshgate keyset init")
	case c.state == rotationSwitched:
		c.say(keysetBackupText)
		c.say("Next: sshgate keyset prune")
	case c.state == rotationDestroyed && len(c.keysetsOf(keysetBoth)) > 0:
		c.say("Next: sshgate keyset prune")
	case len(left) > 0:
		c.say("Then run: sshgate keyset switch")
	}
	return exitUnless(len(left) == 0)
}

// switchLoss is what a server that does not accept both keys loses when the
// new key signs.
var switchLoss = map[keysetClass]string{
	keysetActive:  `refuses writes after the switch until "sshgate keyset init" reaches it`,
	keysetOldGate: "UPDATE THIS GATE FIRST: after the switch it refuses its own update too",
	keysetAccount: "register it again first, or it refuses writes, updates and its own removal after the switch",
	keysetOther:   "refuses writes now, and takes them again after the switch",
	keysetBroken:  "refuses writes until it is repaired",
	keysetForeign: `if it does not accept the new key, it refuses writes after the switch; no "sshgate keyset" command changes it`,
	keysetUnreachable: `if it lacks the new key, it refuses writes after the switch until "sshgate keyset init" reaches it;` +
		" if its gate is older than v0.4, it then refuses its own update too",
}

func (c *keysetRun) keysetPrune(ctx context.Context, force bool) int {
	switch c.state {
	case rotationNone:
		c.say("The signer has only one key: there is nothing to prune.")
		c.say("To replace that key:")
		c.sayNewKey()
		return 1
	case rotationReady:
		c.say("The new key does not sign yet.")
		if c.answer.OtherPrivate {
			c.say("To go on: sshgate keyset switch")
		}
		c.sayGiveUp(force)
		return 1
	}
	if both := c.keysetsOf(keysetBoth); len(both) > 0 {
		if c.state == rotationSwitched {
			c.say(keysetBackupText)
		}
		c.changeKeysets(ctx, both, c.other, false)
	}
	left := c.keysetsNot(keysetActive)
	if len(left) > 0 {
		c.printKeysetsLeft(left)
	}
	switch {
	case c.state == rotationSwitched && len(c.hosts) == 0 && !force:
		c.say("No server was checked, so nothing shows that the old key can go.")
		c.say("Then run: sshgate keyset prune")
		return 1
	case c.state == rotationSwitched && (len(left) == 0 || force):
		c.sayDestroyOld()
	case len(left) == 0:
		c.say("checked: %d servers in %s: %s", len(c.hosts), c.Runner.Servers.Path(), keysetNames(c.hosts))
		// A private half that the signer can't read counts as destroyed.
		c.say("None of them accepts the retired key. If its private key file is still on the signer's machine, --rotate-key=destroy-old there removes it.")
		c.say(`Run "sshgate keyset prune" %s too, before the next --rotate-key=new.`, keysetElsewhere)
	case c.state == rotationSwitched:
		c.say(`If one of them is gone for good, or never takes the change, "sshgate keyset prune --force-prune" prints how to finish without it.`)
		if len(c.keysetsOf(keysetOther)) > 0 {
			c.say(`Then run: sshgate keyset init`)
			break
		}
		c.say("Then run: sshgate keyset prune")
	default:
		if len(c.keysetsOf(keysetOther)) > 0 {
			c.say("To re-key a server by hand: %s", c.rekeyByHand())
		}
		c.say("Then run: sshgate keyset prune")
	}
	return exitUnless(len(left) == 0)
}

func (c *keysetRun) rekeyByHand() string {
	return "over your own admin access, replace ~/.sshgate-gate/gate.pub with " + c.GatePubPath
}

// sayDestroyOld is the end of a rotation. Only --force-prune comes here with
// servers that are not done, and names them. Nothing here deletes a key.
func (c *keysetRun) sayDestroyOld() {
	if only := c.keysetsOf(keysetOther); len(only) > 0 {
		c.say("These servers will need re-keying by hand once the old key is gone: %s", c.rekeyByHand())
		c.say("  %s", keysetNames(only))
	}
	if unknown := c.keysetsNot(keysetActive, keysetOther); len(unknown) > 0 {
		c.say(`Not confirmed. Those that accept both keys need only "sshgate keyset prune" once they are back. Those that turn out to accept only the old key need re-keying by hand.`)
		c.say("  %s", keysetNames(unknown))
	}
	checked := c.keysetsOf(keysetActive)
	c.say(`checked: %d servers in %s: %s. Run "sshgate keyset prune" %s first. Then destroy the old key:`,
		len(checked), c.Runner.Servers.Path(), keysetNames(checked), keysetElsewhere)
	action := "destroy-old"
	if len(checked) < len(c.hosts) {
		action += " --force" // its own check would stop at these servers
	}
	c.sayOnSigner(action, false)
	c.say("After that, take a new backup of the signer's state and delete older ones: they still hold the old key.")
}

// keysetJob builds the approval that adds key to hosts, or removes it.
func (c *keysetRun) keysetJob(hosts []*keysetHost, key ed25519.PublicKey, add bool) (*syncJob, error) {
	reason := keysetRemoveReason
	if add {
		reason = keysetAddReason
	}
	targets, changes := make([]approvalplan.RouteSnapshot, len(hosts)), make([]approvalplan.KeysetChange, len(hosts))
	for i, h := range hosts {
		to := slices.DeleteFunc(slices.Clone(h.keys), func(k ed25519.PublicKey) bool { return k.Equal(key) })
		if add {
			to = append(to, key)
		}
		targets[i], changes[i] = registry.Snapshot(h.alias, h.entry), approvalplan.KeysetChange{Seq: h.seq, From: h.keys, To: to}
	}
	job, _, err := c.Runner.newSyncJob(reason, func(o jobplan.DraftOptions) (approvalplan.ApprovalDraft, error) {
		return jobplan.BuildKeysetChange(o, targets, changes)
	})
	return job, err
}

// changeKeysets adds key to hosts, or removes it, with one approval per 32
// hosts. After each it asks those hosts again: their answer is the result, and
// a step's own ending only gives the reason. A host can end the batch by
// dropping its change; the hosts after it then get an approval of their own, so
// that it can't keep a key on them. It is false once an approval ended with
// nothing sent; the rest is then not asked for.
func (c *keysetRun) changeKeysets(ctx context.Context, hosts []*keysetHost, key ed25519.PublicKey, add bool) bool {
	doing, want := "remove", keysetActive
	if add {
		doing, want = "add", keysetBoth
	}
	// One server that can't be asked for must not refuse the others' request.
	hosts = slices.DeleteFunc(slices.Clone(hosts), func(h *keysetHost) bool {
		_, err := c.keysetJob([]*keysetHost{h}, key, add)
		if err != nil {
			h.why = "not asked for: " + capability.BoundError(err.Error())
		}
		return err != nil
	})
	hosts, err := c.leaveUnlistedOut(ctx, hosts)
	if err != nil {
		c.say("No approval was asked for: %s", addedCause(err))
		return false
	}
	for batch := range slices.Chunk(hosts, approvalplan.MaxSteps) {
		for len(batch) > 0 {
			job, err := c.keysetJob(batch, key, add)
			if err != nil {
				c.say("No approval was asked for: %s", capability.BoundError(err.Error()))
				return false
			}
			c.say("Asking for approval: %s key %s on %d server(s): %s", doing, base64.StdEncoding.EncodeToString(key), len(batch), keysetNames(batch))
			c.say("Approve it only if the card shows this key. Waiting...")
			ready := batch[0].class // of every host in hosts
			res := job.execute(ctx)
			c.probeKeysets(ctx, batch)
			var changed []*keysetHost
			for i, h := range batch {
				if h.class == want {
					changed = append(changed, h)
				} else if res.run != nil {
					h.why = keysetStepEnding(res.run, i)
				}
			}
			c.say("Checked again, %s: %s (%d of %d)", want, keysetNames(changed), len(changed), len(batch))
			c.say("")
			if res.run == nil {
				c.say("The approval did not go through: %s", keysetApprovalEnding(res))
				return false
			}
			sent := slices.IndexFunc(res.run.Steps, func(s jobplan.StepExecution) bool { return s.Result.Status == "" })
			if sent < 1 {
				break
			}
			ended := batch[sent-1]
			batch = slices.DeleteFunc(slices.Clone(batch[sent:]), func(h *keysetHost) bool { return h.class != ready })
			if len(batch) > 0 {
				c.say("%s ended this batch, so the servers after it did not get the change. Asking for them again.", ended.name)
			}
		}
	}
	return true
}

// leaveUnlistedOut drops the hosts that the signer signs nothing for: one of
// them would refuse the others' request.
func (c *keysetRun) leaveUnlistedOut(ctx context.Context, hosts []*keysetHost) ([]*keysetHost, error) {
	list := &enrollRun{ServersCeremony: ServersCeremony{Runner: c.Runner, Out: c.Out, Lookup: c.Lookup}}
	for _, h := range hosts {
		list.all = append(list.all, newEnrollHost(h.alias, h.entry))
	}
	ask := list.all
	if len(hosts) > 0 && !slices.ContainsFunc(ask, func(h *enrollHost) bool { return h.asks }) {
		// The question can't hold their names, so ask about another server: the
		// answer also says whether checks are on.
		for _, h := range c.hosts {
			if other := newEnrollHost(h.alias, h.entry); other.asks {
				ask = []*enrollHost{other}
				break
			}
		}
	}
	err := list.askList(ctx, ask)
	if err != nil && !errors.Is(err, approvalwire.ErrSignerIncompatible) {
		return nil, err
	}
	if err != nil || !list.on {
		return hosts, nil // no list, or nobody checks it
	}
	var rest []*keysetHost
	for i, h := range hosts {
		on := list.all[i]
		why := on.cause
		switch {
		case on.state.NameTaken:
			why = on.nameTaken()
		case on.asks && !on.state.Listed:
			why, h.unlisted = "it is not on the signer's list", true
		}
		if why == "" {
			rest = append(rest, h)
			continue
		}
		h.why = "not asked for: " + why
	}
	return rest, nil
}

// keysetStepEnding is why step i left its host without the change.
func keysetStepEnding(run *jobplan.RunResult, i int) string {
	step := run.Steps[i]
	switch {
	case step.Result.Status == "":
		return "not sent: the batch ended at an earlier server"
	case step.Outcome.Message != "":
		return capability.BoundError(step.Outcome.Message)
	case step.Result.Status == approvalplan.StepSucceeded:
		return "its gate confirmed the change, but this check does not show it"
	}
	return step.Result.Annotation
}

// keysetApprovalEnding says for the person at the terminal why nothing was sent.
func keysetApprovalEnding(res syncResult) string {
	if res.denial != nil {
		switch res.denial.VerdictClass {
		case VerdictApprovalDenied:
			return "it was declined."
		case VerdictApprovalTimeout:
			return "it expired before anyone approved it."
		case VerdictApprovalPending:
			return "no usable decision came in time. Approving it now changes nothing."
		case VerdictUnknown:
			return "the signer's answer was lost. If the request still shows up, decline it."
		}
	}
	switch {
	case res.err == nil:
		return "it ended without a result."
	case errors.Is(res.err, signpkg.ErrUnreachable):
		return "the signer can't be reached. Check that it runs."
	case errors.Is(res.err, signpkg.ErrSignerPermission):
		return "your login may not use the signer's socket. Log out and in again after joining the group sshgatesigner."
	}
	return capability.BoundError(strings.TrimPrefix(res.err.Error(), "tools: "))
}
