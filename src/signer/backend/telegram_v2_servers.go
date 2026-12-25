package backend

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	ar "github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// removeServerPrefix starts the data of a button that removes a server:
// v:s:<snapshot ID 12>:<challenge 16>. The name isn't in it, as it may not fit.
const removeServerPrefix = "v:s:"

// maxCallbackAnswer is Telegram's limit for the answer to a tap.
const maxCallbackAnswer = 200

const serversUsage = "usage: /servers, or /servers <name>"

// handleServers runs only after the E64 gate. Without an argument it shows the
// signer's server list, with a name that one server and the button to remove it.
// Removing is only possible here: no agent can reach it.
func (t *TelegramBackend) handleServers(m *tgbotapi.Message) {
	name := strings.TrimSpace(m.CommandArguments())
	runtime := t.approvalCallbacks.runtime
	engine, err := runtime.Current()
	var list serverlist.List
	if err != nil {
		err = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	} else {
		list, err = engine.ServerList()
	}
	var refusal *ap.Refusal
	switch {
	case strings.ContainsAny(name, " \t\n"):
		t.refuseCommand("servers", serversUsage, "usage")
		return
	case callbackUnavailable(err):
		t.refuseCommand("servers", "signer recovering — try again", "recovering")
		return
	case errors.Is(err, lifecycle.ErrNoServerList):
		t.refuseCommand("servers", "This signer keeps no server list, so it checks no server names.", "no_list")
		return
	case errors.As(err, &refusal):
		cause := "the file is damaged"
		if why := engine.ServerListUnusable(); why != nil {
			cause = excerptText(why.Error(), 300)
		}
		t.refuseCommand("servers", "The signer can't read its server list, so it signs nothing: "+cause+"\nPut a good copy back and restart the signer.", refusal.Name)
		return
	case err != nil:
		t.refuseCommand("servers", "servers failed — try again", "error")
		return
	}
	if name == "" {
		t.queueBurst("send server list", "Could not send the full list — send /servers again.", func(ctx context.Context, b *approvalBurst, chat int64) error {
			for _, part := range serverListParts(list) {
				message := tgbotapi.NewMessage(chat, part)
				message.DisableWebPagePreview = true
				if _, err := b.send(ctx, message); err != nil {
					return err
				}
			}
			return nil
		}, nil)
		return
	}
	for _, entry := range list.Entries {
		if strings.EqualFold(entry.Name, name) {
			t.offerRemoval(engine, list, entry)
			return
		}
	}
	t.refuseCommand("servers", excerptText(name, 80)+" is not on the list — send /servers to see it", "not_found")
}

func (t *TelegramBackend) offerRemoval(engine *lifecycle.Engine, list serverlist.List, entry ap.ServerEntry) {
	snapshots, admin := t.approvalCallbacks.runtime.Snapshots(), t.approvalOperator()
	id, challenge, err := snapshots.RemoveServer(engine, admin, entry)
	switch {
	case callbackUnavailable(err):
		t.refuseCommand("servers", "signer recovering — try again", "recovering")
		return
	case err != nil:
		t.refuseCommand("servers", "servers failed — try again", "error")
		return
	}
	by, at := engine.ServerEnrolled(entry.Name)
	text := serverText(list, entry, by, at)
	button := tgbotapi.NewInlineKeyboardButtonData("Remove "+entry.Name, removeServerPrefix+id+":"+challenge)
	t.queueBurst("send server", "Could not show the server — send the command again.", func(ctx context.Context, b *approvalBurst, chat int64) error {
		message := tgbotapi.NewMessage(chat, text)
		message.DisableWebPagePreview = true
		message.ReplyMarkup = tgbotapi.NewInlineKeyboardMarkup(tgbotapi.NewInlineKeyboardRow(button))
		_, err := b.send(ctx, message)
		return err
	}, func() { snapshots.Discard(admin, id) })
}

// serverListParts shows as many servers as fit into snapshotPartsMax messages
// and counts the others.
func serverListParts(list serverlist.List) []string {
	header := "Server names are checked."
	if !list.On {
		header = "Server names are NOT checked: the signer signs for any server."
	}
	total := len(list.Entries)
	if total == 0 {
		return []string{header + "\nThe list is empty."}
	}
	lines := make([]string, total)
	for i, entry := range list.Entries {
		lines[i] = serverLine(entry)
	}
	show := func(n int) []string {
		out := append([]string{fmt.Sprintf("%s On the list: %d.", header, total), ""}, lines[:n]...)
		if n < total {
			out = append(out, fmt.Sprintf("and %d more", total-n))
		}
		return packParts(out)
	}
	if parts := show(total); len(parts) <= snapshotPartsMax {
		return parts
	}
	tooMany := sort.Search(total, func(n int) bool { return len(show(n)) > snapshotPartsMax })
	return show(tooMany - 1)
}

func serverLine(e ap.ServerEntry) string {
	line := e.Name + " · " + addressWord(e.Account) + "@" + net.JoinHostPort(addressWord(e.Host), strconv.Itoa(e.Port))
	if e.ReadOnly {
		line += " · read-only"
	}
	return line
}

// addressWord quotes an account or a host with characters that such names don't
// have: "root · web-2" must not read as another server.
func addressWord(s string) string {
	for _, c := range s {
		alnum := c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if !alnum && !strings.ContainsRune("._-@:$%", c) {
			return `"` + ar.NeutralizeText(s) + `"`
		}
	}
	return s
}

// sameMachine names the other servers on the list that share a host key with e.
func sameMachine(list serverlist.List, e ap.ServerEntry) string {
	const most = 10 // The message has room for them, however long they are.
	var names []string
	for _, other := range list.Entries {
		if other.Name != e.Name && slices.ContainsFunc(other.Fingerprints, func(fp string) bool { return slices.Contains(e.Fingerprints, fp) }) {
			names = append(names, other.Name)
		}
	}
	if len(names) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), len(names)-most)
	}
	return strings.Join(names, ", ")
}

func serverText(list serverlist.List, e ap.ServerEntry, by string, at time.Time) string {
	lines := []string{serverLine(e), "", "Host keys:"}
	lines = append(lines, e.Fingerprints...)
	if by != "" {
		lines = append(lines, "", fmt.Sprintf("Enrolled by %s at %s UTC.", ar.NeutralizeText(by), at.UTC().Format("2006-01-02 15:04:05")))
	}
	warning := "Remove it? Its open requests and grants end. It gets no more signatures, except to remove its gate, and no more read leases. "
	if !list.On {
		warning = "Remove it? Server names are not checked, so its requests and grants stay, and it still gets signatures. It gets no more read leases. "
	}
	if others := sameMachine(list, e); others != "" {
		warning += "Note: the same machine stays on the list as " + others + ", so signatures that name no account still work for " + e.Name + " until its gate is removed. "
	}
	return strings.Join(append(lines, "", warning+"If you enroll it again, the card says NEW, not DIFFERENT HOST KEY: check its host keys.",
		"", fmt.Sprintf("The button works once, within %d minutes.", lifecycle.SnapshotTTL/time.Minute)), "\n")
}

// handleRemoveServer applies the tap on a Remove button: the owner's, in the
// private chat, once, and only if the server is still as it was shown.
func (t *TelegramBackend) handleRemoveServer(cb *tgbotapi.CallbackQuery) {
	id, challenge, ok := parseRemoveServerCallback(cb.Data)
	if !ok {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	if t.refuseTap(cb, "servers") {
		return
	}
	change, err := t.approvalCallbacks.runtime.Snapshots().ConfirmRemoveServer(t.approvalOperator(), id, challenge)
	text, reason := removalAnswer(change, err)
	switch reason {
	case "":
		t.auditRemoval("server_removed", change)
	case "uncertain":
		t.auditRemoval("server_removal_uncertain", change)
	default:
		t.auditCommandRefusal("servers", reason)
	}
	short := text
	if len(short) > maxCallbackAnswer { // then only the message says it all
		short, _, _ = strings.Cut(short, ". ")
	}
	t.answerApprovalCallback(cb, short)
	if reason == lifecycle.RefusedWrongAdmin || reason == lifecycle.RefusedWrongChallenge {
		return // the offer is still good
	}
	message := cb.Message.MessageID
	if reason != "" && reason != "uncertain" {
		t.retireOffer(message)
		return
	}
	t.queueOfferEdit("edit server removal", func(chat int64) tgbotapi.Chattable {
		return tgbotapi.NewEditMessageTextAndMarkup(chat, message, text, noButtons())
	})
}

// refuseTap refuses a tap on a button of command's reply that isn't the owner's
// in the private chat, and reports whether it did.
func (t *TelegramBackend) refuseTap(cb *tgbotapi.CallbackQuery, command string) bool {
	_, chatErr := t.approvalChat()
	refused := ""
	switch {
	case t.approvalCallbacks == nil:
		refused = lifecycle.RefusedUnknown
	case cb.From == nil || cb.From.ID != t.allowedUserID:
		refused = "wrong_user"
	case cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != t.allowedUserID || !cb.Message.Chat.IsPrivate():
		refused = "not_private"
	case chatErr != nil:
		t.logger.Printf("telegram %s tap refused: no linked private chat", command)
		refused = "no_private_chat"
	default:
		return false
	}
	t.auditCommandRefusal(command, refused)
	t.answerApprovalCallback(cb, lifecycle.ErrSnapshotExpired.Error())
	return true
}

func parseRemoveServerCallback(data string) (id, challenge string, ok bool) {
	rest, ok := strings.CutPrefix(data, removeServerPrefix)
	if !ok || len(data) > maxTelegramCallbackBytes {
		return "", "", false
	}
	id, challenge, ok = strings.Cut(rest, ":")
	return id, challenge, ok && ap.ValidCardHandle(id) && ap.ValidChallenge(challenge)
}

// removalAnswer returns the operator's answer and, unless the server was
// removed, the audit's reason.
func removalAnswer(change lifecycle.ListChange, err error) (text, reason string) {
	var refused *lifecycle.RefusedConfirm
	var coded *ap.CodeError
	var refusal *ap.Refusal
	name := change.Server.Name
	switch {
	case errors.As(err, &refused):
		return err.Error(), refused.Reason
	case errors.Is(err, lifecycle.ErrServerChanged):
		return "the list changed — send the command again", "changed"
	case errors.As(err, &refusal):
		return refusal.Text, refusal.Name
	case errors.As(err, &coded) && coded.Code == ap.CodeStorageUncertain:
		return "Outcome unknown. Send /servers " + name + " to see whether it is still listed.", "uncertain"
	case callbackUnavailable(err):
		return "signer recovering — try again", "recovering"
	case err != nil:
		return "Not removed: the signer could not save it — send the command again", "write_failed"
	}
	text = "Removed " + name + "."
	if change.SignedUntil.IsZero() {
		return text + " Server names are not checked, so its requests and grants stay, and it still gets signatures. It gets no more read leases.", ""
	}
	noun := "approvals"
	if change.Ended == 1 {
		noun = "approval"
	}
	text += fmt.Sprintf(" %d open %s ended.", change.Ended, noun)
	if change.Unfinished {
		text += " The signer is recovering and ends the rest before it goes on."
	}
	return text + fmt.Sprintf(" Signatures already handed out stop working by %s UTC (at most %d s).",
		change.SignedUntil.UTC().Format("15:04:05"), (sigwire.MaxSigValidity+sigwire.MaxClockSkew)/time.Second), ""
}

// auditRemoval records who took which server off the list.
func (t *TelegramBackend) auditRemoval(event string, change lifecycle.ListChange) {
	e := change.Server
	t.auditDecision(event+"{"+e.Name+"}", []string{"account " + e.Account}, e.Fingerprints)
}

// auditDecision records what the owner did with a button. It stands even if the
// row can't be written.
func (t *TelegramBackend) auditDecision(transition string, commands, servers []string) {
	if t.CommandAudit == nil {
		return
	}
	operator := t.approvalOperator()
	err := t.CommandAudit.Write(signerkit.AuditEvent{
		TS: time.Now(), Status: "approval-" + transition, Commands: commands, Servers: servers,
		ApprovedBy: operator, AuthMode: "human", Approval: &ap.AuditMetadata{Transition: transition, DecidedBy: operator},
	})
	if err != nil {
		t.logger.Printf("telegram audit of %s failed", transition)
	}
}
