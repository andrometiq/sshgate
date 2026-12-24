package approvalreview

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// lineChange writes the line of one change of one server, or "".
type lineChange func(approvalplan.EnrollServer) string

func onChange(change string, line lineChange) lineChange {
	return func(e approvalplan.EnrollServer) string {
		if !slices.Contains(e.Effect.Changes, change) {
			return ""
		}
		return line(e)
	}
}

// warningLines are the changes that can be an attack, the worst first. They
// agree with serverlist.Suspicious.
var warningLines = []lineChange{
	onChange(approvalplan.ChangeHostKey, func(e approvalplan.EnrollServer) string {
		return "⚠️ DIFFERENT HOST KEY: " + nameAccount(e) + ". It was reinstalled, or this is another server with the same name, or something is posing as it."
	}),
	onChange(approvalplan.ChangeRenamed, func(e approvalplan.EnrollServer) string {
		return "⚠️ RENAMED: " + e.Effect.Was.Name + " becomes " + e.Name + ". If these are two machines, tap Deny: each needs its own host keys."
	}),
	onChange(approvalplan.ChangeHostKeys, func(e approvalplan.EnrollServer) string {
		return fmt.Sprintf("⚠️ HOST KEYS CHANGED: %s. %d added, %d removed.", e.Name,
			len(without(e.Fingerprints, e.Effect.Was.Fingerprints)), len(removedKeys(e)))
	}),
	func(e approvalplan.EnrollServer) string {
		if len(e.Effect.SharesKeyWith) == 0 {
			return ""
		}
		return "⚠️ SAME HOST KEY as " + strings.Join(e.Effect.SharesKeyWith, ", ") + ": " + nameAccount(e) + ". One machine, two accounts?"
	},
	func(e approvalplan.EnrollServer) string {
		if len(e.Effect.LooksLike) == 0 {
			return ""
		}
		return "⚠️ LOOKS LIKE " + strings.Join(e.Effect.LooksLike, ", ") + ": " + nameAccount(e) + ". Check the spelling."
	},
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferLabel == "" {
			return ""
		}
		return `⚠️ USES transfer keys registered earlier as "` + e.Effect.XferLabel + `": ` + e.Name + "."
	},
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferKeys != approvalplan.XferReplaces {
			return ""
		}
		return "⚠️ REPLACES the transfer keys of " + e.Name + "."
	},
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferKeys != approvalplan.XferDrops {
			return ""
		}
		return "⚠️ DROPS the transfer keys of " + e.Name + ": the signer has different pairs for it. Then run: " + rotateCommand + e.Name
	},
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferKeys != approvalplan.XferAdds || isNew(e) {
			return ""
		}
		return "⚠️ ADDS transfer keys for " + e.Name + "."
	},
	func(e approvalplan.EnrollServer) string {
		if !usesItsOwn(e) || isNew(e) {
			return ""
		}
		return "⚠️ USES the transfer keys registered earlier for " + e.Name + "."
	},
}

func isNew(e approvalplan.EnrollServer) bool {
	return e.Effect.Changes[0] == approvalplan.ChangeNew
}

// usesItsOwn reports whether a line uses keys whose old name needs no word.
func usesItsOwn(e approvalplan.EnrollServer) bool {
	return e.Effect.XferKeys == approvalplan.XferUses && e.Effect.XferLabel == ""
}

const rotateCommand = "sshgate xfer-rotate "

// keyNotes are about transfer keys that this server doesn't use. They warn of
// nothing, so they stand only with the server itself.
var keyNotes = []lineChange{
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferForgetsLabel == "" {
			return ""
		}
		return forgetsLine(e.Effect.XferForgetsLabel)
	},
	func(e approvalplan.EnrollServer) string {
		if e.Effect.XferUnused == "" {
			return ""
		}
		return e.Name + ` gets no transfer keys from this card: those registered earlier as "` + e.Effect.XferUnused +
			`" are not taken over. To send files to or from it, run: ` + rotateCommand + e.Name
	},
}

func forgetsLine(label string) string {
	return `Other transfer keys, registered earlier as "` + label + `" without an account, are deleted.`
}

// plainLines are the other changes of a server that is on the list.
var plainLines = []lineChange{
	onChange(approvalplan.ChangeAccount, func(e approvalplan.EnrollServer) string {
		return "OTHER ACCOUNT: " + e.Name + " was " + routeWord(e.Effect.Was.Account) + ", becomes " + routeWord(e.Account) + "."
	}),
	onChange(approvalplan.ChangeNowWrites, func(e approvalplan.EnrollServer) string {
		return "NOW TAKES WRITES: " + nameAccount(e) + " was read-only."
	}),
	onChange(approvalplan.ChangeNowReadOnly, func(e approvalplan.EnrollServer) string {
		return "NOW READ-ONLY: " + nameAccount(e) + " took writes."
	}),
	onChange(approvalplan.ChangeAddress, func(e approvalplan.EnrollServer) string {
		return "NEW ADDRESS: " + e.Name + " is now at " + address(e.ServerEntry) + "."
	}),
	func(e approvalplan.EnrollServer) string {
		if !usesItsOwn(e) || !isNew(e) {
			return ""
		}
		return "USES the transfer keys registered earlier for " + e.Name + "."
	},
}

// addsLine is for a card with several servers. One server has it above its keys.
func addsLine(e approvalplan.EnrollServer) string {
	if e.Effect.XferKeys != approvalplan.XferAdds || !isNew(e) {
		return ""
	}
	return "ADDS transfer keys for " + e.Name + "."
}

// changeLines goes through the kinds of changes first, so that the worst of all
// servers come before the rest.
func changeLines(servers []approvalplan.EnrollServer, kinds ...lineChange) []string {
	var out []string
	for _, kind := range kinds {
		for _, e := range servers {
			if line := kind(e); line != "" {
				out = append(out, line)
			}
		}
	}
	return out
}

func enrollWarnings(e *approvalplan.EnrollServers) []string {
	return changeLines(e.Servers, warningLines...)
}

// routeWord is an account or a host as the client wrote it. Anything but the
// characters that such names have is quoted, so that `root),web-2(root` can't
// pass for two servers.
func routeWord(s string) string {
	for _, c := range []byte(s) {
		alnum := c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
		if !alnum && !strings.ContainsRune("._-@:$%", rune(c)) {
			return `"` + s + `"`
		}
	}
	return s
}

func nameAccount(e approvalplan.EnrollServer) string {
	return e.Name + " (" + routeWord(e.Account) + ")"
}

func address(e approvalplan.ServerEntry) string {
	return net.JoinHostPort(routeWord(e.Host), strconv.Itoa(e.Port))
}

func entryLine(e approvalplan.EnrollServer) string {
	line := e.Name + " · " + routeWord(e.Account) + "@" + address(e.ServerEntry)
	if e.ReadOnly {
		line += " · read-only"
	}
	return line
}

// quietKind heads a line that is new, or that changes nothing at all.
func quietKind(e approvalplan.EnrollServer) string {
	switch {
	case isNew(e):
		return "NEW: "
	case e.Effect.Changes[0] == approvalplan.ChangeSame && e.Effect.XferKeys == "" && len(e.Effect.XferForgets) == 0:
		return "NO CHANGE: "
	}
	return ""
}

// enrollQuiet is the servers that a card with several only lists by name, the
// new ones first.
func enrollQuiet(e *approvalplan.EnrollServers) []string {
	var added, same []string
	for _, line := range e.Servers {
		switch quietKind(line) {
		case "NEW: ":
			account := routeWord(line.Account)
			if line.ReadOnly {
				account += ", read-only"
			}
			added = append(added, line.Name+" ("+account+")")
		case "NO CHANGE: ":
			same = append(same, line.Name)
		}
	}
	return append(added, same...)
}

func quietLines(e *approvalplan.EnrollServers, shown int) []string {
	all := enrollQuiet(e)
	added := 0
	for _, line := range e.Servers {
		if isNew(line) {
			added++
		}
	}
	var out []string
	for _, group := range []struct {
		head  string
		names []string
	}{{"NEW: ", all[:added]}, {"NO CHANGE: ", all[added:]}} {
		n := min(shown, len(group.names))
		shown -= n
		rest := len(group.names) - n
		switch {
		case len(group.names) == 0:
		case rest == 0:
			out = append(out, group.head+strings.Join(group.names, ", "))
		case n == 0:
			out = append(out, group.head+serverCount(rest)+", see the parts")
		default:
			out = append(out, fmt.Sprintf("%s%s and %d more, see the parts", group.head, strings.Join(group.names[:n], ", "), rest))
		}
	}
	return out
}

func serverCount(n int) string { return countOf(n, "server") }

func countOf(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func enrollTitle(e *approvalplan.EnrollServers) string {
	return "ENROLL " + strings.ToUpper(serverCount(len(e.Servers))) + " on your signer's list"
}

// enrollLines are the first lines of an enrollment. A single server has its
// keys here, several have them in the parts.
func enrollLines(e *approvalplan.EnrollServers, d detail) []string {
	out := []string{enrollTitle(e) + ":"}
	if len(e.Servers) == 1 {
		out = append(out, serverBlock(e.Servers[0])...)
	} else {
		out = append(out, enrollWarnings(e)...)
		out = append(out, changeLines(e.Servers, plainLines...)...)
		out = append(out, changeLines(e.Servers, addsLine)...)
		out = append(out, quietLines(e, d.names)...)
		out = append(out,
			"Check the keys in each server's part. On each server's own console, not over SSH, run:", keyListCommand,
			"The output must show exactly the keys in that server's part, no more and no fewer. If not, tap Deny.")
	}
	if e.Checks == approvalplan.ChecksTurnsOn {
		out = append(out, "CHECKS TURN ON with this approval. After it, a server that is not on your list gets no signature.")
	}
	if len(e.StopsWorking) > 0 {
		out = append(out, "⚠️ These will stop working until you enroll them: "+quotedNames(e.StopsWorking)+andMore(e.StopsMore)+".")
	}
	if len(e.Misnamed) > 0 {
		out = append(out, "⚠️ Recent requests used these names for other servers than your list does. If a machine still does, rename them there, or its requests are refused: "+
			quotedNames(e.Misnamed)+andMore(e.MisnamedMore)+".")
	}
	if line := endsLine(e); line != "" {
		out = append(out, line)
	}
	if e.Checks == approvalplan.ChecksStaysOff {
		out = append(out, "Checks stay OFF after this card.")
	}
	return out
}

func quotedNames(names []string) string { return `"` + strings.Join(names, `", "`) + `"` }

func andMore(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" and %d more", n)
}

func endsLine(e *approvalplan.EnrollServers) string {
	var ended []string
	if e.EndsGrants > 0 {
		ended = append(ended, countOf(e.EndsGrants, "live grant"))
	}
	if e.EndsRequests > 0 {
		ended = append(ended, countOf(e.EndsRequests, "open request"))
	}
	if len(ended) == 0 {
		return ""
	}
	line := "⚠️ ENDS " + strings.Join(ended, " and ")
	names := make([]string, len(e.EndsNames))
	for i, name := range e.EndsNames {
		// A server that isn't on the list has only the client's name.
		if names[i] = name; !approvalplan.ValidServerName(name) {
			names[i] = `"` + name + `"`
		}
	}
	if len(names) > 0 {
		line += ": " + strings.Join(names, ", ") + andMore(e.EndsMore)
	}
	return line + "."
}

func enrollClosing(e *approvalplan.EnrollServers, d detail) []string {
	warnings := enrollWarnings(e)
	if len(warnings) == 0 {
		return []string{enrollTitle(e) + "."}
	}
	out := append([]string{enrollTitle(e) + ":"}, warnings[:d.warnings]...)
	if rest := len(warnings) - d.warnings; rest > 0 {
		out = append(out, "⚠️ "+countOf(rest, "more warning")+" at the top of this card.")
	}
	return out
}

// serverBlock is everything about one line: what it changes, its keys, and how
// a person checks them.
func serverBlock(e approvalplan.EnrollServer) []string {
	one := []approvalplan.EnrollServer{e}
	out := changeLines(one, warningLines...)
	out = append(out, changeLines(one, plainLines...)...)
	out = append(out, changeLines(one, keyNotes...)...)
	head := quietKind(e)
	if head == "" {
		head = "ENTRY: "
	}
	out = append(out, head+entryLine(e))
	out = append(out, e.Fingerprints...)
	exactly := "The output must show exactly this 1 key. If it is missing, or there is another one, tap Deny."
	if n := len(e.Fingerprints); n > 1 {
		exactly = fmt.Sprintf("The output must show exactly these %d keys. If one is missing, or there is another one, tap Deny.", n)
	}
	out = append(out, "Check the host keys. On the server's own console, not over SSH, run:", keyListCommand, exactly,
		"Only lines that end in (RSA), (ECDSA) or (ED25519) count. Others, such as (MLDSA44-ED25519), (DSA) or CERT, count only if their key is above.")
	if removed := removedKeys(e); len(removed) > 0 {
		out = append(out, "REMOVED. These must NOT be in the output. If one is, tap Deny:")
		out = append(out, removed...)
	}
	head, box, id, orElse := "", e.BoxPub, e.IDPub, "."
	switch e.Effect.XferKeys {
	case approvalplan.XferAdds:
		head = "ADDS transfer keys for "
	case approvalplan.XferReplaces:
		head = "New transfer keys for "
	case approvalplan.XferUses:
		head, box, id = "Transfer keys of ", e.Effect.UsesBoxPub, e.Effect.UsesIDPub
		orElse = " and run: " + rotateCommand + e.Name
	default:
		return out
	}
	out = append(out, head+e.Name+":", box, id)
	return append(out, keyCheck("On the same console", "as "+routeWord(e.Account), orElse)...)
}

// keyCheck is how a person checks transfer keys: only the gate of that account
// can say which are its own.
func keyCheck(where, as, orElse string) []string {
	return []string{
		where + ", " + as + ", run: ~/.sshgate-gate/gate genkeys",
		"It must print exactly these two keys. If not, tap Deny" + orElse,
	}
}

// removedKeys are the keys that a server on the list loses while it keeps
// others. If it keeps none, the card says DIFFERENT HOST KEY instead.
func removedKeys(e approvalplan.EnrollServer) []string {
	if !slices.Contains(e.Effect.Changes, approvalplan.ChangeHostKeys) {
		return nil
	}
	return without(e.Effect.Was.Fingerprints, e.Fingerprints)
}

func without(keys, others []string) []string {
	var out []string
	for _, key := range keys {
		if !slices.Contains(others, key) {
			out = append(out, key)
		}
	}
	return out
}

func enrollItems(e *approvalplan.EnrollServers) []Item {
	if len(e.Servers) == 1 {
		return []Item{}
	}
	items := make([]Item, len(e.Servers))
	for i, line := range e.Servers {
		items[i] = Item{Heading: fmt.Sprintf("Server %d/%d: %s", i+1, len(e.Servers), line.Name), Notes: serverBlock(line)}
	}
	return items
}

// enrollLabel puts the worst that the card says onto the Approve button.
func enrollLabel(e *approvalplan.EnrollServers) string {
	target := serverCount(len(e.Servers))
	if len(e.Servers) == 1 {
		target = buttonName(e.Servers[0].Name)
	}
	var first []string
	switch {
	case slices.ContainsFunc(e.Servers, func(l approvalplan.EnrollServer) bool {
		return slices.Contains(l.Effect.Changes, approvalplan.ChangeHostKey)
	}):
		first = append(first, "DIFFERENT HOST KEY")
	case len(enrollWarnings(e)) > 0:
		first = append(first, "CHECK THE WARNINGS")
	}
	if e.Checks == approvalplan.ChecksTurnsOn {
		first = append(first, "CHECKS ON")
	}
	if len(first) == 0 {
		return approvalplan.GlyphCheck + " Enroll " + target
	}
	return approvalplan.GlyphCheck + " " + strings.Join(first, ", ") + ": enroll " + target
}

// enroll takes over the signer's card. A person compares the keys with what a
// console prints, so only their one printed form gets through.
func (b *builder) enroll(e *approvalplan.EnrollServers) *approvalplan.EnrollServers {
	for i, line := range e.Servers {
		field := fmt.Sprintf("enroll_servers.servers[%d]", i)
		b.entry(field, line.ServerEntry)
		if line.Effect.Was != nil {
			b.entry(field+".effect.was", *line.Effect.Was)
		}
		for _, name := range slices.Concat(line.Effect.SharesKeyWith, line.Effect.LooksLike, []string{line.Effect.XferLabel, line.Effect.XferForgetsLabel, line.Effect.XferUnused}) {
			b.identity(field+".effect", name)
		}
		for _, fp := range line.Effect.XferForgets {
			b.fingerprint(field+".effect.xfer_forgets", fp)
		}
		b.xferKeys(field, line.BoxPub, line.IDPub)
		b.xferKeys(field+".effect", line.Effect.UsesBoxPub, line.Effect.UsesIDPub)
	}
	for _, name := range slices.Concat(e.StopsWorking, e.Misnamed, e.EndsNames) {
		b.identity("enroll_servers.names", name)
	}
	return e
}

func (b *builder) entry(field string, e approvalplan.ServerEntry) {
	b.identity(field+".name", e.Name)
	b.identity(field+".account", e.Account)
	b.host(field+".host", e.Host)
	for _, fp := range e.Fingerprints {
		b.fingerprint(field+".fingerprints", fp)
	}
}

func (b *builder) xferKeys(field, box, id string) {
	if box == "" && id == "" {
		return
	}
	if shown, err := publicKeyText(box, true); err != nil || shown != box {
		b.fail(unrenderable(field+".box_pub", "invalid transfer public key"))
	}
	if shown, err := publicKeyText(id, false); err != nil || shown != id {
		b.fail(unrenderable(field+".id_pub", "invalid transfer public key"))
	}
}
