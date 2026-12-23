package approvalreview

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/xfer"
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
		return "⚠️ DIFFERENT HOST KEY: " + nameAccount(e) + ". It was reinstalled, or something is posing as it."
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
		if e.Effect.XferKeys != approvalplan.XferUses || e.Effect.XferLabel == "" {
			return ""
		}
		line := `⚠️ USES transfer keys registered earlier as "` + e.Effect.XferLabel + `": ` + e.Name + "."
		if was := e.Effect.Was; was != nil && strings.EqualFold(was.Name, e.Effect.XferLabel) {
			return line // its own old name
		}
		// Then the check of the keys fails on this account, however often it is asked.
		line += ` If "` + e.Effect.XferLabel + `" is another account of the same machine, tap Deny and enroll it first.`
		if !e.ReadOnly {
			line += " If you no longer use it, tap Deny and run: sshgate xfer-rotate " + e.Name
		}
		return line
	},
	replacesLine, dropsLine, givesLine,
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

// usesItsOwn reports whether a line uses keys that were registered under its
// own name.
func usesItsOwn(e approvalplan.EnrollServer) bool {
	return e.Effect.XferKeys == approvalplan.XferUses && e.Effect.XferLabel == "" && e.Effect.XferFrom == ""
}

// replacesLine names the servers whose keys go. A new server never had any, so
// it is among them only if there is no other.
func replacesLine(e approvalplan.EnrollServer) string {
	if e.Effect.XferKeys != approvalplan.XferReplaces {
		return ""
	}
	names := slices.Clone(e.Effect.XferServers)
	if len(names) == 0 {
		return "⚠️ REPLACES the transfer keys of " + e.Name + "."
	}
	if !isNew(e) {
		names = append(names, e.Name)
	}
	return "⚠️ REPLACES the transfer keys of " + strings.Join(names, ", ") + ". The new ones come from " + e.Name + "."
}

func dropsLine(e approvalplan.EnrollServer) string {
	if e.Effect.XferKeys != approvalplan.XferDrops {
		return ""
	}
	names := append(slices.Clone(e.Effect.XferServers), e.Name)
	why := "its host keys had different ones."
	switch alone := len(names) == 1; {
	case e.Effect.XferOldAccount && alone:
		why = "its account changes."
	case e.Effect.XferOldAccount:
		why = "the account of " + e.Name + " changes."
	case !alone:
		why = "the host keys of " + e.Name + " had different ones."
	}
	line := "⚠️ DROPS the transfer keys of " + strings.Join(names, ", ") + ": " + why
	if !e.ReadOnly {
		line += " Then run: sshgate xfer-rotate " + e.Name
	}
	return line
}

// givesLine is about servers that get the keys of another account of their
// machine.
func givesLine(e approvalplan.EnrollServer) string {
	names, from := e.Effect.XferServers, e.Name
	switch source := e.Effect.XferFrom; {
	case source != "":
		names, from = append([]string{e.Name}, names...), source
		if i := slices.Index(names, source); i > 0 {
			names, from = slices.Delete(names, i, i+1), source+", which now has them under all its host keys"
		}
	case e.Effect.XferKeys != approvalplan.XferAdds && e.Effect.XferKeys != approvalplan.XferUses || len(names) == 0:
		return ""
	}
	return "⚠️ ADDS transfer keys for " + strings.Join(names, ", ") + ". They come from " + from + "."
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
func quietKind(e approvalplan.EnrollServer, all []approvalplan.EnrollServer) string {
	switch {
	case isNew(e):
		return "NEW: "
	case e.Effect.Changes[0] == approvalplan.ChangeSame && e.Effect.XferKeys == "" && len(changesKeysOf(e, all)) == 0:
		return "NO CHANGE: "
	}
	return ""
}

// changesKeysOf returns the other lines that change the transfer keys of e.
func changesKeysOf(e approvalplan.EnrollServer, all []approvalplan.EnrollServer) []approvalplan.EnrollServer {
	return slices.DeleteFunc(slices.Clone(all), func(o approvalplan.EnrollServer) bool {
		return !slices.Contains(o.Effect.XferServers, e.Name)
	})
}

// enrollQuiet is the servers that a card with several only lists by name, the
// new ones first.
func enrollQuiet(e *approvalplan.EnrollServers) []string {
	var added, same []string
	for _, line := range e.Servers {
		switch quietKind(line, e.Servers) {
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
		out = append(out, serverBlock(e.Servers[0], e.Servers)...)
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
// a person checks them. all is every line of the card.
func serverBlock(e approvalplan.EnrollServer, all []approvalplan.EnrollServer) []string {
	one := []approvalplan.EnrollServer{e}
	out := changeLines(one, warningLines...)
	out = append(out, changeLines(changesKeysOf(e, all), replacesLine, dropsLine, givesLine)...)
	out = append(out, changeLines(one, plainLines...)...)
	head := quietKind(e, all)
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
		"Lines marked (DSA) or CERT don't count, unless their key is above.")
	if removed := removedKeys(e); len(removed) > 0 {
		out = append(out, "REMOVED. These must NOT be in the output. If one is, tap Deny:")
		out = append(out, removed...)
	}
	head, box, id := "", e.BoxPub, e.IDPub
	switch {
	case e.Effect.XferKeys == approvalplan.XferAdds:
		head = "ADDS transfer keys for "
	case e.Effect.XferKeys == approvalplan.XferReplaces:
		head = "New transfer keys for "
	// The keys of another account can't be checked on this one.
	case e.Effect.XferKeys == approvalplan.XferUses && e.Effect.XferFrom == "":
		head, box, id = "Transfer keys of ", e.Effect.UsesBoxPub, e.Effect.UsesIDPub
	default:
		return out
	}
	return append(out, head+e.Name+":", box, id,
		"On the same console, as "+routeWord(e.Account)+", run: ~/.sshgate-gate/gate genkeys",
		"It must print exactly these two keys. If not, tap Deny.")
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
		items[i] = Item{Heading: fmt.Sprintf("Server %d/%d: %s", i+1, len(e.Servers), line.Name), Notes: serverBlock(line, e.Servers)}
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
		for _, name := range slices.Concat(line.Effect.SharesKeyWith, line.Effect.LooksLike, line.Effect.XferServers, []string{line.Effect.XferLabel, line.Effect.XferFrom}) {
			b.identity(field+".effect", name)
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
	if key, err := xfer.ParseBoxPublicText(box); err != nil || xfer.BoxPublicText(key) != box {
		b.fail(unrenderable(field+".box_pub", "invalid transfer public key"))
	}
	if key, err := xfer.ParseIDPublicText(id); err != nil || xfer.IDPublicText(key) != id {
		b.fail(unrenderable(field+".id_pub", "invalid transfer public key"))
	}
}
