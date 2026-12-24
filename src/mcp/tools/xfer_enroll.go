package tools

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// XferRoute is how the signer takes new transfer keys for a server: with a
// registration, or with an enrollment card that has them on the server's line.
type XferRoute struct {
	Account string // the login whose gate has the keys; "" for a signer that knows no accounts
	Label   string // for a registration
	Listed  string // the name on the signer's list, which the signer uses instead of Label
	// Enroll asks for the card, prints what became of it, and reports whether the
	// signer saved it with the keys. It is nil if a registration will do.
	Enroll func(ctx context.Context, boxPub, idPub string) bool
}

// PlanXferKeys asks the signer how it will take transfer keys for alias from
// the gate of login, or of the account in servers.json if login is empty. The
// error says why it would refuse them. A command that changes the keys on the
// server asks first: a signer that doesn't take the new ones would leave the
// server without working transfers.
func PlanXferKeys(ctx context.Context, ceremony ServersCeremony, alias, login string) (XferRoute, error) {
	if err := ceremony.Runner.Servers.Load(); err != nil {
		return XferRoute{}, &serversFileError{err}
	}
	entry, ok := ceremony.Runner.Servers.Get(alias)
	if !ok {
		return XferRoute{}, fmt.Errorf("alias %q is not registered", alias)
	}
	if entry.ReadOnly {
		return XferRoute{}, fmt.Errorf("server %q is read-only (Tier-1); it has no transfer keys", alias)
	}
	login = cmp.Or(login, entry.User)
	if !ap.ValidServerAccount(login) {
		return XferRoute{}, fmt.Errorf("the signer can't have a server with the account %.40q", login)
	}
	h := newEnrollHost(alias, registry.Entry{Host: entry.Host, Port: entry.Port, User: login, Fingerprint: entry.Fingerprint})
	asked := h.line.ServerEntry
	if !ap.ValidServerName(alias) {
		// While checks are off the signer also takes keys for a server that its list
		// could not have. The question is about the host key, so any name will do.
		asked.Name = "transfer-keys"
	}
	if err := asked.Validate(); err != nil {
		return XferRoute{}, fmt.Errorf("the entry of %s in servers.json can't be used: %s", h.name, fieldError(err))
	}
	otherLogin := fmt.Errorf("the signer doesn't know %s as an account of %s: add %s's login under its own name first, with sshgate add", login, h.name, login)
	if other := ceremony.Runner.Servers.AliasOf(entry.Fingerprint, login); other != "" && other != alias {
		otherLogin = fmt.Errorf("the signer doesn't know %s as an account of %s. servers.json has that login as %s, so run: sshgate xfer-rotate %s", login, h.name, other, other)
	}
	route := XferRoute{Account: login, Label: alias[:min(len(alias), ap.MaxServerNameBytes)]}
	answer, err := ceremony.Lookup(ctx, []aw.ServerQuery{aw.ServerQuery(asked)})
	switch {
	case errors.Is(err, aw.ErrSignerIncompatible) && !errors.As(err, new(*aw.WireError)):
		// It keeps one pair for a host key. It must be that of the account which
		// this machine uses.
		if login != entry.User {
			return XferRoute{}, otherLogin
		}
		route.Account = ""
		return route, nil
	case err != nil:
		return XferRoute{}, errors.New(listRefusal(err))
	case len(answer.Servers) != 1:
		return XferRoute{}, errors.New(listRefusal(errors.New("it left the server out")))
	case !answer.TransferKeys:
		return XferRoute{}, fmt.Errorf("this signer keeps no transfer keys, so no transfers with %s are possible", h.name)
	}
	h.state = answer.Servers[0]
	if h.state.Listed {
		route.Listed = h.listedName()
	}
	switch {
	case login != entry.User:
		if !h.state.Listed {
			return XferRoute{}, otherLogin
		}
		route.Label = cmp.Or(h.state.ListedAs, route.Label)
		return route, nil
	case !answer.Checks:
		return route, nil
	case h.state.Listed && h.state.NameTaken:
		return XferRoute{}, errors.New(h.nameTaken())
	case h.state.Listed:
		return route, nil
	}

	c := newEnrollRun(ceremony)
	c.names, c.named, c.added = []string{alias}, true, AddedServer{Alias: alias}
	if err := c.look(ctx); err != nil {
		return XferRoute{}, errors.New(listRefusal(err))
	}
	c.place()
	switch h := c.host(alias); {
	case h == nil:
		return XferRoute{}, fmt.Errorf("alias %q is not registered", alias)
	case h.send:
		route.Enroll = c.enrollXferKeys
	case h.left != "":
		return XferRoute{}, fmt.Errorf("%s is not on the signer's list, and no card can go out for it: %s", h.name, h.left)
	}
	return route, nil
}

func (c *enrollRun) enrollXferKeys(ctx context.Context, boxPub, idPub string) bool {
	c.added.BoxPub, c.added.IDPub = boxPub, idPub
	c.tell("The signer takes no keys for a server that is not on its list, so they go on the card that enrolls it.")
	if err := c.sendCards(ctx); err != nil && c.cards == 0 {
		c.tell("%s", listRefusal(err))
	}
	return c.saved[c.added.Alias]
}
