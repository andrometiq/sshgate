package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/hosted"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
)

// clientCommand is one of --add-client, --rotate-client and --list-clients.
type clientCommand struct {
	add, owner, rotate string
	list, forAgent     bool
}

func (c clientCommand) requested() bool { return c.add != "" || c.rotate != "" || c.list }

// check returns why the flags don't make one command; other says that a flag of
// another command stands beside them.
func (c clientCommand) check(other bool) error {
	count := 0
	for _, set := range []bool{c.add != "", c.rotate != "", c.list} {
		if set {
			count++
		}
	}
	switch {
	case count > 1 || count == 1 && other:
		return errors.New("--add-client, --rotate-client and --list-clients are mutually exclusive, also with --init-signing-key, --rotate-key, account bootstrap, --clear-totp-lock and policy maintenance")
	case c.owner != "" && c.add == "":
		return errors.New("--client-owner goes only with --add-client")
	case c.forAgent && c.add == "":
		return errors.New("--for-agent goes only with --add-client; --rotate-client keeps what the key is for")
	case c.add != "" && c.owner == "":
		return errors.New("--client-owner is required with --add-client: the operator who is responsible for the machine")
	case c.add != "" && !operatorNamePattern.MatchString(c.add):
		return errors.New("add client: the name must be 1-128 characters: letters, digits, dot, underscore, @, or hyphen, with a letter or digit first")
	}
	return nil
}

// runClientCommand works on an existing database without creating or migrating
// it, and may run beside the service. There is no HTTP route for it.
func runClientCommand(ctx context.Context, dbPath string, command clientCommand) error {
	db, err := sqlitestore.OpenExisting(dbPath)
	if err != nil {
		return fmt.Errorf("machine clients: open store: %w", err)
	}
	defer func() { _ = db.Close() }()
	if command.list {
		return printClients(ctx, db)
	}
	return issueClientToken(ctx, db, dbPath, command)
}

// issueClientToken adds the client or replaces its token. The new token goes to
// stdout, alone on its line, and nowhere else.
func issueClientToken(ctx context.Context, db *sqlitestore.DB, dbPath string, command clientCommand) error {
	name, now := cmp.Or(command.add, command.rotate), time.Now().UTC()
	clients, err := db.ListMachineClients(ctx)
	if err != nil {
		return err
	}
	for _, client := range clients {
		command.forAgent = command.forAgent || client.ForAgent && client.ID == command.rotate
	}
	newToken, add := sqlitestore.NewMachineToken, db.AddMachineClient
	if command.forAgent {
		newToken, add = sqlitestore.NewAgentToken, db.AddAgentClient
	}
	token, sum, err := newToken()
	if err != nil {
		return err
	}
	done := fmt.Sprintf("%s is added and its owner is %s, whose approval doesn't count for it.", shownName(name), shownName(command.owner))
	if command.add != "" {
		err = add(ctx, name, sum, command.owner, now)
	} else {
		done = fmt.Sprintf("%s has a new key and its old one stopped working. Its open requests stay.", shownName(name))
		err = db.RotateMachineClient(ctx, name, sum, now)
	}
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(os.Stdout, token); err != nil {
		return fmt.Errorf("the new key of %s is stored but could not be printed, so rotate it again: %w", shownName(name), err)
	}
	if command.forAgent {
		fmt.Fprintf(log.Writer(), "%s\n%s", done, agentKeyLines)
		return nil
	}
	fmt.Fprintf(log.Writer(), `%s
The new key is on stdout, this one time. If it didn't go into a file on that machine, make another one there:

%s
SIGNER is this server. KEYFILE is api_key_file in the machine's signer configuration. Don't use ssh -t: it mixes these lines into the file.
`, done, clientKeyLines(dbPath, name))
	return nil
}

const agentKeyLines = `The new key is on stdout, this one time. It opens only the tools for agents at /mcp. Put it in place of KEY on the agent's machine, for Claude Code with:

claude mcp add --transport http sshgate-signer https://SIGNER/mcp --header "Authorization: Bearer KEY"

SIGNER is this server's public name. An entry with the old key must go first: claude mcp remove sshgate-signer
`

// shellWord matches what a shell on both ends of an ssh reads as one word.
var shellWord = regexp.MustCompile(`^[A-Za-z0-9_@./-]+$`)

// clientKeyLines are the lines that fetch a new key onto its machine. A redirect
// onto the key file itself would empty it before the command runs.
func clientKeyLines(dbPath, name string) string {
	if absolute, err := filepath.Abs(dbPath); err == nil {
		dbPath = absolute
	}
	if !shellWord.MatchString(dbPath) {
		dbPath = "DB"
	}
	if !shellWord.MatchString(name) {
		name = "NAME"
	}
	return `umask 077
ssh SIGNER sudo -u sshgate-signer-server /usr/local/bin/sshgate-signer-server --db ` + dbPath + ` --rotate-client ` + name + ` > new.key
test -s new.key && sudo install -m 0600 -o sshgatesigner -g sshgatesigner new.key KEYFILE.new &&
  sudo mv KEYFILE.new KEYFILE && rm new.key && sudo systemctl restart sshgate-signer-telegram
`
}

// shownName quotes a name that never passed the name pattern, such as one
// written straight into the database.
func shownName(name string) string {
	if operatorNamePattern.MatchString(name) {
		return name
	}
	return strconv.Quote(name)
}

const clientTimeFormat = "2006-01-02 15:04 MST"

// printClients writes every client to stdout, revoked ones too.
func printClients(ctx context.Context, db *sqlitestore.DB) error {
	clients, err := db.ListMachineClients(ctx)
	if err != nil {
		return err
	}
	var notices strings.Builder
	table := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tOWNER\tKEY SINCE\tOPEN REQUESTS\tREVOKED")
	for _, client := range clients {
		owner, revoked := "no owner", "-"
		if client.Owner != "" {
			owner = shownName(client.Owner)
		}
		if client.RevokedAt != nil {
			revoked = fmt.Sprintf("by %s, %s", shownName(client.RevokedBy), client.RevokedAt.Format(clientTimeFormat))
		}
		name := shownName(client.ID)
		if client.ForAgent {
			name += " (for agents)"
		}
		fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\n", name, owner, client.TokenAt.Format(clientTimeFormat), client.Open, revoked)
		client.ID = shownName(client.ID)
		if notice := hosted.FirstKeyNotice(client); notice != "" {
			notices.WriteString("\n" + notice + "\n")
		}
	}
	if err := table.Flush(); err != nil {
		return err
	}
	_, err = fmt.Fprint(os.Stdout, notices.String())
	return err
}

// ownerWarningsShown caps the warnings of warnClientOwners at one start.
const ownerWarningsShown = 32

// warnClientOwners says which clients' requests can't get enough approvals,
// because their owner's doesn't count. It only warns: other clients are fine, and
// the roster of the configured client has already been checked.
func warnClientOwners(ctx context.Context, db *sqlitestore.DB, required int, allowSelf, stepUp bool) error {
	clients, err := db.ListMachineClients(ctx)
	if err != nil {
		return err
	}
	voters := map[string]int{}
	short := 0
	for _, client := range clients {
		if client.RevokedAt != nil {
			continue
		}
		left, known := voters[client.Owner]
		if !known {
			if left, err = db.CountEligiblePolicyVoters(ctx, "operator", client.Owner, allowSelf, stepUp); err != nil {
				return err
			}
			voters[client.Owner] = left
		}
		if left >= required {
			continue
		}
		if short++; short <= ownerWarningsShown {
			logf("warning: too few operators can approve for %s: the approval of its owner %s doesn't count, which leaves %d of the %d needed. Add an operator.",
				shownName(client.ID), shownName(client.Owner), left, required)
		}
	}
	if short > ownerWarningsShown {
		logf("warning: the same is true for %d more machine clients", short-ownerWarningsShown)
	}
	return nil
}
