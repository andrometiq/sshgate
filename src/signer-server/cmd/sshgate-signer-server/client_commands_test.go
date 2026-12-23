package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
)

const firstKey = "the key of the key file"

var tokenLine = regexp.MustCompile(`^[A-Za-z0-9_-]{43}\n$`)

func keySum(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// clientStore holds the operators alice and Bob, the admin root-admin, and the
// client alice from the key file. The handle stays open, as a running service's
// would.
func clientStore(t *testing.T) (*sqlitestore.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.db")
	db := openBootstrapStore(t, path)
	for _, user := range []store.User{{ID: "alice", Role: "operator"}, {ID: "Bob", Role: "operator"}, {ID: "root-admin", Role: "admin"}} {
		user.Username = user.ID
		if err := db.CreateUser(context.Background(), &user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ImportMachineClient(context.Background(), "alice", keySum(firstKey), time.Now()); err != nil {
		t.Fatal(err)
	}
	return db, path
}

func addClient(t *testing.T, path, name, owner string) string {
	t.Helper()
	code, stdout, stderr := runCaptured(t, "--add-client", name, "--client-owner", owner, "--db", path)
	if code != 0 || !tokenLine.MatchString(stdout) {
		t.Fatalf("add %s: %d %q %s", name, code, stdout, stderr)
	}
	return strings.TrimSuffix(stdout, "\n")
}

func rotateClient(t *testing.T, path, name string) string {
	t.Helper()
	code, stdout, stderr := runCaptured(t, "--rotate-client", name, "--db", path)
	if code != 0 || !tokenLine.MatchString(stdout) {
		t.Fatalf("rotate %s: %d %q %s", name, code, stdout, stderr)
	}
	return strings.TrimSuffix(stdout, "\n")
}

func listClientsText(t *testing.T, path string) string {
	t.Helper()
	code, stdout, stderr := runCaptured(t, "--list-clients", "--db", path)
	if code != 0 {
		t.Fatalf("list: %d %q %s", code, stdout, stderr)
	}
	return stdout
}

func requireToken(t *testing.T, db *sqlitestore.DB, token, want string) {
	t.Helper()
	got, err := db.MachineClientByToken(context.Background(), keySum(token))
	if want == "" && errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil || got != want {
		t.Errorf("the token opens %q, %v; want %q", got, err, want)
	}
}

// row returns the fields of the list's line about name.
func listedRow(t *testing.T, list, name string) string {
	t.Helper()
	for _, line := range strings.Split(list, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && fields[0] == name {
			return strings.Join(fields, " ")
		}
	}
	t.Fatalf("%s isn't in the list:\n%s", name, list)
	return ""
}

func TestClientCommands(t *testing.T) {
	requireNonRoot(t)
	ctx := context.Background()
	db, path := clientStore(t)

	added := addClient(t, path, "bob-laptop", "Bob")
	requireToken(t, db, added, "bob-laptop")
	expires := time.Now().Add(time.Hour)
	if err := db.Insert(ctx, &store.Request{RequestID: "r1", ClientID: "bob-laptop", ClientTokenSHA256: keySum(added), Status: store.StatusPending,
		Commands: []byte(`[]`), CreatedAt: time.Now(), ExpiresAt: &expires, RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}

	rotated := rotateClient(t, path, "bob-laptop")
	requireToken(t, db, added, "")
	requireToken(t, db, rotated, "bob-laptop")
	if row, err := db.GetByID(ctx, "r1"); err != nil || row.Status != store.StatusPending || row.ClientID != "bob-laptop" {
		t.Errorf("the open request after the rotation: %+v, %v", row, err)
	}

	clients, err := db.ListMachineClients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	when := map[string]string{}
	for _, client := range clients {
		when[client.ID] = client.TokenAt.Format("2006-01-02 15:04 MST")
	}
	const notice = "alice uses the key in the key file. Other machines that have that key count as this client"
	list := listClientsText(t, path)
	if got, want := listedRow(t, list, "bob-laptop"), "bob-laptop Bob "+when["bob-laptop"]+" 1 -"; got != want {
		t.Errorf("listed %q, want %q", got, want)
	}
	if got, want := listedRow(t, list, "alice"), "alice alice "+when["alice"]+" 0 -"; got != want {
		t.Errorf("listed %q, want %q", got, want)
	}
	if !strings.Contains(list, notice) {
		t.Errorf("no notice about the key file:\n%s", list)
	}

	first := rotateClient(t, path, "alice")
	requireToken(t, db, firstKey, "")
	requireToken(t, db, first, "alice")
	revoked := time.Now()
	if err := db.RevokeMachineClient(ctx, "bob-laptop", "root-admin", revoked, nil); err != nil {
		t.Fatal(err)
	}
	list = listClientsText(t, path)
	if got, want := listedRow(t, list, "bob-laptop"), " by root-admin, "+revoked.UTC().Format("2006-01-02 15:04 MST"); !strings.HasSuffix(got, want) {
		t.Errorf("listed %q, want ...%q", got, want)
	}
	if strings.Contains(list, notice) {
		t.Errorf("the notice stays after the key file token is gone:\n%s", list)
	}
}

func TestAddClientWarnsWhenOverNewShare(t *testing.T) {
	requireNonRoot(t)
	seedRows := func(t *testing.T, db *sqlitestore.DB, client string, count int, shed int) {
		t.Helper()
		tx, err := db.BeginV2(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for i := range count {
			id := fmt.Sprintf("a2_%s_%d_%d", client, shed, i)
			if _, err := tx.Exec(`INSERT INTO approvals_v2 (
				client_id, sub_principal, request_id, record_json, mint_state, claim_count,
				audited_complete, shed, payload_bytes, submit_not_after, created_at,
				request_expires_at, view_status, class, record_handle
			) VALUES (?, '', ?, X'7B7D', 'none', 0, 1, ?, 2, 1, 1, 2, 'denied', 'settled', ?)`,
				client, id, shed, id); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("at or over total row share warns with no share left", func(t *testing.T) {
		db, path := clientStore(t)
		seedRows(t, db, "alice", 5, 1) // 5 shed rows; with 2 clients and max-rows=10, share is 5
		code, stdout, stderr := runCaptured(t, "--add-client", "bob-laptop", "--client-owner", "Bob", "--approval-max-rows", "10", "--approval-max-full-rows", "10", "--db", path)
		if code != 0 || !tokenLine.MatchString(stdout) {
			t.Fatalf("add: %d %q %s", code, stdout, stderr)
		}
		for _, want := range []string{"makes every share smaller", "no share left", "alice", "--approval-max-rows", "--approval-max-age"} {
			if !strings.Contains(strings.ToLower(stderr), strings.ToLower(want)) {
				t.Errorf("stderr lacks %q:\n%s", want, stderr)
			}
		}
	})

	t.Run("over full row share warns about shedding details", func(t *testing.T) {
		db, path := clientStore(t)
		seedRows(t, db, "alice", 5, 0) // 5 full rows; with 2 clients and max-full-rows=8, share is 4
		code, stdout, stderr := runCaptured(t, "--add-client", "bob-laptop", "--client-owner", "Bob", "--approval-max-full-rows", "8", "--approval-max-rows", "100", "--db", path)
		if code != 0 || !tokenLine.MatchString(stdout) {
			t.Fatalf("add: %d %q %s", code, stdout, stderr)
		}
		for _, want := range []string{"makes every share smaller", "alice", "--approval-max-full-rows"} {
			if !strings.Contains(strings.ToLower(stderr), strings.ToLower(want)) {
				t.Errorf("stderr lacks %q:\n%s", want, stderr)
			}
		}
		if strings.Contains(strings.ToLower(stderr), "no share left") {
			t.Errorf("stderr claims no share left when under total share:\n%s", stderr)
		}
	})

	t.Run("under both shares prints no share warning", func(t *testing.T) {
		db, path := clientStore(t)
		seedRows(t, db, "alice", 3, 0) // share 4 full, 5 total
		code, stdout, stderr := runCaptured(t, "--add-client", "bob-laptop", "--client-owner", "Bob", "--approval-max-full-rows", "8", "--approval-max-rows", "10", "--db", path)
		if code != 0 || !tokenLine.MatchString(stdout) {
			t.Fatalf("add: %d %q %s", code, stdout, stderr)
		}
		if strings.Contains(stderr, "makes every share smaller") {
			t.Errorf("unexpected share warning:\n%s", stderr)
		}
	})

	t.Run("README documents smaller shares and no share left", func(t *testing.T) {
		readme, err := os.ReadFile("../../README.md")
		if err != nil {
			t.Fatal(err)
		}
		text := string(readme)
		for _, want := range []string{"makes every share smaller", "no share left", "uses the key in the key file"} {
			if !strings.Contains(text, want) {
				t.Errorf("README.md lacks %q", want)
			}
		}
		if strings.Contains(text, "still uses the first key") {
			t.Error("README.md still says 'still uses the first key'")
		}
	})
}

// A name without a stored owner, and one that never passed the name pattern.
func TestListClientsOddNames(t *testing.T) {
	requireNonRoot(t)
	path := filepath.Join(t.TempDir(), "state.db")
	db := openBootstrapStore(t, path)
	if _, err := db.ImportMachineClient(context.Background(), "old\nname \x1b[2J", keySum(firstKey), time.Now()); err != nil {
		t.Fatal(err)
	}
	list := listClientsText(t, path)
	if !strings.Contains(list, `"old\nname \x1b[2J"`) || !strings.Contains(list, "no owner") || strings.Contains(list, "\x1b") || strings.Contains(list, "old\n") {
		t.Errorf("list:\n%q", list)
	}
}

func TestClientCommandRefusals(t *testing.T) {
	requireNonRoot(t)
	db, path := clientStore(t)
	addClient(t, path, "Laptop", "Bob")
	addClient(t, path, "gone", "Bob")
	if err := db.RevokeMachineClient(context.Background(), "gone", "root-admin", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	before := listClientsText(t, path)
	refused := func(t *testing.T, want string, code int, stdout, stderr string) {
		t.Helper()
		if code != 1 || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%d %q %s; want %q", code, stdout, stderr, want)
		}
		if after := listClientsText(t, path); after != before {
			t.Errorf("a refused command changed the clients:\n%s", after)
		}
	}
	add := func(name, owner string) []string {
		return []string{"--add-client", name, "--client-owner", owner}
	}
	for name, tc := range map[string]struct {
		want string
		args []string
	}{
		"blank add":            {"--add-client is set but blank", add("", "Bob")},
		"blank rotate":         {"--rotate-client is set but blank", []string{"--rotate-client", " "}},
		"blank owner":          {"--client-owner is set but blank", add("new", "")},
		"no owner":             {"--client-owner is required with --add-client", []string{"--add-client", "new"}},
		"owner alone":          {"--client-owner goes only with --add-client", []string{"--client-owner", "Bob"}},
		"owner with rotate":    {"--client-owner goes only with --add-client", []string{"--rotate-client", "Laptop", "--client-owner", "Bob"}},
		"owner with list":      {"--client-owner goes only with --add-client", []string{"--list-clients", "--client-owner", "Bob"}},
		"unknown owner":        {`no operator "nobody"`, add("new", "nobody")},
		"owner in other case":  {`no operator "bob"`, add("new", "bob")},
		"admin as owner":       {"the owner must be an operator", add("new", "root-admin")},
		"space in the name":    {"letters, digits", add("a b", "Bob")},
		"space around":         {"letters, digits", add(" new", "Bob")},
		"line in the name":     {"letters, digits", add("new\nline", "Bob")},
		"dash first":           {"letters, digits", add("-new", "Bob")},
		"slash in the name":    {"letters, digits", add("new/one", "Bob")},
		"other letters":        {"letters, digits", add("b\u00e9b", "Bob")},
		"too long":             {"letters, digits", add(strings.Repeat("x", 129), "Bob")},
		"operator":             {"account of a person", add("Bob", "alice")},
		"operator, other case": {"account of a person", add("bOB", "alice")},
		"admin":                {"account of a person", add("root-admin", "Bob")},
		"admin, other case":    {"account of a person", add("ROOT-admin", "Bob")},
		"client":               {"can't be used again", add("Laptop", "Bob")},
		"client, other case":   {"can't be used again", add("lapTOP", "Bob")},
		"revoked":              {"can't be used again", add("gone", "Bob")},
		"revoked, other case":  {"can't be used again", add("GONE", "Bob")},
		"rotate unknown":       {`no client "nobody"`, []string{"--rotate-client", "nobody"}},
		"rotate, other case":   {`no client "laptop"`, []string{"--rotate-client", "laptop"}},
		"rotate revoked":       {"revoked", []string{"--rotate-client", "gone"}},
		"add and rotate":       {"mutually exclusive", append(add("new", "Bob"), "--rotate-client", "Laptop")},
		"add and list":         {"mutually exclusive", append(add("new", "Bob"), "--list-clients")},
		"rotate and list":      {"mutually exclusive", []string{"--rotate-client", "Laptop", "--list-clients"}},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCaptured(t, append(tc.args, "--db", path)...)
			refused(t, tc.want, code, stdout, stderr)
		})
	}

	dir := t.TempDir()
	account := []string{"--bootstrap-output-file", filepath.Join(dir, "artifact"), "--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com"}
	keys := []string{"--signing-key-file", filepath.Join(dir, "signing.key"), "--signing-public-key-file", filepath.Join(dir, "signing.pub")}
	for name, other := range map[string][]string{
		"bootstrap-operator":          append([]string{"--bootstrap-operator", "carol"}, account...),
		"bootstrap-admin":             append([]string{"--bootstrap-admin", "carol"}, account...),
		"clear-totp-lock":             {"--clear-totp-lock", "alice"},
		"init-signing-key":            append([]string{"--init-signing-key"}, keys...),
		"rotate-key":                  append([]string{"--rotate-key", "new"}, keys...),
		"compact-policy-before":       {"--compact-policy-before", "2026-01-01T00:00:00Z"},
		"clear-policy-recovery-lease": {"--clear-policy-recovery-lease", "review-1"},
	} {
		for _, command := range [][]string{add("new", "Bob"), {"--rotate-client", "Laptop"}, {"--list-clients"}} {
			t.Run(name+" with "+command[0], func(t *testing.T) {
				code, stdout, stderr := runCaptured(t, append(append(command, other...), "--db", path)...)
				refused(t, "mutually exclusive", code, stdout, stderr)
				if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
					t.Errorf("the other command ran: %v, %v", entries, err)
				}
			})
		}
	}

	for _, command := range [][]string{add("new", "Bob"), {"--rotate-client", "Laptop"}, {"--list-clients"}} {
		t.Run("root "+command[0], func(t *testing.T) {
			code, stdout, stderr := runCapturedAsRoot(t, append(command, "--db", path)...)
			refused(t, "refuses to run as root", code, stdout, stderr)
		})
		t.Run("missing database "+command[0], func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "absent.db")
			code, stdout, stderr := runCaptured(t, append(command, "--db", missing)...)
			refused(t, "open store", code, stdout, stderr)
			if _, err := os.Stat(missing); !os.IsNotExist(err) {
				t.Errorf("the command created a database: %v", err)
			}
		})
		for name, tc := range map[string]struct{ change, want string }{
			"older": {`DROP TABLE machine_clients; DROP TABLE machine_client_keys; DELETE FROM schema_migrations WHERE version >= 12`, "predates machine clients (schema version 12)"},
			"newer": {`INSERT INTO schema_migrations(version,name,applied_at) SELECT max(version)+1,'future',1 FROM schema_migrations`, "does not know the database's schema"},
		} {
			t.Run(name+" database "+command[0], func(t *testing.T) {
				other, otherPath := clientStore(t)
				tx, err := other.BeginV2(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(tc.change); err != nil {
					t.Fatal(err)
				}
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				code, stdout, stderr := runCaptured(t, append(command, "--db", otherPath)...)
				refused(t, tc.want, code, stdout, stderr)
			})
		}
	}
}

// The approvals of a person with a client's name would not count.
func TestCreateUserRefusesClientName(t *testing.T) {
	requireNonRoot(t)
	db, path := clientStore(t)
	addClient(t, path, "laptop", "Bob")
	for _, flag := range []string{"bootstrap-operator", "bootstrap-admin"} {
		for _, name := range []string{"laptop", "LapTop"} {
			code, stdout, stderr := runCaptured(t, bootstrapArgs(filepath.Dir(path), flag, name)...)
			if code != 1 || stdout != "" {
				t.Errorf("--%s %s: %d %q %s", flag, name, code, stdout, stderr)
			}
			if _, err := db.GetUser(context.Background(), name); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("--%s %s made the account: %v", flag, name, err)
			}
		}
	}
}

func TestTokenOnlyOnStdout(t *testing.T) {
	requireNonRoot(t)
	db, path := clientStore(t)
	for _, args := range [][]string{{"--add-client", "bob-laptop", "--client-owner", "Bob"}, {"--rotate-client", "bob-laptop"}} {
		code, stdout, stderr := runCaptured(t, append(args, "--db", path)...)
		if code != 0 || !tokenLine.MatchString(stdout) {
			t.Fatalf("%v: %d %q %s", args, code, stdout, stderr)
		}
		token := strings.TrimSuffix(stdout, "\n")
		requireToken(t, db, token, "bob-laptop")
		if strings.Contains(stderr, token) || strings.Contains(stderr, keySum(token)) {
			t.Errorf("%v: the token or its hash is on stderr: %s", args, stderr)
		}
		files, err := filepath.Glob(path + "*")
		if err != nil || len(files) == 0 {
			t.Fatal(files, err)
		}
		stored := false
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), token) {
				t.Errorf("%v: the token is in %s", args, filepath.Base(file))
			}
			stored = stored || strings.Contains(string(data), keySum(token))
		}
		if !stored {
			t.Errorf("%v: the database files don't hold the hash, so this test proves nothing", args)
		}
	}
	if list := listClientsText(t, path); strings.Contains(list, keySum(firstKey)) || strings.Contains(list, firstKey) {
		t.Errorf("a key or its hash is in the list:\n%s", list)
	}
}

// A closed pipe must not look like success: the token is gone then.
func TestTokenNotPrinted(t *testing.T) {
	requireNonRoot(t)
	_, path := clientStore(t)
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer full.Close()
	previous := os.Stdout
	os.Stdout = full
	code, output := captureStartup(t, "--rotate-client", "alice", "--db", path)
	os.Stdout = previous
	if code != 1 || !strings.Contains(output, "rotate it again") {
		t.Errorf("%d %s", code, output)
	}
}

func TestSafeLinesOnStderr(t *testing.T) {
	requireNonRoot(t)
	_, path := clientStore(t)
	want := "umask 077\n" +
		"ssh SIGNER sudo -u sshgate-signer-server /usr/local/bin/sshgate-signer-server --db " + path + " --rotate-client bob-laptop > new.key\n" +
		"test -s new.key && sudo install -m 0600 -o sshgatesigner -g sshgatesigner new.key KEYFILE.new &&\n" +
		"  sudo mv KEYFILE.new KEYFILE && rm new.key && sudo systemctl restart sshgate-signer-telegram\n"
	for _, args := range [][]string{{"--add-client", "bob-laptop", "--client-owner", "Bob"}, {"--rotate-client", "bob-laptop"}} {
		code, _, stderr := runCaptured(t, append(args, "--db", path)...)
		if code != 0 || !strings.Contains(stderr, "\n"+want) {
			t.Errorf("%v: %d\n%s\nwant\n%s", args, code, stderr, want)
		}
	}
	if output, err := exec.Command("sh", "-n", "-c", want).CombinedOutput(); err != nil {
		t.Errorf("the lines don't parse: %v %s", err, output)
	}
	if strings.Contains(want, "ssh -t") {
		t.Error("ssh -t mixes both outputs")
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.ReplaceAll(want, path, "/var/lib/sshgate-signer-server/state.db"); !strings.Contains(string(readme), "```bash\n"+lines+"```\n") {
		t.Errorf("README.md doesn't have these lines:\n%s", lines)
	}

	// What a shell would read as more than one word is left for the person to fill in.
	odd := filepath.Join(t.TempDir(), "it's $(here)", "state.db")
	if err := os.Mkdir(filepath.Dir(odd), 0o700); err != nil {
		t.Fatal(err)
	}
	db := openBootstrapStore(t, odd)
	if _, err := db.ImportMachineClient(context.Background(), "old name;", keySum(firstKey), time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCaptured(t, "--rotate-client", "old name;", "--db", odd); code != 0 || !strings.Contains(stderr, " --db DB --rotate-client NAME > new.key\n") {
		t.Errorf("odd names: %d %s", code, stderr)
	}
}

// Only the commands on the signer's machine may make a token: a session or an
// agent that could make one would own a machine.
func TestAddRotateHaveNoHTTPCaller(t *testing.T) {
	const allowed = signerServerCmd + "issueClientToken"
	reached := map[string]bool{"AddMachineClient": false, "RotateMachineClient": false, "NewMachineToken": false}
	for _, f := range closureFiles(t) {
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f.Path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			owner := ""
			if fn, ok := decl.(*ast.FuncDecl); ok {
				owner = funcOwner(f.ImportPath, fn)
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if _, watched := reached[sel.Sel.Name]; watched {
					if owner != allowed {
						t.Errorf("%s reached from %s at %s", sel.Sel.Name, owner, fs.Position(sel.Pos()))
					}
					reached[sel.Sel.Name] = true
				}
				return true
			})
		}
	}
	for name, ok := range reached {
		if !ok {
			t.Errorf("the scan never found %s in %s", name, allowed)
		}
	}
}

func TestStartupWarnsAboutClientOwners(t *testing.T) {
	requireNonRoot(t)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	db := openBootstrapStore(t, path)
	for _, name := range []string{"machine", "bob", "carol"} {
		if err := db.CreateUser(ctx, &store.User{ID: name, Username: name, Role: "operator"}); err != nil {
			t.Fatal(err)
		}
		// "machine" can't sign in, so it is no voter.
		if name != "machine" {
			if err := db.SetTOTP(ctx, name, knownSecret); err != nil {
				t.Fatal(err)
			}
		}
	}
	apiKey, signingKey := filepath.Join(dir, "api-key"), filepath.Join(dir, "signing.key")
	if err := os.WriteFile(apiKey, []byte(firstKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signerkit.GenerateKeyPair(signingKey, filepath.Join(dir, "signing.pub")); err != nil {
		t.Fatal(err)
	}
	start := func(extra ...string) string {
		t.Helper()
		code, _, stderr := runCaptured(t, append([]string{"--ui", "--db", path, "--api-key-file", apiKey, "--signing-key-file", signingKey,
			"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com", "--machine-client-id", "machine",
			"--required-approvals", "2", "--addr", "not-an-address"}, extra...)...)
		if code != 1 || !strings.Contains(stderr, "listen:") {
			t.Fatalf("start did not reach listen: %d %s", code, stderr)
		}
		return stderr
	}
	const warning = "too few operators"
	if stderr := start(); strings.Contains(stderr, warning) || !strings.Contains(stderr, "machine clients: machine (owner machine, from the key file)") {
		t.Errorf("one client: %s", stderr)
	}
	requireToken(t, db, firstKey, "machine")

	addClient(t, path, "bob-laptop", "bob")
	addClient(t, path, "free-laptop", "machine")
	if stderr := start(); strings.Count(stderr, warning) != 1 ||
		!strings.Contains(stderr, "too few operators can approve for bob-laptop: the approval of its owner bob doesn't count, which leaves 1 of the 2 needed") {
		t.Errorf("bob's own laptop: %s", stderr)
	}
	if stderr := start("--allow-self-approve"); strings.Contains(stderr, warning) {
		t.Errorf("self-approval allowed: %s", stderr)
	}
	if err := db.RevokeMachineClient(ctx, "bob-laptop", "carol", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if stderr := start(); strings.Contains(stderr, warning) {
		t.Errorf("a revoked client: %s", stderr)
	}
}
