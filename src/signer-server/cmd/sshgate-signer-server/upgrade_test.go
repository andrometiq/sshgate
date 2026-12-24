package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

// The upgrade tests run the signer as a process of its own: this test binary,
// started again with the arguments in serverArgsEnv.
const serverArgsEnv = "SIGNER_SERVER_TEST_ARGS"

func TestMain(m *testing.M) {
	if text := os.Getenv(serverArgsEnv); text != "" {
		var args []string
		if err := json.Unmarshal([]byte(text), &args); err != nil {
			panic(err)
		}
		go func() { // the test holds the other end; it closes when the test dies
			_, _ = io.Copy(io.Discard, os.Stdin)
			os.Exit(3)
		}()
		os.Exit(run(args))
	}
	os.Exit(m.Run())
}

type lockedBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

var listeningLine = regexp.MustCompile(`listening on (127\.0\.0\.1:\d+) `)

// deployment is one hosted signer with its files, its people and its machines.
type deployment struct {
	t       *testing.T
	dir, db string
	base    string // of the running process
	stop    func()
	people  map[string]*http.Client
}

// newDeployment makes the operators and the key files, and starts nothing.
func newDeployment(t *testing.T, operators ...string) *deployment {
	t.Helper()
	requireNonRoot(t)
	dir := t.TempDir()
	d := &deployment{t: t, dir: dir, db: filepath.Join(dir, "state.db"), people: map[string]*http.Client{}}
	for _, name := range operators {
		if code, _, stderr := runCaptured(t, bootstrapArgs(dir, "bootstrap-operator", name)...); code != 0 {
			t.Fatalf("bootstrap %s: %d %s", name, code, stderr)
		}
	}
	d.write("api-key", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	if err := signerkit.GenerateKeyPair(filepath.Join(dir, "signing.key"), filepath.Join(dir, "signing.pub")); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *deployment) write(name, key string) {
	d.t.Helper()
	if err := os.WriteFile(filepath.Join(d.dir, name), []byte(key+"\n"), 0o600); err != nil {
		d.t.Fatal(err)
	}
}

func (d *deployment) start() {
	d.t.Helper()
	args, err := json.Marshal([]string{"--ui", "--addr", "127.0.0.1:0", "--secure-cookie=false", "--assist-timeout=50ms", "--db", d.db,
		"--api-key-file", filepath.Join(d.dir, "api-key"), "--signing-key-file", filepath.Join(d.dir, "signing.key"),
		"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com", "--machine-client-id", "alice"})
	if err != nil {
		d.t.Fatal(err)
	}
	program, err := os.Executable()
	if err != nil {
		d.t.Fatal(err)
	}
	cmd := exec.Command(program)
	cmd.Env = append(os.Environ(), serverArgsEnv+"="+string(args))
	stderr := &lockedBuffer{}
	cmd.Stderr = stderr
	if _, err := cmd.StdinPipe(); err != nil {
		d.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		d.t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	d.stop = sync.OnceFunc(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-exited:
			if err != nil {
				d.t.Errorf("the signer ended with %v:\n%s", err, stderr)
			}
		case <-time.After(30 * time.Second):
			_ = cmd.Process.Kill()
			d.t.Errorf("the signer did not stop:\n%s", stderr)
		}
	})
	d.t.Cleanup(d.stop)
	d.eventually("the signer to listen", func() bool {
		found := listeningLine.FindStringSubmatch(stderr.String())
		if found == nil {
			return false
		}
		d.base = "http://" + found[1]
		return true
	})
}

func (d *deployment) restart() {
	d.t.Helper()
	d.stop()
	d.start()
}

// upgrade stops the signer, takes the database back to what the program before
// one key per machine left behind, and starts this one on it.
func (d *deployment) upgrade() {
	d.t.Helper()
	d.stop()
	db := openBootstrapStore(d.t, d.db)
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		d.t.Fatal(err)
	}
	defer tx.Rollback()
	for _, statement := range []string{`DROP TABLE server_reports`, `DROP TABLE server_host_keys`, `DROP TABLE servers`, `DROP TABLE server_list_state`,
		`DROP TABLE machine_clients`, `DROP TABLE machine_client_keys`, `DROP INDEX idx_requests_client`, `DELETE FROM schema_migrations WHERE version IN (12, 13)`} {
		if _, err := tx.Exec(statement); err != nil {
			d.t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := errors.Join(tx.Commit(), db.Close()); err != nil {
		d.t.Fatal(err)
	}
	d.start()
}

func (d *deployment) eventually(what string, done func() bool) {
	d.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			d.t.Fatalf("waited in vain for %s", what)
		}
	}
}

// --- A machine ---

// machine is the hosted backend of a local program, which reads its key file
// once, at its start.
type machine struct {
	d       *deployment
	backend *signerkit.HostedServerBackend
}

func (d *deployment) machine(keyFile string) machine {
	d.t.Helper()
	key, err := os.ReadFile(filepath.Join(d.dir, keyFile))
	if err != nil {
		d.t.Fatal(err)
	}
	// All of them still carry the name that they were set up with.
	return machine{d, &signerkit.HostedServerBackend{APIKey: strings.TrimSpace(string(key)), ClientID: "alice"}}
}

func (m machine) ask(request any) (aw.Response, error) {
	m.backend.BaseURL = m.d.base
	got, err := m.backend.RequestApproval(context.Background(), "", request)
	return got.Response, err
}

func (m machine) submit(id int) ap.Summary {
	m.d.t.Helper()
	draft := statetest.JobDraft(statetest.ID(id), ap.CoordinatorExecutor, time.Now().UTC(), statetest.Write("true", 60))
	target := &draft.CommandJob.Steps[0].Target
	digest := sha256.Sum256([]byte(target.ServerAlias))
	target.TrustedHostFingerprint = "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
	draft.CommandJob.Steps[0].RegistryEntryDigest = target.Digest()
	got, err := m.ask(aw.SubmitRequest{ApprovalProto: aw.Proto, Kind: aw.KindSubmit, Draft: draft})
	if err != nil {
		m.d.t.Fatalf("submit %d: %v", id, err)
	}
	return *got.Summary
}

func (m machine) status(id int) ap.ApprovalStatus {
	m.d.t.Helper()
	got, err := m.ask(aw.GetRequest{ApprovalProto: aw.Proto, Kind: aw.KindGet, RequestID: statetest.ID(id)})
	if err != nil {
		m.d.t.Fatalf("get %d: %v", id, err)
	}
	return got.Summary.ApprovalStatus
}

// requireOpen requires exactly these requests in the machine's own list.
func (m machine) requireOpen(want ...int) {
	m.d.t.Helper()
	got, err := m.ask(aw.ListRequest{ApprovalProto: aw.Proto, Kind: aw.KindList, Limit: 50})
	if err != nil {
		m.d.t.Fatalf("list: %v", err)
	}
	ids, wanted := []string{}, []string{}
	for _, summary := range got.Summaries {
		ids = append(ids, summary.RequestID)
	}
	for _, id := range want {
		wanted = append(wanted, statetest.ID(id))
	}
	slices.Sort(ids)
	if !slices.Equal(ids, wanted) {
		m.d.t.Errorf("the machine lists %v, want %v", ids, wanted)
	}
}

// pickUp claims an approved request and requires its one signature.
func (m machine) pickUp(summary ap.Summary) {
	m.d.t.Helper()
	token := statetest.Token(summary.RequestID)
	m.d.eventually("the signature of "+summary.RequestID, func() bool {
		got, err := m.ask(aw.ClaimRequest{ApprovalProto: aw.Proto, Kind: aw.KindClaim, RequestID: summary.RequestID,
			ClaimToken: hex.EncodeToString(token[:]), PlanHash: summary.PlanHash})
		if err != nil {
			m.d.t.Fatalf("claim %s: %v", summary.RequestID, err)
		}
		return got.Claim.Status == ap.ClaimSignatures && len(got.Claim.Signatures) == 1
	})
}

// v1 sends one request of the first plane, as an older local program does.
func (m machine) v1(method, path, body string) (int, string) {
	m.d.t.Helper()
	req, err := http.NewRequest(method, m.d.base+path, strings.NewReader(body))
	if err != nil {
		m.d.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+m.backend.APIKey)
	return m.d.do(http.DefaultClient, req)
}

// auditBusy tells a refusal of the audit writer, which takes one entry at a
// time and turns away a v1 request or vote that comes during another write.
func auditBusy(status int, body string) bool {
	return status == http.StatusInternalServerError && (strings.Contains(body, "audit call") || strings.Contains(body, "submit vote"))
}

func (m machine) submitV1() string {
	m.d.t.Helper()
	var status int
	var body string
	m.d.eventually("the audit writer", func() bool {
		status, body = m.v1("POST", "/v1/sign", `{"client_id":"alice","commands":[{"server":"web","cmd":"true","ttl_seconds":60,"host_key_fp":"SHA256:x"}]}`)
		return !auditBusy(status, body)
	})
	var accepted struct {
		RequestID string `json:"request_id"`
	}
	if status != http.StatusAccepted || json.Unmarshal([]byte(body), &accepted) != nil || accepted.RequestID == "" {
		m.d.t.Fatalf("v1 submit: %d %s", status, body)
	}
	return accepted.RequestID
}

func (m machine) pickUpV1(id string) {
	m.d.t.Helper()
	if status, body := m.v1("GET", "/v1/poll/"+id, ""); status != http.StatusOK || !strings.Contains(body, `"status":"approved"`) || !strings.Contains(body, `"sig":"`) {
		m.d.t.Errorf("v1 poll: %d %s", status, body)
	}
}

// requireRefused requires a 401 on both planes.
func (m machine) requireRefused() {
	m.d.t.Helper()
	if _, err := m.ask(aw.ListRequest{ApprovalProto: aw.Proto, Kind: aw.KindList, Limit: 50}); !errors.Is(err, aw.ErrCredentialRefused) {
		m.d.t.Errorf("v2 with the old key: %v", err)
	}
	if status, body := m.v1("GET", "/v1/audit", ""); status != http.StatusUnauthorized {
		m.d.t.Errorf("v1 with the old key: %d %s", status, body)
	}
}

// --- A person ---

func (d *deployment) do(client *http.Client, req *http.Request) (int, string) {
	d.t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		d.t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}

func (d *deployment) page(who, method, path string, body any) (int, string) {
	d.t.Helper()
	client := d.people[who]
	if client == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			d.t.Fatal(err)
		}
		client = &http.Client{Jar: jar}
		d.people[who] = client
		code, err := totp.GenerateCode(readArtifactSecret(d.t, filepath.Join(d.dir, "bootstrap-"+who+".txt")), time.Now())
		if err != nil {
			d.t.Fatal(err)
		}
		if status, answer := d.page(who, "POST", "/auth/login", map[string]string{"username": who, "totp_code": code}); status != http.StatusOK {
			d.t.Fatalf("sign-in of %s: %d %s", who, status, answer)
		}
	}
	data, err := json.Marshal(body)
	if err != nil {
		d.t.Fatal(err)
	}
	req, err := http.NewRequest(method, d.base+path, bytes.NewReader(data))
	if err != nil {
		d.t.Fatal(err)
	}
	req.Header.Set("Origin", "https://signer.example.com")
	req.Header.Set("Content-Type", "application/json")
	return d.do(client, req)
}

func pathV1(id string) string    { return "/ui/request/" + id }
func pathV2(s ap.Summary) string { return "/ui/v2/request/" + s.RecordHandle }
func (d *deployment) statusV1(id string) string {
	d.t.Helper()
	db := openBootstrapStore(d.t, d.db)
	defer db.Close()
	row, err := db.GetByID(context.Background(), id)
	if err != nil {
		d.t.Fatal(err)
	}
	return string(row.Status)
}

// approve opens the request as who and approves it as the page does.
func (d *deployment) approve(who, path string) {
	d.t.Helper()
	d.eventually(who+"'s approval of "+path, func() bool {
		status, body := d.page(who, "GET", path, nil)
		var view struct {
			VoteChallenge struct {
				Challenge      string   `json:"challenge"`
				AllowedActions []string `json:"allowed_actions"`
			} `json:"vote_challenge"`
		}
		if status != http.StatusOK || json.Unmarshal([]byte(body), &view) != nil {
			d.t.Fatalf("%s opens %s: %d %s", who, path, status, body)
		}
		if !slices.Contains(view.VoteChallenge.AllowedActions, "approve") {
			return false // the page is still being prepared
		}
		status, body = d.page(who, "POST", path+"/approve", map[string]string{"challenge": view.VoteChallenge.Challenge})
		if status != http.StatusOK && status != http.StatusConflict && !auditBusy(status, body) {
			d.t.Fatalf("%s approves %s: %d %s", who, path, status, body)
		}
		return status == http.StatusOK
	})
}

// --- The two upgrades ---

func TestUpgradeOneMachine(t *testing.T) {
	d := newDeployment(t, "alice", "bob")
	d.start()
	laptop := d.machine("api-key")
	pending, approved, pendingV1, approvedV1 := laptop.submit(1), laptop.submit(2), laptop.submitV1(), laptop.submitV1()
	d.approve("bob", pathV2(approved))
	d.approve("bob", pathV1(approvedV1))

	d.upgrade()
	// No command, no new key file, no restart of the machine.
	laptop.requireOpen(1, 2)
	laptop.pickUp(approved)
	laptop.pickUpV1(approvedV1)
	// The first client belongs to the operator whose name it carries.
	d.approve("alice", pathV2(pending))
	d.approve("alice", pathV1(pendingV1))
	if v2, v1 := laptop.status(1), d.statusV1(pendingV1); v2 != ap.ApprovalPending || v1 != "pending" {
		t.Errorf("after the owner's approval: %s, %s", v2, v1)
	}
	d.approve("bob", pathV2(pending))
	d.approve("bob", pathV1(pendingV1))
	laptop.pickUp(pending)
	laptop.pickUpV1(pendingV1)

	d.restart()
	next := laptop.submit(3)
	d.approve("bob", pathV2(next))
	laptop.pickUp(next)
	list := listClientsText(t, d.db)
	if !strings.HasPrefix(listedRow(t, list, "alice"), "alice alice ") || !strings.Contains(list, "alice uses the key in the key file") {
		t.Errorf("list:\n%s", list)
	}
}

func TestSplitThreeMachines(t *testing.T) {
	d := newDeployment(t, "alice", "bob", "carol")
	d.start()
	shared := d.machine("api-key") // on alice's, bob's and carol's machine
	bobs, carols, carolsV1 := shared.submit(1), shared.submit(2), shared.submitV1()

	d.upgrade()
	// Until they are separated the signer can't tell bob's machine from alice's.
	d.approve("bob", pathV2(bobs))
	if got := shared.status(1); got != ap.ApprovalApproved {
		t.Errorf("bob on his own request, on the shared key: %s", got)
	}

	// The signer runs on during all three commands.
	d.write("bob.key", addClient(t, d.db, "bob-laptop", "bob"))
	bob := d.machine("bob.key")
	bob.requireOpen()
	shared.requireOpen(1, 2) // nobody else is cut off yet
	d.write("carol.key", addClient(t, d.db, "carol-laptop", "carol"))
	carol := d.machine("carol.key")
	carol.requireOpen()
	shared.requireOpen(1, 2)
	d.write("alice.key", rotateClient(t, d.db, "alice"))
	alice := d.machine("alice.key")
	shared.requireRefused()

	// The open requests stay with the first client, and nobody else reaches them.
	alice.requireOpen(1, 2)
	alice.pickUp(bobs)
	if status, body := carol.v1("GET", "/v1/poll/"+carolsV1, ""); status != http.StatusNotFound {
		t.Errorf("carol's machine reads the first client's request: %d %s", status, body)
	}
	d.approve("bob", pathV2(carols))
	d.approve("bob", pathV1(carolsV1))
	alice.pickUp(carols)
	alice.pickUpV1(carolsV1)

	// From here on nobody approves their own requests.
	for id, own := range map[int]struct {
		machine      machine
		owner, other string
	}{3: {alice, "alice", "bob"}, 4: {bob, "bob", "carol"}, 5: {carol, "carol", "alice"}} {
		request, requestV1 := own.machine.submit(id), own.machine.submitV1()
		d.approve(own.owner, pathV2(request))
		d.approve(own.owner, pathV1(requestV1))
		if v2, v1 := own.machine.status(id), d.statusV1(requestV1); v2 != ap.ApprovalPending || v1 != "pending" {
			t.Errorf("%s on the own machine's requests: %s, %s", own.owner, v2, v1)
		}
		d.approve(own.other, pathV2(request))
		d.approve(own.other, pathV1(requestV1))
		own.machine.pickUp(request)
		own.machine.pickUpV1(requestV1)
	}

	// The key file still holds the shared key; a restart must not let it back in.
	d.restart()
	shared.requireRefused()
	alice.requireOpen(1, 2, 3)
	bob.requireOpen(4)
	carol.requireOpen(5)
	list := listClientsText(t, d.db)
	for name, owner := range map[string]string{"alice": "alice", "bob-laptop": "bob", "carol-laptop": "carol"} {
		if !strings.HasPrefix(listedRow(t, list, name), name+" "+owner+" ") {
			t.Errorf("%s isn't %s's:\n%s", name, owner, list)
		}
	}
	if strings.Contains(list, "uses the key in the key file") {
		t.Errorf("the notice stays:\n%s", list)
	}
}
