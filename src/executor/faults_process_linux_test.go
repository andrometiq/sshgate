//go:build linux

package executor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// faultCuts is the executor's complete cut list (gap ruling 41), as the
// README's table names it. Each fires at its first occurrence.
var faultCuts = []string{
	"executor.before-submit",
	"executor.before-ack",
	"executor.before-claim",
	"executor.after-marker",
	"executor.during-step",
	"executor.before-result",
	"executor.after-result",
	"executor.before-report-result",
	"executor.marker-uncertain-landed",
	"executor.marker-uncertain-unlanded",
}

const (
	cutExit       = 86 // faultpoint.Exit
	uncertainExit = 1  // an uncertain commit is fatal: Serve returns it
	epochTimeout  = 60 * time.Second
)

// faultRig is one job's files, signer and fake SSH across two executor
// processes: epoch 1 runs to its cut, epoch 2 recovers with no fault.
type faultRig struct {
	t            *testing.T
	h            *hostedProxy
	binary       string
	runtime      string
	root         string // the executor's config root, holding servers.json
	env          []string
	log          string
	servers      *registry.Servers
	entry        registry.Entry
	id           string
	submit       string
	claim        string
	report       string
	stderr       string
	cutBodies    []string // body files at the cut, listed before load() sweeps them
	submitCloser func()
}

type faultProcess struct {
	cmd    *exec.Cmd
	stderr bytes.Buffer
	done   chan struct{}
}

type faultDispatch struct {
	Command string `json:"command"`
	TS      int64  `json:"ts"`
}

func buildFaultExec(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "faultexec")
	build := exec.Command("go", "build", "-tags=sshgate_faults", "-buildvcs=false", "-o", binary, "./testdata/faultexec")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build faultexec: %v: %s", err, out)
	}
	return binary
}

func newFaultRig(t *testing.T, binary string) *faultRig {
	t.Helper()
	h := newHostedProxy(t)
	// Unix socket paths have a small fixed maximum.
	base, err := os.MkdirTemp("/tmp", "executor-fault-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	config := filepath.Join(base, "config")
	r := &faultRig{t: t, h: h, binary: binary, runtime: filepath.Join(base, "run"), root: filepath.Join(config, "sshgate"), log: filepath.Join(base, "dispatch.log"), id: st.ID(1)}
	for _, dir := range []string{r.runtime, config, r.root} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	r.env = append(os.Environ(), "XDG_RUNTIME_DIR="+r.runtime, "XDG_CONFIG_HOME="+config, "SSHGATE_SIGNER_SOCK="+h.client.SocketPath, "EXECUTOR_FAULT_DISPATCH_LOG="+r.log)
	if r.servers, err = registry.New(filepath.Join(r.root, "servers.json")); err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256([]byte("server"))
	r.entry = registry.Entry{Host: "203.0.113.10", Port: 22, User: "deploy", Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(fingerprint[:]), AddedAt: h.clock.Wall()}
	if err = r.servers.Add("server", r.entry); err != nil {
		t.Fatal(err)
	}
	r.submit, r.claim, r.report = "POST "+aw.HostedRoot, "POST "+aw.HostedRoot+"/"+r.id+"/claim", "POST "+aw.HostedRoot+"/"+r.id+"/report"
	return r
}

func (r *faultRig) start(fault string) *faultProcess {
	r.t.Helper()
	p := &faultProcess{cmd: exec.Command(r.binary), done: make(chan struct{})}
	p.cmd.Env = append(slices.Clip(r.env), "SSHGATE_TEST_FAULT="+fault)
	p.cmd.Stderr = &p.stderr
	if err := p.cmd.Start(); err != nil {
		r.t.Fatal(err)
	}
	go func() { p.cmd.Wait(); close(p.done) }()
	r.t.Cleanup(func() { p.cmd.Process.Kill(); <-p.done })
	return p
}

// alive fails the test if the process has already ended.
func (r *faultRig) alive(p *faultProcess, waiting string) {
	r.t.Helper()
	select {
	case <-p.done:
		r.t.Fatalf("executor exited %d while waiting for %s: %s", p.cmd.ProcessState.ExitCode(), waiting, p.stderr.String())
	default:
	}
}

// send writes one exec_submit frame. Progress is read from the job file, so
// the answer is not awaited; the connection stays open for the epoch.
func (r *faultRig) send(p *faultProcess, batch bool) {
	r.t.Helper()
	in := executorwire.Input{RequestID: r.id, SubmitNotAfter: r.h.clock.Wall().Add(time.Hour), Tool: "run", Server: "server", Command: "touch /tmp/job", Reason: "Create the requested file", MaxOutputBytes: 1024}
	if batch {
		in.Tool, in.Command, in.Commands = "run_batch", "", []string{"touch /tmp/one", "touch /tmp/two"}
	}
	frame, err := executorwire.MarshalRequest(requestWith(r.t, in))
	if err != nil {
		r.t.Fatal(err)
	}
	socket := filepath.Join(r.runtime, "sshgate", "executor.sock")
	deadline := time.Now().Add(epochTimeout)
	for {
		conn, err := net.Dial("unix", socket)
		if err == nil {
			if _, err = conn.Write(frame); err != nil {
				r.t.Fatal(err)
			}
			r.submitCloser = func() { conn.Close() }
			return
		}
		r.alive(p, "the executor socket")
		if time.Now().After(deadline) {
			r.t.Fatalf("executor socket: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// approve waits for the signer record while the executor lives, then votes.
func (r *faultRig) approve(p *faultProcess, beforeVote func(*faultRig)) {
	r.t.Helper()
	deadline := time.Now().Add(epochTimeout)
	for {
		if _, err := r.h.row(r.id); err == nil {
			break
		}
		r.alive(p, "the signer record")
		if time.Now().After(deadline) {
			r.t.Fatal("signer record did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if beforeVote != nil {
		beforeVote(r)
	}
	r.h.approve(r.id)
}

func (r *faultRig) wait(p *faultProcess, want int) {
	r.t.Helper()
	select {
	case <-p.done:
	case <-time.After(epochTimeout):
		p.cmd.Process.Kill()
		<-p.done
		r.t.Fatalf("executor did not exit %d in %s: %s", want, epochTimeout, p.stderr.String())
	}
	if r.submitCloser != nil {
		r.submitCloser()
		r.submitCloser = nil
	}
	r.stderr = p.stderr.String()
	if got := p.cmd.ProcessState.ExitCode(); got != want {
		r.t.Fatalf("executor exited %d; want %d: %s", got, want, r.stderr)
	}
}

// load reads the job file as a restarted owner would, between processes.
func (r *faultRig) load() ap.R2 {
	r.t.Helper()
	local, err := OpenLocal(r.runtime, r.root)
	if err != nil {
		r.t.Fatal(err)
	}
	defer local.Close()
	store, err := local.OpenJobStore()
	if err != nil {
		r.t.Fatal(err)
	}
	defer store.Close()
	job, err := store.Load(r.id)
	if err != nil {
		r.t.Fatal(err)
	}
	return job
}

// bodyFiles lists the body directory's b- files.
func (r *faultRig) bodyFiles() []string {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.root, "executor-bodies"))
	if err != nil {
		r.t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "b-") {
			names = append(names, entry.Name())
		}
	}
	return names
}

// stdoutPrefix names step 1's stdout file without its digest.
func (r *faultRig) stdoutPrefix() string {
	return "b-" + strings.TrimPrefix(ap.JobKey(r.id), "j-") + "-01-o-"
}

// await answers an await of the job as a restarted owner would, between processes.
func (r *faultRig) await() executorwire.Item {
	r.t.Helper()
	local, err := OpenLocal(r.runtime, r.root)
	if err != nil {
		r.t.Fatal(err)
	}
	defer local.Close()
	store, err := local.OpenJobStore()
	if err != nil {
		r.t.Fatal(err)
	}
	defer store.Close()
	service, err := NewService(Config{Store: store, Servers: r.servers})
	if err != nil {
		r.t.Fatal(err)
	}
	defer service.Close()
	response, _, err := service.awaitSnapshot([]string{r.id}, true)
	if err != nil || len(response.Items) != 1 || response.Items[0].Job == nil {
		r.t.Fatalf("await: %+v %v", response, err)
	}
	return response.Items[0]
}

func (r *faultRig) dispatches() []faultDispatch {
	r.t.Helper()
	body, err := os.ReadFile(r.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	var out []faultDispatch
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		var d faultDispatch
		if err := json.Unmarshal(scanner.Bytes(), &d); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

func (r *faultRig) requireDispatches(want ...string) {
	r.t.Helper()
	var got []string
	for _, d := range r.dispatches() {
		got = append(got, d.Command)
	}
	if !slices.Equal(got, want) {
		r.t.Fatalf("dispatches = %q; want %q", got, want)
	}
}

func (r *faultRig) bodies(key string) [][]byte {
	var out [][]byte
	for _, exchange := range r.h.transport.exchanges(key) {
		out = append(out, exchange.body)
	}
	return out
}

func (r *faultRig) hostedReport() *ap.FinalReport {
	r.t.Helper()
	row, err := r.h.row(r.id)
	if err != nil {
		r.t.Fatal(err)
	}
	return row.Record.Header.FinalReport
}

func stepStatuses(job ap.R2) []ap.StepStatus { return ap.JobView(job, "").Steps }

func requireStatuses(t *testing.T, job ap.R2, want ...ap.StepStatus) {
	t.Helper()
	if got := stepStatuses(job); !slices.Equal(got, want) {
		t.Fatalf("step statuses = %v; want %v", got, want)
	}
}

func requireOpenMarker(t *testing.T, job ap.R2) {
	t.Helper()
	if job.Steps[0].Marker == nil || job.Steps[0].Result != nil {
		t.Fatalf("step 1 marker=%v result=%v; want a marker without a result", job.Steps[0].Marker, job.Steps[0].Result)
	}
}

func requireSameBodies(t *testing.T, key string, bodies [][]byte, least int) {
	t.Helper()
	if len(bodies) < least {
		t.Fatalf("%s: %d requests; want at least %d", key, len(bodies), least)
	}
	for _, body := range bodies[1:] {
		if !bytes.Equal(body, bodies[0]) {
			t.Fatalf("%s: resent body differs:\n%s\n%s", key, bodies[0], body)
		}
	}
}

type faultCase struct {
	name, cut  string
	batch      bool
	approveIn  int // the epoch whose signer record the operator approves
	exit       int
	beforeVote func(*faultRig)
	between    func(*faultRig)
	atCut      func(*testing.T, *faultRig, ap.R2)
	recovered  func(*testing.T, *faultRig, ap.R2, ap.R2)
}

// S:2090, S:2092, S:2096(b), S:2097 and S:2189-2190: each cut kills a real
// executor process between two durable effects; a restart on the same files
// and signer recovers as JobNext requires, from its files alone.
func TestExecutorFaultCuts(t *testing.T) {
	t.Parallel()
	binary := buildFaultExec(t)
	one, two := "touch /tmp/one", "touch /tmp/two"
	cases := []faultCase{
		{name: "before-submit", cut: "executor.before-submit", approveIn: 2, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if _, err := r.h.row(r.id); job.SignerAck != "" || err == nil || len(r.bodies(r.submit)) != 0 {
					t.Fatalf("ack=%q row err=%v submits=%d; want a committed job never submitted", job.SignerAck, err, len(r.bodies(r.submit)))
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				if n := len(r.bodies(r.submit)); n != 1 {
					t.Fatalf("submits = %d; want 1", n)
				}
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
			}},
		{name: "before-ack", cut: "executor.before-ack", approveIn: 2, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if _, err := r.h.row(r.id); job.SignerAck != "" || err != nil {
					t.Fatalf("ack=%q row err=%v; want a landed Submit without its ack", job.SignerAck, err)
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireSameBodies(t, r.submit, r.bodies(r.submit), 2)
				if summaries, _, err := r.h.client.List(context.Background(), 10, ""); err != nil || len(summaries) != 1 {
					t.Fatalf("signer records = %d, %v; want one", len(summaries), err)
				}
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
			}},
		{name: "before-claim", cut: "executor.before-claim", approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if job.SignerAck == "" || job.Steps[0].Marker != nil || r.h.minter.count.Load() != 0 || len(r.bodies(r.claim)) != 0 {
					t.Fatalf("ack=%q marker=%v mints=%d; want approved and unclaimed", job.SignerAck, job.Steps[0].Marker, r.h.minter.count.Load())
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				if n := r.h.minter.count.Load(); n != 1 {
					t.Fatalf("mints = %d; want the restart's first", n)
				}
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
			}},
		{name: "after-marker", cut: "executor.after-marker", batch: true, approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireOpenMarker(t, job)
				r.requireDispatches()
			},
			recovered: func(t *testing.T, r *faultRig, cut, job ap.R2) {
				requireStatuses(t, job, ap.StepIndeterminate, ap.StepNotRun)
				if marker := job.Steps[0].Marker; marker.Epoch != cut.Steps[0].Marker.Epoch || !marker.At.Equal(cut.Steps[0].Marker.At) {
					t.Fatal("restart re-marked the orphan step")
				}
				if executed := ap.JobView(job, "").ExecutedOrdinals; !slices.Equal(executed, []int{1}) {
					t.Fatalf("executed = %v; want [1]", executed)
				}
				r.requireDispatches()
			}},
		{name: "during-step", cut: "executor.during-step", batch: true, approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireOpenMarker(t, job)
				r.requireDispatches(one)
				if len(r.cutBodies) != 0 {
					t.Fatalf("body files %q before any output was staged", r.cutBodies)
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepIndeterminate, ap.StepNotRun)
				r.requireDispatches(one)
			}},
		{name: "before-result", cut: "executor.before-result", batch: true, approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireOpenMarker(t, job)
				r.requireDispatches(one)
				if len(r.cutBodies) != 1 || !strings.HasPrefix(r.cutBodies[0], r.stdoutPrefix()) {
					t.Fatalf("body files %q at the cut; want step 1's stdout, durable", r.cutBodies)
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepIndeterminate, ap.StepNotRun)
				r.requireDispatches(one)
				if files := r.bodyFiles(); len(files) != 0 {
					t.Fatalf("unreferenced body files %q survived the restart", files)
				}
			}},
		{name: "after-result/inside-window", cut: "executor.after-result", batch: true, approveIn: 1, exit: cutExit,
			atCut: requireFirstOfTwo,
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepSucceeded, ap.StepSucceeded)
				r.requireDispatches(one, two)
				// The repeat Claim returns the same set: one mint, one decision time.
				if d := r.dispatches(); d[0].TS != d[1].TS || r.h.minter.count.Load() != 1 {
					t.Fatalf("signed at %d and %d with %d mints; want the same set", d[0].TS, d[1].TS, r.h.minter.count.Load())
				}
			}},
		{name: "after-result/after-window", cut: "executor.after-result", batch: true, approveIn: 1, exit: cutExit,
			between: func(r *faultRig) { r.h.clock.Advance(2 * time.Minute) },
			atCut:   requireFirstOfTwo,
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepSucceeded, ap.StepExpiredUnexecuted)
				if view := ap.JobView(job, ""); !view.Partial {
					t.Fatal("job not partial")
				}
				r.requireDispatches(one)
			}},
		{name: "after-result/final", cut: "executor.after-result", approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if job.Steps[0].Result == nil || job.FinalAt == nil || job.ReportResult != nil {
					t.Fatalf("result=%v final_at=%v report=%v; want final and unreported", job.Steps[0].Result, job.FinalAt, job.ReportResult)
				}
			},
			recovered: func(t *testing.T, r *faultRig, cut, job ap.R2) {
				before, _ := json.Marshal(cut.FinalAt)
				after, _ := json.Marshal(job.FinalAt)
				if !bytes.Equal(before, after) {
					t.Fatalf("final_at %s changed to %s at restart", before, after)
				}
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
				if item := r.await(); len(item.Job.Results) != 1 || string(item.Job.Results[0].Stdout) != "ok\n" {
					t.Fatalf("await after restart: %+v", item.Job)
				}
			}},
		{name: "after-result/stale-target", cut: "executor.after-result", approveIn: 1, exit: cutExit,
			beforeVote: func(r *faultRig) {
				moved := r.entry
				moved.Host = "203.0.113.11"
				if err := r.servers.Add("server", moved); err != nil {
					r.t.Fatal(err)
				}
			},
			between: func(r *faultRig) {
				if err := r.servers.Add("server", r.entry); err != nil {
					r.t.Fatal(err)
				}
			},
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireStatuses(t, job, ap.StepStaleTarget)
				if job.Steps[0].Marker != nil {
					t.Fatal("check failure carries a marker")
				}
				r.requireDispatches()
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepStaleTarget)
				if executed := r.hostedReport().ExecutedOrdinals; len(executed) != 0 {
					t.Fatalf("reported executed %v; want none", executed)
				}
				r.requireDispatches()
			}},
		{name: "before-report-result", cut: "executor.before-report-result", approveIn: 1, exit: cutExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if r.hostedReport() == nil || job.ReportResult != nil || len(r.bodies(r.report)) != 1 {
					t.Fatalf("signer report=%v report_result=%v; want an accepted report not yet settled", r.hostedReport(), job.ReportResult)
				}
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireSameBodies(t, r.report, r.bodies(r.report), 2)
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
			}},
		// Row 5: a body file lost while the executor is down. The record
		// decides; the restart resends the same report and await shows the
		// step as bodies_unstorable, digests kept.
		{name: "before-report-result/lost-body", cut: "executor.before-report-result", approveIn: 1, exit: cutExit,
			between: func(r *faultRig) {
				files := r.bodyFiles()
				if len(files) != 1 || !strings.HasPrefix(files[0], r.stdoutPrefix()) {
					r.t.Fatalf("body files %q; want step 1's stdout", files)
				}
				if err := os.Remove(filepath.Join(r.root, "executor-bodies", files[0])); err != nil {
					r.t.Fatal(err)
				}
			},
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				if job.ReportResult != nil || len(r.bodies(r.report)) != 1 || string(job.Steps[0].Result.Stdout) != "ok\n" {
					t.Fatal("want a reported result with its body, report_result not yet committed")
				}
			},
			recovered: func(t *testing.T, r *faultRig, cut, job ap.R2) {
				requireSameBodies(t, r.report, r.bodies(r.report), 2)
				requireStatuses(t, job, ap.StepSucceeded)
				result := r.await().Job.Results[0]
				if !result.BodiesUnstorable || len(result.Stdout) != 0 || result.StdoutSHA256 != cut.Steps[0].Result.StdoutSHA256 || result.StdoutBytes != 3 {
					t.Fatalf("await of a lost body: %+v", result)
				}
			}},
		{name: "marker-uncertain-landed", cut: "executor.marker-uncertain-landed", approveIn: 1, exit: uncertainExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireUncertain(t, r)
				requireOpenMarker(t, job)
				r.requireDispatches()
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepIndeterminate)
				r.requireDispatches()
			}},
		{name: "marker-uncertain-unlanded", cut: "executor.marker-uncertain-unlanded", approveIn: 1, exit: uncertainExit,
			atCut: func(t *testing.T, r *faultRig, job ap.R2) {
				requireUncertain(t, r)
				if job.SignerAck == "" || job.Steps[0].Marker != nil {
					t.Fatalf("ack=%q marker=%v; want approved with no marker", job.SignerAck, job.Steps[0].Marker)
				}
				r.requireDispatches()
			},
			recovered: func(t *testing.T, r *faultRig, _, job ap.R2) {
				requireStatuses(t, job, ap.StepSucceeded)
				r.requireDispatches("touch /tmp/job")
				if n := r.h.minter.count.Load(); n != 1 {
					t.Fatalf("mints = %d; want the repeat Claim's same set", n)
				}
			}},
	}
	covered := map[string]bool{}
	for _, tc := range cases {
		covered[tc.cut] = true
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newFaultRig(t, binary)
			p := r.start(tc.cut)
			r.send(p, tc.batch)
			if tc.approveIn == 1 {
				r.approve(p, tc.beforeVote)
			}
			r.wait(p, tc.exit)
			r.cutBodies = r.bodyFiles()
			cut := r.load()
			tc.atCut(t, r, cut)
			if tc.between != nil {
				tc.between(r)
			}
			p = r.start("")
			if tc.approveIn == 2 {
				r.approve(p, tc.beforeVote)
			}
			r.wait(p, 0)
			job := r.load()
			// Every recovery ends in one settled report the signer accepted.
			view := ap.JobView(job, "")
			accepted := r.hostedReport()
			if job.ReportResult == nil || job.ReportResult.State != ap.ReportAcked || accepted == nil || accepted.Class != view.Class || !slices.Equal(accepted.ExecutedOrdinals, view.ExecutedOrdinals) {
				t.Fatalf("report_result=%+v accepted=%+v; want an acked report of %+v", job.ReportResult, accepted, view)
			}
			tc.recovered(t, r, cut, job)
		})
	}
	for _, cut := range faultCuts {
		if !covered[cut] {
			t.Errorf("cut %s has no process case", cut)
		}
	}
}

func requireFirstOfTwo(t *testing.T, r *faultRig, job ap.R2) {
	t.Helper()
	requireStatuses(t, job, ap.StepSucceeded)
	if job.Steps[1].Marker != nil {
		t.Fatal("step 2 marked before the cut")
	}
	r.requireDispatches("touch /tmp/one")
}

func requireUncertain(t *testing.T, r *faultRig) {
	t.Helper()
	if !bytes.Contains([]byte(r.stderr), []byte("commit durability uncertain")) {
		t.Fatalf("stderr = %q; want the uncertain commit", r.stderr)
	}
}
