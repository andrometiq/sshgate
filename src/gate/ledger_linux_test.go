package gate

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ── Several processes ─────────────────────────────────────────────────────

const (
	ledgerHelperMode     = "SSHGATE_TEST_LEDGER_MODE"
	ledgerHelperGateDir  = "SSHGATE_TEST_LEDGER_GATE_DIR"
	ledgerHelperFallback = "SSHGATE_TEST_LEDGER_FALLBACK"
	ledgerHelperClock    = "SSHGATE_TEST_LEDGER_CLOCK"
	ledgerHelperMessage  = "SSHGATE_TEST_LEDGER_MESSAGE"
)

// TestLedgerHelperProcess is the child of the subprocess tests. It reports
// ready, waits for its stdin to close, then admits one message.
func TestLedgerHelperProcess(t *testing.T) {
	mode := os.Getenv(ledgerHelperMode)
	if mode == "" {
		return
	}
	p := &ledgerProcess{t: t, Ledger: NewLedger(os.Getenv(ledgerHelperGateDir))}
	p.FallbackRoot = os.Getenv(ledgerHelperFallback)
	p.clock, _ = strconv.ParseInt(os.Getenv(ledgerHelperClock), 10, 64)
	p.wire()
	if mode == "die before link" {
		p.hooks.link = func(string, string) error {
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
			select {}
		}
	}
	fmt.Println("READY")
	_, _ = io.Copy(io.Discard, os.Stdin)
	fmt.Printf("RESULT %v\n", p.admit(os.Getenv(ledgerHelperMessage), p.clock))
}

type ledgerChild struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Scanner
}

// startChild starts a helper process and waits until it is ready.
func (p *ledgerProcess) startChild(mode, message string) *ledgerChild {
	p.t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLedgerHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		ledgerHelperMode+"="+mode,
		ledgerHelperGateDir+"="+p.GateDir,
		ledgerHelperFallback+"="+p.FallbackRoot,
		ledgerHelperClock+"="+strconv.FormatInt(p.clock, 10),
		ledgerHelperMessage+"="+message)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { _ = cmd.Process.Kill() })
	child := &ledgerChild{cmd: cmd, stdin: stdin, out: bufio.NewScanner(stdout)}
	if got := child.next("READY"); got != "" {
		p.t.Fatalf("child said %q", got)
	}
	return child
}

// next returns the rest of the first output line that starts with word.
func (c *ledgerChild) next(word string) string {
	for c.out.Scan() {
		if rest, ok := strings.CutPrefix(c.out.Text(), word); ok {
			return strings.TrimSpace(rest)
		}
	}
	return "no " + word
}

func TestLedgerRaceAdmitsOnce(t *testing.T) {
	p := newLedgerProcess(t)
	var children []*ledgerChild
	for range 4 {
		children = append(children, p.startChild("admit", "m"))
	}
	start := make(chan struct{})
	results := make(chan string, 32+len(children))
	var wait sync.WaitGroup
	for range 32 {
		racer := p.sibling()
		wait.Go(func() {
			<-start
			results <- fmt.Sprint(racer.admit("m", racer.clock))
		})
	}
	for _, child := range children {
		wait.Go(func() {
			<-start
			_ = child.stdin.Close()
			results <- child.next("RESULT")
			_ = child.cmd.Wait()
		})
	}
	close(start)
	wait.Wait()
	close(results)
	counts := map[string]int{}
	for result := range results {
		counts[result]++
	}
	if counts["<nil>"] != 1 || counts[ErrReplay.Error()] != 35 {
		t.Fatalf("results = %v, want one admission and 35 replays", counts)
	}
}

func TestLedgerRacingCreatorsShareOneFile(t *testing.T) {
	p := newLedgerProcess(t)
	children := map[string]*ledgerChild{"a": p.startChild("admit", "a"), "b": p.startChild("admit", "b")}
	for _, child := range children {
		_ = child.stdin.Close()
	}
	for name, child := range children {
		if got := child.next("RESULT"); got != "<nil>" {
			t.Errorf("child %s = %s, want admitted", name, got)
		}
		_ = child.cmd.Wait()
		if !ledgerHolds(t, p.homePath(), name, p.clock) {
			t.Errorf("message %s is not in the shared home ledger", name)
		}
	}
	if entries, _ := os.ReadDir(p.GateDir); len(entries) != 1 {
		t.Errorf("gate dir holds %v, want only the ledger", entries)
	}
}

func TestLedgerCreatorKilledBeforeLink(t *testing.T) {
	p := newLedgerProcess(t)
	child := p.startChild("die before link", "m")
	_ = child.stdin.Close()
	if got := child.next("RESULT"); got != "no RESULT" {
		t.Fatalf("child survived: %s", got)
	}
	_ = child.cmd.Wait()
	if !absent(p.homePath()) {
		t.Fatal("a killed creator left a file at the ledger path")
	}
	if temps, _ := filepath.Glob(filepath.Join(p.GateDir, ".nonces.ledger.*.tmp")); len(temps) != 1 {
		t.Fatalf("temps = %v, want the killed creator's", temps)
	}
	p.mustAdmit("m", p.clock)
	if !ledgerHolds(t, p.homePath(), "m", p.clock) {
		t.Fatal("the next admission did not use the home ledger")
	}
}

// ── Creation ──────────────────────────────────────────────────────────────

func TestLedgerEnsureNeedsTheDirectory(t *testing.T) {
	p := newLedgerProcess(t)
	p.GateDir = filepath.Join(p.GateDir, "revoked")
	if err := p.EnsureHome(); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("EnsureHome = %v, want ENOENT", err)
	}
	if !absent(p.GateDir) {
		t.Fatal("EnsureHome created the gate directory")
	}
}

func TestLedgerCreationNeverReplaces(t *testing.T) {
	for _, tc := range []struct {
		name  string
		errno error
	}{
		{"link", nil},
		{"no link support", unix.EPERM},
		{"link not implemented", unix.EOPNOTSUPP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			p.hooks.link = func(string, string) error { return tc.errno }
			p.mustAdmit("alone", p.clock)
			if !ledgerHolds(t, p.homePath(), "alone", p.clock) {
				t.Fatal("the ledger was not created at its path")
			}

			p = newLedgerProcess(t)
			p.hooks.link = func(string, string) error {
				p.sibling().mustAdmit("winner", p.clock)
				return tc.errno
			}
			p.ensureHome()
			if !ledgerHolds(t, p.homePath(), "winner", p.clock) {
				t.Fatal("a second creator replaced the first one's ledger")
			}
			if entries, _ := os.ReadDir(p.GateDir); len(entries) != 1 {
				t.Fatalf("gate dir holds %v, want only the ledger", entries)
			}
		})
	}
}

// While a creator is between link and unlink, the file has two links.
func TestLedgerOpenerWaitsOutTheSecondLink(t *testing.T) {
	p := newLedgerProcess(t)
	// An opener that cannot list the directory cannot remove the temp name.
	if err := os.Chmod(p.GateDir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(p.GateDir, 0o700) })
	opener := p.sibling()
	waiting, done := make(chan struct{}), make(chan error, 1)
	opener.hooks.flock = func(string) error {
		select {
		case <-waiting:
		default:
			close(waiting)
		}
		return nil
	}
	p.hooks.link = func(temp, path string) error {
		if err := os.Link(temp, path); err != nil {
			return err
		}
		go func() { done <- opener.admit("m", opener.clock) }()
		select {
		case <-waiting:
		case err := <-done:
			done <- err
		}
		return unix.EEXIST // already linked: the creator moves on to its unlink
	}
	p.ensureHome()
	if err := <-done; err != nil {
		t.Fatalf("opener = %v, want admitted", err)
	}
	if !ledgerHolds(t, p.homePath(), "m", p.clock) || !absent(p.fallbackPath()) {
		t.Fatal("the opener took a half-created home ledger for a damaged one")
	}
}

func TestLedgerRecoversFromCreatorKilledBeforeUnlink(t *testing.T) {
	for _, tc := range []struct {
		name  string
		path  func(p *ledgerProcess) string
		fault func(p *ledgerProcess)
	}{
		{"home", (*ledgerProcess).homePath, func(*ledgerProcess) {}},
		{"fallback", (*ledgerProcess).fallbackPath, func(p *ledgerProcess) {
			p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			path := tc.path(p)
			if path == p.fallbackPath() {
				p.ensureHome()
			}
			creator := p.sibling()
			tc.fault(creator)
			var dead string
			creator.hooks.link = func(temp, linked string) error {
				dead = temp
				if err := os.Link(temp, linked); err != nil {
					t.Error(err)
				}
				panic(killed{})
			}
			creator.admitKilled("m", p.clock)
			live := ledgerTempPrefix(path) + "live.tmp"
			if err := os.WriteFile(live, nil, 0o600); err != nil {
				t.Fatal(err)
			}

			tc.fault(p)
			if err := p.admit("m", p.clock); err != nil {
				failEffect(t, "ledger-dead-link-kept", "Admit = %v, want admitted at once", err)
			}
			if !ledgerHolds(t, path, "m", p.clock) {
				t.Fatal("the record is not in the dead creator's file")
			}
			if !absent(dead) || absent(live) {
				t.Fatalf("dead temp kept = %v, live temp removed = %v", !absent(dead), absent(live))
			}
			p.mustRefuse(ErrReplay, "m", p.clock)
		})
	}
}

// A new file is durable before it has its name, and the name before it is used.
func TestLedgerCreationIsSynced(t *testing.T) {
	p := newLedgerProcess(t)
	var steps []string
	step := func(what, path string) {
		if strings.HasSuffix(path, ".tmp") {
			path = "temp"
		} else if path == p.GateDir {
			path = "directory"
		}
		steps = append(steps, what+" "+path)
	}
	p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
		step("write", path)
		return nil
	}
	p.hooks.sync = func(path string) error {
		step("sync", path)
		return nil
	}
	p.hooks.link = func(temp, _ string) error {
		step("link", temp)
		return nil
	}
	p.ensureHome()
	if want := []string{"write temp", "sync temp", "link temp", "sync directory"}; !slices.Equal(steps, want) {
		failEffect(t, "ledger-creation-not-synced", "steps = %q, want %q", steps, want)
	}
}

func TestLedgerReplacedWhileLocking(t *testing.T) {
	replace := func(p *ledgerProcess, old string) {
		if err := os.Rename(p.homePath(), old); err != nil {
			t.Fatal(err)
		}
		p.sibling().ensureHome()
	}
	t.Run("once", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		old := filepath.Join(p.GateDir, "old")
		p.hooks.flock = func(path string) error {
			if path == p.homePath() && absent(old) {
				replace(p, old)
			}
			return nil
		}
		p.mustAdmit("m", p.clock)
		if ledgerHolds(t, old, "m", p.clock) || !ledgerHolds(t, p.homePath(), "m", p.clock) {
			failEffect(t, "ledger-inode-check-dropped", "the record is not in the file now at the path")
		}
	})
	t.Run("every time", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		tries := 0
		p.hooks.flock = func(path string) error {
			if path == p.homePath() {
				tries++
				replace(p, filepath.Join(p.GateDir, fmt.Sprintf("old%d", tries)))
			}
			return nil
		}
		p.mustRefuse(ErrLedgerUnavailable, "m", p.clock)
		if tries != 4 {
			t.Fatalf("locked %d times, want 1 and 3 retries", tries)
		}
	})
}

// ── Rebuild order ─────────────────────────────────────────────────────────

type killed struct{}

// admitKilled runs an admission that a hook ends with panic(killed{}).
func (p *ledgerProcess) admitKilled(name string, ts int64) {
	p.t.Helper()
	defer func() {
		defer p.die()
		if r := recover(); r != (killed{}) {
			p.t.Fatalf("recovered %v, want the injected kill", r)
		}
	}()
	err := p.admit(name, ts)
	p.t.Fatalf("Admit = %v, want it killed", err)
}

func corruptedHome(t *testing.T) *ledgerProcess {
	t.Helper()
	p := newLedgerProcess(t)
	p.mustAdmit("erased", p.clock)
	p.mustAdmit("corrupted", p.clock)
	writeLedger(t, p.homePath(), 128, []byte{0xff, 0xff})
	return p
}

func TestLedgerRebuildOrder(t *testing.T) {
	isZeroing := func(offset int64, b []byte) bool { return offset == 64 && len(b) == 4096*64 }

	t.Run("floor is durable before anything is erased", func(t *testing.T) {
		p := corruptedHome(t)
		var steps []string
		p.hooks.pwrite = func(_ string, offset int64, b []byte) error {
			steps = append(steps, fmt.Sprintf("write %d@%d", len(b), offset))
			return nil
		}
		p.hooks.sync = func(string) error {
			steps = append(steps, "sync")
			return nil
		}
		p.mustRefuse(ErrLedgerFloor, "erased", p.clock)
		if want := []string{"write 64@0", "sync", "write 262144@64", "sync"}; !slices.Equal(steps, want) {
			failEffect(t, "ledger-rebuild-order", "steps = %q, want %q", steps, want)
		}
	})
	t.Run("killed before zeroing", func(t *testing.T) {
		p := corruptedHome(t)
		before := ledgerImage(t, p.homePath())
		p.hooks.pwrite = func(_ string, offset int64, b []byte) error {
			if isZeroing(offset, b) {
				panic(killed{})
			}
			return nil
		}
		p.admitKilled("n", p.clock+31)
		if got := ledgerHeaderAt(t, p.homePath()).floor; got != p.clock {
			t.Fatalf("floor after the kill = %d, want %d", got, p.clock)
		}
		if !bytes.Equal(ledgerImage(t, p.homePath())[64:], before[64:]) {
			t.Fatal("slots changed before the kill")
		}
		next := p.sibling()
		next.clock += 5
		next.mustRefuse(ErrLedgerFloor, "erased", p.clock)
		if got := ledgerHeaderAt(t, p.homePath()).floor; got != next.clock {
			t.Fatalf("floor after the next rebuild = %d, want %d", got, next.clock)
		}
		if !bytes.Equal(ledgerImage(t, p.homePath())[64:], make([]byte, 4096*64)) {
			t.Fatal("the next process did not finish the rebuild")
		}
	})
	t.Run("killed midway through zeroing", func(t *testing.T) {
		p := corruptedHome(t)
		p.hooks.pwrite = func(path string, offset int64, b []byte) error {
			if isZeroing(offset, b) {
				writeLedger(t, path, 64, make([]byte, 4096))
				panic(killed{})
			}
			return nil
		}
		p.admitKilled("n", p.clock+31)
		// Nothing is corrupt any more: only the floor remembers the records.
		next := p.sibling()
		next.mustRefuse(ErrLedgerFloor, "erased", p.clock)
		next.mustAdmit("n", p.clock+31)
	})
	t.Run("zeroing fails", func(t *testing.T) {
		p := corruptedHome(t)
		p.hooks.pwrite = func(path string, offset int64, b []byte) error {
			if isZeroing(offset, b) {
				writeLedger(t, path, 64, make([]byte, 64))
				return unix.ENOSPC
			}
			return nil
		}
		p.mustRefuse(ErrLedgerFloor, "erased", p.clock)
		p.sibling().mustRefuse(ErrLedgerFloor, "erased", p.clock)
	})
}

func TestLedgerRebuildRefused(t *testing.T) {
	refuseHeader := func(p *ledgerProcess) {
		p.hooks.pwrite = func(path string, offset int64, _ []byte) error {
			if path == p.homePath() && offset == 0 {
				return unix.EIO
			}
			return nil
		}
	}
	t.Run("home takes the damaged path", func(t *testing.T) {
		p := corruptedHome(t)
		ctime := p.clock - 100
		p.setCtime(p.homePath(), ctime)
		refuseHeader(p)
		before := ledgerImage(t, p.homePath())
		if err := p.admit("m", ctime+31); err != nil {
			failEffect(t, "ledger-refused-rebuild-fatal", "Admit(ts = ctime+31) = %v, want admitted in the fallback", err)
		}
		if !bytes.Equal(ledgerImage(t, p.homePath()), before) {
			t.Fatal("a refused rebuild changed the home ledger")
		}
		if !ledgerHolds(t, p.fallbackPath(), "m", ctime+31) {
			t.Fatal("the record is not in the fallback")
		}
		if got := ledgerHeaderAt(t, p.fallbackPath()).floor; got != ctime {
			t.Fatalf("fallback floor = %d, want home's ctime %d", got, ctime)
		}
		p.mustRefuse(ErrLedgerFloor, "n", ctime+30)
	})
	// A full copy-on-write filesystem may move the ctime before it refuses the
	// write. If each attempt counted as new damage, nothing would ever pass.
	t.Run("the attempt itself does not raise the floor", func(t *testing.T) {
		p := corruptedHome(t)
		ctime := p.clock - 100
		p.setCtime(p.homePath(), ctime)
		p.hooks.pwrite = func(path string, offset int64, _ []byte) error {
			if path == p.homePath() && offset == 0 {
				p.setCtime(p.homePath(), p.clock)
				return unix.ENOSPC
			}
			return nil
		}
		for i := range 3 {
			p.mustAdmit(fmt.Sprintf("m%d", i), ctime+31)
			p.clock++
		}
		if got := ledgerHeaderAt(t, p.fallbackPath()).floor; got != ctime {
			t.Fatalf("fallback floor = %d, want the ctime before the first attempt, %d", got, ctime)
		}
	})
}

// setCtime fixes the ctime the process sees for path.
func (p *ledgerProcess) setCtime(path string, ctime int64) {
	p.hooks.stat = func(opened string, stat *unix.Stat_t) {
		if opened == path {
			stat.Ctim = unix.Timespec{Sec: ctime}
		}
	}
}

// ── Home cannot take the record ───────────────────────────────────────────

func TestLedgerUnwritableHome(t *testing.T) {
	for _, tc := range []struct {
		name  string
		errno unix.Errno
		sync  bool
	}{
		{"EROFS on write", unix.EROFS, false},
		{"ENOSPC on write", unix.ENOSPC, false},
		{"EDQUOT on write", unix.EDQUOT, false},
		{"EPERM on write", unix.EPERM, false},
		{"ENOSPC on sync", unix.ENOSPC, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			ts := p.clock - 250 // under any floor that a fallback might set
			p.mustAdmit("in home", ts)
			if tc.sync {
				p.hooks.sync = func(path string) error {
					if path == p.homePath() {
						return tc.errno
					}
					return nil
				}
			} else {
				p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
					if path == p.homePath() {
						return tc.errno
					}
					return nil
				}
			}
			p.mustAdmit("in fallback", ts)
			if !ledgerHolds(t, p.fallbackPath(), "in fallback", ts) {
				t.Fatal("the record is not in the fallback")
			}
			if err := p.admit("in home", ts); !errors.Is(err, ErrReplay) {
				failEffect(t, "ledger-unwritable-skips-home", "Admit = %v, want ErrReplay from home", err)
			}
			p.mustRefuse(ErrReplay, "in fallback", ts)
		})
	}
	t.Run("writable again", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
			if path == p.homePath() {
				return unix.ENOSPC
			}
			return nil
		}
		p.mustAdmit("m", p.clock)
		p.hooks.pwrite = nil
		if err := p.admit("m", p.clock); !errors.Is(err, ErrReplay) {
			failEffect(t, "ledger-home-skips-fallback", "Admit = %v, want ErrReplay from the fallback", err)
		}
		p.mustAdmit("n", p.clock)
		if !ledgerHolds(t, p.homePath(), "n", p.clock) {
			t.Fatal("a writable home ledger was not used")
		}
		p.hooks.open = failOpen(p.fallbackPath(), unix.EROFS, true)
		p.mustRefuse(ErrReplay, "m", p.clock)
	})
	t.Run("full fallback", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.fillLedger(func(int) int64 { return p.clock })
		if err := os.Rename(p.homePath(), p.fallbackPath()); err != nil {
			t.Fatal(err)
		}
		p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		if err := p.admit("m", p.clock); !errors.Is(err, ErrLedgerUnavailable) || errors.Is(err, ErrLedgerFull) {
			t.Fatalf("Admit = %v, want ErrLedgerUnavailable", err)
		}
	})
}

// failCreate fails every file creation in dir.
func failCreate(dir string, errno unix.Errno) func(string, int) error {
	return func(path string, flags int) error {
		if filepath.Dir(path) == dir && flags&unix.O_CREAT != 0 {
			return errno
		}
		return nil
	}
}

func TestLedgerAbsentHomeThatCannotBeCreated(t *testing.T) {
	t.Run("uses the fallback", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		ts := p.clock - 250
		p.mustAdmit("m", ts)
		p.mustRefuse(ErrReplay, "m", ts)
		if !absent(p.homePath()) || !ledgerHolds(t, p.fallbackPath(), "m", ts) {
			t.Fatal("the record is not in the fallback alone")
		}
		p.sibling().mustRefuse(ErrReplay, "m", ts)
	})
	t.Run("restarts when home appears", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		p.hooks.flock = func(path string) error {
			if path == p.fallbackPath() && absent(p.homePath()) {
				// Another process creates home, and does not look at our
				// fallback: it was not there when that process started.
				other := p.sibling()
				other.FallbackRoot = t.TempDir()
				other.mustAdmit("m", p.clock)
			}
			return nil
		}
		if err := p.admit("m", p.clock); !errors.Is(err, ErrReplay) {
			failEffect(t, "ledger-absent-no-recheck", "Admit = %v, want ErrReplay from the new home", err)
		}
		p.mustAdmit("n", p.clock)
		if !ledgerHolds(t, p.homePath(), "n", p.clock) {
			t.Fatal("the restart did not use home")
		}
	})
}

func TestLedgerDamagedHome(t *testing.T) {
	mustDo := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, p *ledgerProcess, path string)
	}{
		{"directory", func(t *testing.T, _ *ledgerProcess, path string) { mustDo(t, os.Mkdir(path, 0o700)) }},
		{"symlink", func(t *testing.T, p *ledgerProcess, path string) {
			p.ensureHome()
			mustDo(t, os.Rename(path, path+".real"))
			mustDo(t, os.Symlink(path+".real", path))
		}},
		{"FIFO", func(t *testing.T, _ *ledgerProcess, path string) { mustDo(t, unix.Mkfifo(path, 0o600)) }},
		{"mode 0644", func(t *testing.T, p *ledgerProcess, path string) {
			p.ensureHome()
			mustDo(t, os.Chmod(path, 0o644))
		}},
		{"wrong size", func(t *testing.T, p *ledgerProcess, path string) {
			p.ensureHome()
			mustDo(t, os.Truncate(path, 262207))
		}},
		{"two links", func(t *testing.T, p *ledgerProcess, path string) {
			p.ensureHome()
			mustDo(t, os.Link(path, path+".second"))
		}},
		{"foreign owner", func(_ *testing.T, p *ledgerProcess, _ string) { p.ensureHome() }},
		{"unreadable", func(_ *testing.T, p *ledgerProcess, path string) {
			p.ensureHome()
			p.hooks.open = failOpen(path, unix.EACCES, false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			tc.plant(t, p, p.homePath())
			ctime := p.clock - 100
			p.hooks.stat = func(path string, stat *unix.Stat_t) {
				if path != p.homePath() {
					return
				}
				stat.Ctim = unix.Timespec{Sec: ctime}
				if tc.name == "foreign owner" {
					stat.Uid++
				}
			}
			var real unix.Stat_t
			mustDo(t, unix.Lstat(p.homePath(), &real))
			headerWrites := 0
			p.hooks.pwrite = func(path string, offset int64, b []byte) error {
				if path == p.fallbackPath() && offset == 0 {
					headerWrites++
				}
				return nil
			}
			p.mustRefuse(ErrLedgerFloor, "covered", ctime+30)
			p.mustAdmit("m", ctime+31)
			p.mustRefuse(ErrReplay, "m", ctime+31)
			want := ledgerHeader{floor: ctime, damagedInode: real.Ino, damagedCtime: ctime * 1e9}
			if got := ledgerHeaderAt(t, p.fallbackPath()); got != want {
				t.Fatalf("fallback header = %+v, want %+v", got, want)
			}
			if headerWrites != 1 {
				t.Fatalf("the floor was stored %d times, want once", headerWrites)
			}
		})
	}
	// The kernel stamps files with a clock that may lag the one that dated the
	// records by a tick, so part of a second counts as a whole one.
	t.Run("fractional ctime rounds up", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		p.damageHome(p.clock-100, 1)
		p.mustRefuse(ErrLedgerFloor, "m", p.clock-100+31)
		p.mustAdmit("m", p.clock-100+32)
	})
	t.Run("the kernel's own ctime", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		mustDo(t, os.Chmod(p.homePath(), 0o644))
		var stat unix.Stat_t
		mustDo(t, unix.Lstat(p.homePath(), &stat))
		p.clock = stat.Ctim.Sec + 100
		p.mustRefuse(ErrLedgerFloor, "m", stat.Ctim.Sec+30)
		p.mustAdmit("m", stat.Ctim.Sec+32)
	})
	t.Run("the floor cannot be stored", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		p.damageHome(p.clock-100, 0)
		p.hooks.pwrite = func(path string, offset int64, b []byte) error {
			if path == p.fallbackPath() && offset == 0 {
				return unix.ENOSPC
			}
			return nil
		}
		p.mustRefuse(ErrLedgerUnavailable, "m", p.clock)
	})
}

func TestLedgerUnreadableFile(t *testing.T) {
	failRead := func(path string, errno unix.Errno) func(string) error {
		return func(read string) error {
			if read == path {
				return errno
			}
			return nil
		}
	}
	for _, errno := range []unix.Errno{unix.EIO, unix.EBADMSG, unix.EUCLEAN} {
		t.Run("home "+unix.ErrnoName(errno), func(t *testing.T) {
			p := newLedgerProcess(t)
			ctime := p.clock - 100
			p.mustAdmit("in home", ctime)
			before := ledgerImage(t, p.homePath())
			p.setCtime(p.homePath(), ctime)
			p.hooks.pread = failRead(p.homePath(), errno)
			if err := p.admit("m", ctime+31); err != nil {
				failEffect(t, "ledger-unreadable-home-fatal", "Admit = %v, want admitted in the fallback", err)
			}
			p.mustRefuse(ErrLedgerFloor, "in home", ctime)
			p.mustRefuse(ErrLedgerFloor, "n", ctime+30)
			if !bytes.Equal(ledgerImage(t, p.homePath()), before) {
				t.Fatal("an unreadable home ledger was written")
			}
			p.hooks.pread = nil
			p.mustRefuse(ErrReplay, "m", ctime+31)
		})
	}
	t.Run("fallback", func(t *testing.T) {
		p := newLedgerProcess(t)
		ctime := p.clock - 100
		p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		p.mustAdmit("in fallback", ctime)
		p.hooks.open = nil
		p.setCtime(p.fallbackPath(), ctime)
		p.hooks.pread = failRead(p.fallbackPath(), unix.EIO)
		if err := p.admit("m", ctime+31); err != nil {
			failEffect(t, "ledger-unreadable-fallback-fatal", "Admit = %v, want admitted in home", err)
		}
		if !ledgerHolds(t, p.homePath(), "m", ctime+31) {
			t.Fatal("the record is not in home")
		}
		p.mustRefuse(ErrLedgerFloor, "in fallback", ctime)
	})
	t.Run("shorter than its size", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		pread := p.sys.pread
		p.sys.pread = func(fd int, b []byte, offset int64) (int, error) {
			if fdPath(fd) == p.homePath() {
				b = b[:4096]
			}
			return pread(fd, b, offset)
		}
		p.setCtime(p.homePath(), p.clock-100)
		p.mustAdmit("m", p.clock-69)
		if !ledgerHolds(t, p.fallbackPath(), "m", p.clock-69) {
			t.Fatal("the record is not in the fallback")
		}
	})
	for _, errno := range []unix.Errno{unix.ENOMEM, unix.EINTR} {
		t.Run("transient "+unix.ErrnoName(errno), func(t *testing.T) {
			p := newLedgerProcess(t)
			p.ensureHome()
			p.hooks.pread = failRead(p.homePath(), errno)
			if err := p.admit("m", p.clock); !errors.Is(err, ErrLedgerUnavailable) || !absent(p.fallbackPath()) {
				failEffect(t, "ledger-transient-read-falls-back", "Admit = %v, want ErrLedgerUnavailable and no fallback", err)
			}
		})
	}
	// Another process may record in home after this one opened it unlocked.
	t.Run("unlocked and written since it was opened", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		if err := p.ensure(p.fallbackPath()); err != nil {
			t.Fatal(err)
		}
		ts := p.clock - 60
		ctime := p.clock - 100
		p.hooks.stat = func(path string, stat *unix.Stat_t) {
			if path == p.homePath() {
				stat.Ctim = unix.Timespec{Sec: ctime}
			}
		}
		p.hooks.flock = func(path string) error {
			if path == p.homePath() {
				return unix.ENOLCK
			}
			if ctime != p.clock {
				p.sibling().mustAdmit("m", ts)
				ctime = p.clock
			}
			return nil
		}
		p.hooks.pread = failRead(p.homePath(), unix.EIO)
		if err := p.admit("m", ts); !errors.Is(err, ErrLedgerFloor) {
			failEffect(t, "ledger-unlocked-stale-ctime", "Admit = %v, want ErrLedgerFloor", err)
		}
	})
}

// The process that held the lock may have recorded a message while this one
// waited, so the damage floor is the ctime after the wait.
func TestLedgerLockWaitSeesLaterCtime(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	ctime := p.clock - 200
	p.hooks.stat = func(path string, stat *unix.Stat_t) {
		if path == p.homePath() {
			stat.Mode = unix.S_IFREG | 0o644
			stat.Ctim = unix.Timespec{Sec: ctime}
		}
	}
	p.hooks.flock = func(path string) error {
		if path == p.homePath() {
			ctime = p.clock - 100
		}
		return nil
	}
	p.mustRefuse(ErrLedgerFloor, "m", p.clock-70)
	p.mustAdmit("m", p.clock-69)
}

func TestLedgerReadOnlyHome(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EROFS, unix.EPERM, unix.EACCES} {
		t.Run(unix.ErrnoName(errno), func(t *testing.T) {
			p := newLedgerProcess(t)
			ts := p.clock - 250
			p.mustAdmit("in home", ts)
			before := ledgerImage(t, p.homePath())
			locked := false
			p.hooks.open = failOpen(p.homePath(), errno, true)
			p.hooks.flock = func(path string) error {
				locked = locked || path == p.homePath()
				return nil
			}
			if err := p.admit("in home", ts); !errors.Is(err, ErrReplay) {
				failEffect(t, "ledger-fallback-skips-home", "Admit = %v, want ErrReplay from home", err)
			}
			p.mustAdmit("new", ts)
			p.mustRefuse(ErrReplay, "new", ts)
			if !locked || !ledgerHolds(t, p.fallbackPath(), "new", ts) {
				t.Fatalf("locked home = %v; the new record must be in the fallback", locked)
			}
			if !bytes.Equal(ledgerImage(t, p.homePath()), before) {
				t.Fatal("a read-only home ledger changed")
			}
			p.sibling().mustRefuse(ErrReplay, "new", ts)
		})
	}
	t.Run("corrupt", func(t *testing.T) {
		p := corruptedHome(t)
		ctime := p.clock - 100
		p.setCtime(p.homePath(), ctime)
		p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		p.mustRefuse(ErrLedgerFloor, "m", ctime+30)
		p.mustAdmit("m", ctime+31)
	})
	t.Run("floor", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		header := ledgerHeader{floor: p.clock - 100}.encode()
		writeLedger(t, p.homePath(), 0, header[:])
		p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		p.mustRefuse(ErrLedgerFloor, "m", p.clock-70)
		p.mustAdmit("m", p.clock-69)
	})
}

func TestLedgerUnlockableHome(t *testing.T) {
	for _, tc := range []struct {
		name     string
		errno    unix.Errno
		readOnly bool
	}{
		{"no lock manager", unix.ENOLCK, false},
		{"read-only NFS", unix.EBADF, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			ts := p.clock - 250
			p.mustAdmit("in home", ts)
			before := ledgerImage(t, p.homePath())
			if tc.readOnly {
				p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
			}
			p.hooks.flock = func(path string) error {
				if path == p.homePath() {
					return tc.errno
				}
				return nil
			}
			p.mustRefuse(ErrReplay, "in home", ts)
			p.mustAdmit("new", ts)
			p.mustRefuse(ErrReplay, "new", ts)
			if !bytes.Equal(ledgerImage(t, p.homePath()), before) {
				t.Fatal("home was written without its lock")
			}
			p.sibling().mustRefuse(ErrReplay, "new", ts)
		})
	}
	// Without its lock, home may be read but neither rebuilt nor rewritten.
	noLock := func(p *ledgerProcess) {
		p.hooks.flock = func(path string) error {
			if path == p.homePath() {
				return unix.ENOLCK
			}
			return nil
		}
	}
	// The two share no lock while the fallback is absent. TestLedgerInterleavings
	// covers this pair too, but its schedules rarely meet this exact order.
	t.Run("fallback created while home is written", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		unlocked := p.sibling()
		noLock(unlocked)
		isDone := false
		p.hooks.pwrite = func(string, int64, []byte) error {
			if !isDone {
				isDone = true
				unlocked.mustAdmit("m", p.clock)
			}
			return nil
		}
		if err := p.admit("m", p.clock); !errors.Is(err, ErrReplay) || !isDone {
			failEffect(t, "ledger-fallback-looked-at-once", "Admit = %v, want ErrReplay from the new fallback", err)
		}
	})
	// Nor do they share one while the fallback is another user's.
	t.Run("foreign fallback removed while home is written", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		if err := os.Mkdir(p.fallbackPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		unlocked := p.sibling()
		noLock(unlocked)
		isDone := false
		p.hooks.pwrite = func(string, int64, []byte) error {
			if !isDone {
				isDone = true
				if err := os.Remove(p.fallbackPath()); err != nil {
					t.Fatal(err)
				}
				unlocked.mustAdmit("m", p.clock)
			}
			return nil
		}
		if err := p.admit("m", p.clock); !errors.Is(err, ErrReplay) || !isDone {
			failEffect(t, "ledger-foreign-fallback-looked-at-once", "Admit = %v, want ErrReplay from the new fallback", err)
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		p := corruptedHome(t)
		before := ledgerImage(t, p.homePath())
		ctime := p.clock - 100
		p.setCtime(p.homePath(), ctime)
		noLock(p)
		p.mustRefuse(ErrLedgerFloor, "m", ctime+30)
		p.mustAdmit("m", ctime+31)
		if !bytes.Equal(ledgerImage(t, p.homePath()), before) {
			t.Fatal("home was rebuilt without its lock")
		}
	})
	t.Run("floor ahead of now", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		header := ledgerHeader{floor: p.clock + 5000}.encode()
		writeLedger(t, p.homePath(), 0, header[:])
		noLock(p)
		p.mustRefuse(ErrLedgerFloor, "m", p.clock+30)
		p.mustAdmit("m", p.clock+31)
		if got := ledgerHeaderAt(t, p.homePath()).floor; got != p.clock+5000 {
			t.Fatalf("home's floor became %d without its lock", got)
		}
	})
}

// ── The fallback beside a healthy home ────────────────────────────────────

// within fails if f does not return, as when it opens a FIFO or waits for a lock.
func within(t *testing.T, marker string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		failEffect(t, marker, "the admission blocked")
	}
}

// fuseMount makes the fallback path answer like a FUSE mount that shuts this
// user out.
func fuseMount(open, lstat unix.Errno) func(p *ledgerProcess, path string) error {
	return func(p *ledgerProcess, path string) error {
		p.hooks.openat2 = failPath(path, unix.EXDEV)
		p.hooks.open = failOpen(path, open, false)
		p.hooks.lstat = failPath(path, lstat)
		return nil
	}
}

func failPath(path string, errno unix.Errno) func(string) error {
	return func(asked string) error {
		if asked == path {
			return errno
		}
		return nil
	}
}

// Our own fallback may hold the message even when it cannot be opened now.
func TestLedgerUnopenableFallbackOfOurs(t *testing.T) {
	p := newLedgerProcess(t)
	p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
	p.mustAdmit("m", p.clock)
	p.hooks.open = failOpen(p.fallbackPath(), unix.EIO, false)
	if err := p.admit("m", p.clock); !errors.Is(err, ErrLedgerUnavailable) {
		failEffect(t, "ledger-own-fallback-ignored", "Admit = %v, want ErrLedgerUnavailable", err)
	}
}

func TestLedgerForeignFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(p *ledgerProcess, path string) error
	}{
		{"foreign owner", func(p *ledgerProcess, path string) error {
			p.hooks.stat = func(opened string, stat *unix.Stat_t) {
				if opened == path {
					stat.Uid++
				}
			}
			return p.ensure(path)
		}},
		{"symlink", func(p *ledgerProcess, path string) error {
			return errors.Join(p.ensure(path+".real"), os.Symlink(path+".real", path))
		}},
		{"directory", func(_ *ledgerProcess, path string) error { return os.Mkdir(path, 0o700) }},
		{"FIFO", func(p *ledgerProcess, path string) error {
			// Opening a FIFO for reading alone is what waits for a writer.
			p.hooks.open = failOpen(path, unix.EACCES, true)
			return unix.Mkfifo(path, 0o600)
		}},
		{"socket", func(_ *ledgerProcess, path string) error { return unix.Mknod(path, unix.S_IFSOCK|0o600, 0) }},
		// What the kernel answers for another user's FUSE mount: first EACCES,
		// then EIO once that user makes the mount's root change its type.
		{"FUSE directory", fuseMount(unix.EISDIR, unix.EACCES)},
		{"FUSE file", fuseMount(unix.EACCES, unix.EACCES)},
		{"broken FUSE directory", fuseMount(unix.EISDIR, unix.EIO)},
		{"broken FUSE file", fuseMount(unix.EIO, unix.EIO)},
		// A file of ours that another user moved here, whose lock that user holds.
		{"ours but not private", func(p *ledgerProcess, path string) error {
			if err := errors.Join(p.ensure(path), os.Chmod(path, 0o644)); err != nil {
				return err
			}
			held, err := os.Open(path)
			if err != nil {
				return err
			}
			p.t.Cleanup(func() { held.Close() })
			return unix.Flock(int(held.Fd()), unix.LOCK_EX)
		}},
		{"unsearchable root", func(p *ledgerProcess, path string) error {
			p.hooks.open = failOpen(path, unix.EACCES, false)
			p.hooks.openat2 = failPath(path, unix.EACCES)
			p.hooks.lstat = failPath(path, unix.EACCES)
			return nil
		}},
		{"root is not a directory", func(p *ledgerProcess, path string) error {
			return errors.Join(os.Remove(p.FallbackRoot), os.WriteFile(p.FallbackRoot, nil, 0o600))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			if err := tc.plant(p, p.fallbackPath()); err != nil {
				t.Fatal(err)
			}
			var err error
			within(t, "ledger-admission-blocked", func() { err = p.admit("m", p.clock-250) })
			if err != nil {
				failEffect(t, "ledger-foreign-fallback-fatal", "Admit = %v, want admitted in home", err)
			}
			if !ledgerHolds(t, p.homePath(), "m", p.clock-250) {
				t.Fatal("the record is not in home")
			}
			p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
				if path == p.homePath() {
					return unix.ENOSPC
				}
				return nil
			}
			p.mustRefuse(ErrLedgerUnavailable, "n", p.clock)
		})
	}
}

func TestLedgerDamagedFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(p *ledgerProcess, path string, stat *unix.Stat_t)
	}{
		{"wrong size", func(_ *ledgerProcess, _ string, stat *unix.Stat_t) { stat.Size-- }},
		{"two links", func(_ *ledgerProcess, _ string, stat *unix.Stat_t) { stat.Nlink = 2 }},
		{"home's inode", func(p *ledgerProcess, _ string, stat *unix.Stat_t) {
			var home unix.Stat_t
			if err := unix.Lstat(p.homePath(), &home); err != nil {
				p.t.Fatal(err)
			}
			stat.Dev, stat.Ino = home.Dev, home.Ino
		}},
		{"corrupt and not rebuildable", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			// Put M in the fallback, then let home recover.
			ts := p.clock - 110
			p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
			p.mustAdmit("m", ts)
			p.hooks.open = nil
			p.ensureHome()

			ctime := p.clock - 100
			p.hooks.stat = func(path string, stat *unix.Stat_t) {
				if path != p.fallbackPath() {
					return
				}
				stat.Ctim = unix.Timespec{Sec: ctime}
				if tc.damage != nil {
					tc.damage(p, path, stat)
				}
			}
			if tc.damage == nil {
				writeLedger(t, p.fallbackPath(), 64, []byte{0xff, 0xff})
			}
			headerWrites := 0
			p.hooks.pwrite = func(path string, offset int64, _ []byte) error {
				if path == p.fallbackPath() {
					return unix.EROFS
				}
				if offset == 0 {
					headerWrites++
				}
				return nil
			}

			if err := p.admit("m", ts); !errors.Is(err, ErrLedgerFloor) {
				failEffect(t, "ledger-damaged-fallback-ignored", "Admit = %v, want ErrLedgerFloor", err)
			}
			if got := ledgerHeaderAt(t, p.homePath()).floor; got != ctime {
				t.Fatalf("home floor = %d, want the fallback's ctime %d", got, ctime)
			}
			p.mustRefuse(ErrLedgerFloor, "covered", ctime+30)
			p.mustAdmit("n", ctime+31)
			if !ledgerHolds(t, p.homePath(), "n", ctime+31) {
				t.Fatal("the record is not in home")
			}
			if headerWrites != 1 {
				t.Fatalf("the floor was stored %d times, want once", headerWrites)
			}
			ctime += 50
			p.mustRefuse(ErrLedgerFloor, "o", ctime+30)
			if got := ledgerHeaderAt(t, p.homePath()).floor; got != ctime || headerWrites != 2 {
				t.Fatalf("floor %d after %d writes, want %d after 2: the file changed again", got, headerWrites, ctime)
			}
		})
	}
	t.Run("corrupt but rebuildable", func(t *testing.T) {
		p := newLedgerProcess(t)
		if err := p.ensure(p.fallbackPath()); err != nil {
			t.Fatal(err)
		}
		writeLedger(t, p.fallbackPath(), 64, []byte{0xff})
		p.mustRefuse(ErrLedgerFloor, "m", p.clock+30)
		p.mustAdmit("m", p.clock+31)
		if got := ledgerHeaderAt(t, p.homePath()).floor; got != 0 {
			t.Fatalf("home floor = %d, want 0: the fallback keeps its own", got)
		}
	})
}

// ── Failures that refuse one command ──────────────────────────────────────

func TestLedgerTransientErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inject func(p *ledgerProcess)
	}{
		{"EMFILE on open", func(p *ledgerProcess) { p.hooks.open = failOpen(p.homePath(), unix.EMFILE, false) }},
		{"EIO on open", func(p *ledgerProcess) { p.hooks.open = failOpen(p.homePath(), unix.EIO, false) }},
		{"lock wait over 5 s", func(p *ledgerProcess) {
			p.hooks.flock = func(string) error {
				p.clock += 3
				return unix.EWOULDBLOCK
			}
		}},
		{"EIO on write", func(p *ledgerProcess) {
			p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
				if path == p.homePath() {
					return unix.EIO
				}
				return nil
			}
		}},
		{"EIO on sync", func(p *ledgerProcess) {
			p.hooks.sync = func(path string) error {
				if path == p.homePath() {
					return unix.EIO
				}
				return nil
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			p.ensureHome()
			tc.inject(p)
			if err := p.admit("m", p.clock); !errors.Is(err, ErrLedgerUnavailable) || !absent(p.fallbackPath()) {
				failEffect(t, "ledger-transient-falls-back", "Admit = %v, fallback created = %v; want ErrLedgerUnavailable and none",
					err, !absent(p.fallbackPath()))
			}
		})
	}
	t.Run("short lock wait", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		tries := 0
		p.hooks.flock = func(string) error {
			if tries++; tries < 5 {
				p.clock++
				return unix.EWOULDBLOCK
			}
			return nil
		}
		p.mustAdmit("m", p.clock)
	})
}

// ── Interleavings ─────────────────────────────────────────────────────────

// ledgerSchedule runs processes one system call at a time, in an order fixed by
// its seed. A process that waits for a lock just lets the others run.
type ledgerSchedule struct {
	rng     *rand.Rand
	running []*scheduledProcess
}

type scheduledProcess struct {
	resume chan bool // false kills the process
	paused chan bool // true when it has finished
	err    error
}

func (s *ledgerSchedule) add(p *ledgerProcess, admit func() error) *scheduledProcess {
	worker := &scheduledProcess{resume: make(chan bool), paused: make(chan bool)}
	pause := func() {
		worker.paused <- false
		if !<-worker.resume {
			panic(killed{})
		}
	}
	faults := p.hooks
	p.hooks.open = func(path string, flags int) error {
		pause()
		if faults.open != nil {
			return faults.open(path, flags)
		}
		return nil
	}
	p.hooks.openat2 = func(path string) error {
		pause()
		if faults.openat2 != nil {
			return faults.openat2(path)
		}
		return nil
	}
	p.hooks.flock = func(path string) error {
		pause()
		if faults.flock != nil {
			return faults.flock(path)
		}
		return nil
	}
	p.hooks.pwrite = func(path string, offset int64, b []byte) error {
		pause()
		if faults.pwrite != nil {
			return faults.pwrite(path, offset, b)
		}
		return nil
	}
	p.hooks.sync = func(string) error {
		pause()
		return nil
	}
	p.hooks.link = func(string, string) error {
		pause()
		return nil
	}
	lstat := p.sys.lstat
	p.sys.lstat = func(path string, stat *unix.Stat_t) error {
		pause()
		return lstat(path, stat)
	}
	flock := p.sys.flock
	p.sys.flock = func(fd, how int) error {
		for {
			if err := flock(fd, how); !errors.Is(err, unix.EWOULDBLOCK) {
				return err
			}
		}
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				worker.err = fmt.Errorf("killed: %v", r)
				p.die()
			}
			worker.paused <- true
		}()
		if !<-worker.resume {
			panic(killed{})
		}
		worker.err = admit()
	}()
	s.running = append(s.running, worker)
	return worker
}

func (s *ledgerSchedule) run() {
	for len(s.running) > 0 {
		i := s.rng.Intn(len(s.running))
		worker := s.running[i]
		worker.resume <- s.rng.Intn(400) != 0
		if <-worker.paused {
			s.running = slices.Delete(s.running, i, i+1)
		}
	}
}

// TestLedgerInterleavings: whatever each of three processes can do with the two
// files, and wherever one of them is killed, a message runs at most once.
func TestLedgerInterleavings(t *testing.T) {
	faults := map[string]func(p *ledgerProcess){
		"healthy": func(*ledgerProcess) {},
		"home cannot be created": func(p *ledgerProcess) {
			p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		},
		"home is read-only": func(p *ledgerProcess) {
			p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		},
		"home is unwritable": func(p *ledgerProcess) {
			p.hooks.pwrite = func(path string, _ int64, _ []byte) error {
				if path == p.homePath() {
					return unix.ENOSPC
				}
				return nil
			}
		},
		"home is unlockable": func(p *ledgerProcess) {
			p.hooks.flock = func(path string) error {
				if path == p.homePath() {
					return unix.ENOLCK
				}
				return nil
			}
		},
	}
	for _, tc := range []struct {
		name, marker  string
		first, second string
	}{
		{"same ledger", "ledger-race-home", "healthy", "healthy"},
		{"home vs absent home", "ledger-race-absent-home", "healthy", "home cannot be created"},
		{"home vs read-only home", "ledger-race-read-only-home", "healthy", "home is read-only"},
		{"home vs unwritable home", "ledger-race-unwritable-home", "healthy", "home is unwritable"},
		{"home vs unlockable home", "ledger-race-unlockable-home", "healthy", "home is unlockable"},
		{"absent vs read-only home", "ledger-race-absent-read-only", "home cannot be created", "home is read-only"},
		{"unlockable vs unwritable home", "ledger-race-unlockable-unwritable", "home is unlockable", "home is unwritable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admitted := 0
			for seed := range int64(60) {
				rng := rand.New(rand.NewSource(seed))
				p := newLedgerProcess(t)
				p.noSync = true
				if rng.Intn(2) == 0 {
					p.ensureHome()
				}
				if rng.Intn(2) == 0 {
					if err := p.ensure(p.fallbackPath()); err != nil {
						t.Fatal(err)
					}
				}
				schedule := &ledgerSchedule{rng: rng}
				var workers []*scheduledProcess
				for _, fault := range []string{tc.first, tc.second, tc.second} {
					process := p.sibling()
					process.noSync = true
					faults[fault](process)
					workers = append(workers, schedule.add(process, func() error {
						return process.admit("m", process.clock)
					}))
				}
				schedule.run()
				ran := 0
				for _, worker := range workers {
					if worker.err == nil {
						ran++
					}
				}
				if ran > 1 {
					failEffect(t, tc.marker, "seed %d: the message was admitted %d times", seed, ran)
				}
				admitted += ran
				if err := p.admit("m", p.clock); ran == 1 && !errors.Is(err, ErrReplay) {
					t.Fatalf("seed %d: Admit afterwards = %v, want ErrReplay", seed, err)
				}
			}
			if admitted < 40 {
				t.Fatalf("only %d of 60 schedules admitted the message; the test proves too little", admitted)
			}
		})
	}
}
