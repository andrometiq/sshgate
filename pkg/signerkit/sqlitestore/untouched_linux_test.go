package sqlitestore

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const serviceEnv = "SSHGATE_TEST_SERVICE_DB"

// TestServiceProcess is the service of the tests below: another process that has
// the database open. SQLite keeps its locks per process, so one process alone
// would show nothing.
func TestServiceProcess(t *testing.T) {
	path := os.Getenv(serviceEnv)
	if path == "" {
		t.Skip("runs as a child of other tests")
	}
	db, err := Open(path)
	must(t, err)
	fmt.Println("open")
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		switch name := lines.Text(); name {
		case "close":
			must(t, db.Close())
		default: // enroll one more server
			old, _ := readList(t, db)
			next := serverlist.List{On: true, Entries: append([]ap.ServerEntry{listEntry(name, "deploy", name)}, old.Entries...)}
			saveList(t, db, next, "alice", listT0)
			saveReports(t, db, []bool{true}, reportOf(name, "deploy", "laptop", listT0, "00000000000000aa"))
		}
		fmt.Println("done")
	}
}

type service struct {
	t     *testing.T
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Scanner
}

func startService(t *testing.T, path string) *service {
	t.Helper()
	s := &service{t: t, cmd: exec.Command(os.Args[0], "-test.run=^TestServiceProcess$", "-test.timeout=60s")}
	s.cmd.Env = append(os.Environ(), serviceEnv+"="+path)
	s.cmd.Stderr = os.Stderr
	var err error
	s.stdin, err = s.cmd.StdinPipe()
	must(t, err)
	stdout, err := s.cmd.StdoutPipe()
	must(t, err)
	s.out = bufio.NewScanner(stdout)
	must(t, s.cmd.Start())
	t.Cleanup(s.kill)
	s.expect("open")
	return s
}

func (s *service) expect(want string) {
	s.t.Helper()
	if !s.out.Scan() || s.out.Text() != want {
		s.t.Fatalf("the service said %q, want %q", s.out.Text(), want)
	}
}

func (s *service) do(command string) {
	s.t.Helper()
	_, err := fmt.Fprintln(s.stdin, command)
	must(s.t, err)
	s.expect("done")
}

func (s *service) kill() {
	_ = s.cmd.Process.Kill()
	_ = s.cmd.Wait()
}

// fileState is all that a reader could change about a file, but for its access
// time. The change time covers the owner and the mode.
type fileState struct {
	inode        uint64
	mode         os.FileMode
	uid          uint32
	size         int64
	mtime, ctime syscall.Timespec
	sum          [32]byte
}

func filesIn(t *testing.T, dir string) map[string]fileState {
	t.Helper()
	files := map[string]fileState{}
	entries, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range entries {
		info, err := e.Info()
		must(t, err)
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(t, err)
		stat := info.Sys().(*syscall.Stat_t)
		state := fileState{stat.Ino, info.Mode(), stat.Uid, info.Size(), stat.Mtim, stat.Ctim, sha256.Sum256(data)}
		if os.Geteuid() == 0 {
			state.ctime = syscall.Timespec{} // SQLite sets the owner again, to the same one
		}
		files[e.Name()] = state
	}
	return files
}

// watchDir returns a function that gives the names created, deleted, renamed or
// given another owner or mode in dir since: also those that are gone again.
func watchDir(t *testing.T, dir string) func() []string {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	must(t, err)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	events := uint32(syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVE | syscall.IN_MODIFY)
	if os.Geteuid() != 0 { // see filesIn
		events |= syscall.IN_ATTRIB
	}
	_, err = syscall.InotifyAddWatch(fd, dir, events)
	must(t, err)
	return func() (names []string) {
		buffer := make([]byte, 64<<10)
		n, err := syscall.Read(fd, buffer)
		if err == syscall.EAGAIN {
			return nil
		}
		must(t, err)
		for events := buffer[:n]; len(events) >= syscall.SizeofInotifyEvent; {
			length := int(events[12]) | int(events[13])<<8 // the event's fourth field, little endian
			names = append(names, strings.TrimRight(string(events[syscall.SizeofInotifyEvent:syscall.SizeofInotifyEvent+length]), "\x00"))
			events = events[syscall.SizeofInotifyEvent+length:]
		}
		return names
	}
}

func listNames(l serverlist.List) string {
	var names []string
	for _, e := range l.Entries {
		names = append(names, e.Name)
	}
	return strings.Join(names, " ")
}

// Root reads the database with --rotate-key. Nothing that the read makes could
// be opened by the service, so it must make nothing, in every state in which the
// service can have left its files.
func TestReadServerReportsLeavesNoTrace(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		leave func(s *service)
		files string
	}{
		"stopped": {func(s *service) { s.do("close") }, "state.db"},
		"running": {func(*service) {}, "state.db state.db-shm state.db-wal"},
		"killed":  {(*service).kill, "state.db state.db-shm state.db-wal"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "state.db")
			s := startService(t, path)
			s.do("b")
			s.do("a")
			c.leave(s)
			if got := dirNames(t, path); got != c.files {
				t.Fatalf("the service left %q, want %q", got, c.files)
			}
			before, changed := filesIn(t, filepath.Dir(path)), watchDir(t, filepath.Dir(path))
			for range 2 {
				list, reports := readReports(t, path)
				if listNames(list) != "a b" || len(reports) != 2 {
					t.Fatalf("read %+v and %+v", list, reports)
				}
			}
			marked := false
			mark := func() {
				if !marked {
					marked = true
					t.Log("MUTATION-EFFECT root-touches-database")
				}
			}
			if names := changed(); names != nil {
				mark()
				t.Errorf("the read made or changed %q", names)
			}
			if after := filesIn(t, filepath.Dir(path)); !maps.Equal(before, after) {
				mark()
				t.Errorf("before %+v\nafter %+v", before, after)
			}
			if name == "running" {
				s.do("0") // the service goes on
				if list, _ := readReports(t, path); listNames(list) != "0 a b" {
					t.Errorf("read %+v beside the running service", list)
				}
			}
		})
	}
}

// The same with files and a directory that this user can't write: a read that
// needed a new file, or had to write one, would fail.
func TestReadServerReportsNeedsNoWriting(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can write everything")
	}
	for name, leave := range map[string]func(*service){
		"stopped": func(s *service) { s.do("close") }, "running": func(*service) {}, "killed": (*service).kill,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, "state.db")
			s := startService(t, path)
			s.do("a")
			leave(s)
			for file := range filesIn(t, dir) {
				must(t, os.Chmod(filepath.Join(dir, file), 0o400))
			}
			must(t, os.Chmod(dir, 0o500))
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			if list, reports := readReports(t, path); listNames(list) != "a" || len(reports) != 1 {
				t.Fatalf("read %+v and %+v", list, reports)
			}
		})
	}
}

// The service starts or stops right while the database is read. Neither may
// make the read leave a file behind or go by an old list.
func TestReadServerReportsWhileServiceStartsOrStops(t *testing.T) {
	t.Parallel()
	read := func(t *testing.T, path string, during func()) string {
		t.Helper()
		var names string
		must(t, readUntouched(context.Background(), path, func(db *DB, tx *sql.Tx) error {
			if during != nil {
				during()
				during = nil
			}
			list, _, err := db.ServerList(context.Background(), tx)
			names = listNames(list)
			return err
		}))
		return names
	}
	t.Run("starts", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "state.db")
		first := startService(t, path)
		first.do("b")
		first.do("close")
		var second *service
		got := read(t, path, func() { second = startService(t, path); second.do("a") })
		if got != "a b" {
			t.Fatalf("read %q, want the list of the service that started", got)
		}
		second.do("close")
		if left := dirNames(t, path); left != "state.db" {
			t.Fatalf("left %q", left)
		}
	})
	t.Run("starts and stops", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "state.db")
		first := startService(t, path)
		first.do("b")
		first.do("close")
		if got := read(t, path, func() { s := startService(t, path); s.do("a"); s.do("close") }); got != "a b" {
			t.Fatalf("read %q, want the list of the service that came and went", got)
		}
	})
	t.Run("stops", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "state.db")
		s := startService(t, path)
		s.do("a")
		inodes := func() map[string]uint64 {
			ids := map[string]uint64{}
			for name, f := range filesIn(t, filepath.Dir(path)) {
				ids[name] = f.inode
			}
			return ids
		}
		before := inodes()
		if got := read(t, path, func() { s.do("close") }); got != "a" {
			t.Fatalf("read %q", got)
		}
		// The files stay, as after a crash, and they are the service's own.
		if after := inodes(); !reflect.DeepEqual(before, after) {
			t.Fatalf("files %v, then %v", before, after)
		}
		again := startService(t, path)
		again.do("close")
		if left := dirNames(t, path); left != "state.db" {
			t.Fatalf("left %q", left)
		}
	})
}
