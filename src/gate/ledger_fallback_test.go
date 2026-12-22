//go:build linux

package gate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The gate looks at the fallback path before it opens it. These tests cover
// that look with openat2, and with the mount table on hosts without openat2.

// lookRoutes are the two ways to look, by what each does to a process.
var lookRoutes = []struct {
	name string
	set  func(p *ledgerProcess)
}{
	{"openat2", func(*ledgerProcess) {}},
	{"no openat2", func(p *ledgerProcess) { p.withoutOpenat2(unix.ENOSYS) }},
}

func (p *ledgerProcess) withoutOpenat2(errno unix.Errno) {
	p.hooks.openat2 = func(string) error { return errno }
}

// requireOpenat2 skips a test of the openat2 route where there is none.
func requireOpenat2(t *testing.T) {
	t.Helper()
	fd, err := unix.Openat2(unix.AT_FDCWD, "/", &unix.OpenHow{Flags: unix.O_PATH})
	if isErrno(err, unix.ENOSYS, unix.EPERM) {
		t.Skipf("this host has no openat2 (Linux 5.6): %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
}

// Another local user can make the kernel refuse to open that user's own file:
// EAGAIN while the user holds a lease on it, ETXTBSY while running it. Neither
// may stop signed commands while the home ledger works.
func TestLedgerForeignFallbackThatCannotBeOpened(t *testing.T) {
	for _, tc := range []struct {
		name  string
		errno unix.Errno
		plant func(t *testing.T, path string) (check func())
	}{
		{"leased", unix.EAGAIN, func(t *testing.T, path string) func() {
			signal.Ignore(unix.SIGIO)
			t.Cleanup(func() { signal.Reset(unix.SIGIO) })
			file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { file.Close() })
			if _, err := unix.FcntlInt(file.Fd(), unix.F_SETLEASE, unix.F_WRLCK); err != nil {
				t.Skipf("the kernel gives no lease on this filesystem: %v", err)
			}
			return func() {
				if lease, err := unix.FcntlInt(file.Fd(), unix.F_GETLEASE, 0); err != nil || lease != unix.F_WRLCK {
					t.Errorf("lease = %d, %v; the look broke it", lease, err)
				}
			}
		}},
		{"running program", unix.ETXTBSY, func(t *testing.T, path string) func() {
			program, err := os.ReadFile("/proc/self/exe")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, program, 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(path, "-test.run=^TestLedgerSleepHelperProcess$")
			cmd.Env = append(os.Environ(), ledgerHelperMode+"=sleep")
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); isErrno(err, unix.EACCES) {
				t.Skipf("the test directory is mounted noexec: %v", err)
			} else if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
			return func() {}
		}},
	} {
		for _, route := range lookRoutes {
			t.Run(tc.name+", "+route.name, func(t *testing.T) {
				if route.name == "openat2" {
					requireOpenat2(t)
				}
				p := newLedgerProcess(t)
				path := p.fallbackPath()
				check := tc.plant(t, path)
				p.hooks.stat = func(asked string, stat *unix.Stat_t) {
					if asked == path {
						stat.Uid++
					}
				}
				route.set(p)
				var err error
				within(t, "ledger-admission-blocked", func() { err = p.admit("m", p.clock) })
				if err != nil {
					failEffect(t, "ledger-foreign-fallback-opened", "Admit = %v, want admitted in home", err)
				}
				if !ledgerHolds(t, p.homePath(), "m", p.clock) {
					t.Fatal("the record is not in home")
				}
				if got := p.Status().Fallback; got != "not-ours" {
					t.Fatalf("Status().Fallback = %q, want not-ours", got)
				}
				check()
				// Last, because this breaks the lease.
				if fd, err := unix.Open(path, unix.O_RDWR|ledgerOpenFlags, 0); err != tc.errno {
					_ = unix.Close(fd)
					t.Fatalf("SETUP: open = %v, want %v", err, tc.errno)
				}
			})
		}
	}
}

// TestLedgerSleepHelperProcess is the program that runs from the fallback path.
func TestLedgerSleepHelperProcess(t *testing.T) {
	if os.Getenv(ledgerHelperMode) == "sleep" {
		_, _ = os.Stdin.Read(make([]byte, 1))
	}
}

// ── Mounts ────────────────────────────────────────────────────────────────

const ledgerHelperNoOpenat2 = "SSHGATE_TEST_LEDGER_NO_OPENAT2"

// TestLedgerMountAtFallbackPath mounts things in a namespace of its own.
func TestLedgerMountAtFallbackPath(t *testing.T) {
	for _, tc := range []struct {
		name, marker, want string
	}{
		// A FUSE mount with allow_other can be opened, and says of itself what its
		// owner likes: here, that it is our private ledger with a floor of now. A
		// bind mount from another filesystem stands in for it.
		{"readable", "ledger-fallback-mount-trusted", "<nil> not-ours"},
		{"never answers", "ledger-fallback-mount-asked", "<nil> not-ours"},
		{"mounted after the look", "ledger-fallback-mount-trusted", "<nil> not-ours"},
		// /tmp is often a mount itself. A record in our own file there counts.
		{"root is a mount", "ledger-own-fallback-ignored", "signature already used ok"},
	} {
		for _, route := range lookRoutes {
			t.Run(tc.name+", "+route.name, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestLedgerMountHelperProcess$", "-test.count=1", "-test.v")
				cmd.Env = append(os.Environ(), ledgerHelperMode+"="+tc.name)
				if route.name == "openat2" {
					requireOpenat2(t)
				} else {
					cmd.Env = append(cmd.Env, ledgerHelperNoOpenat2+"=1")
				}
				cmd.SysProcAttr = &syscall.SysProcAttr{
					Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWNS,
					UidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getuid(), HostID: os.Getuid(), Size: 1}},
					GidMappings: []syscall.SysProcIDMap{{ContainerID: os.Getgid(), HostID: os.Getgid(), Size: 1}},
					AmbientCaps: []uintptr{unix.CAP_SYS_ADMIN},
				}
				out, err := cmd.CombinedOutput()
				if isErrno(err, unix.EPERM, unix.EACCES, unix.ENOSPC, unix.EINVAL, unix.ENOSYS) {
					t.Skipf("the kernel gives this user no user namespace: %v", err)
				}
				for line := range strings.Lines(string(out)) {
					if reason, ok := strings.CutPrefix(line, "SKIP "); ok {
						t.Skip(strings.TrimSpace(reason))
					}
					if got, ok := strings.CutPrefix(line, "RESULT "); ok {
						if got = strings.TrimSpace(got); got != tc.want {
							failEffect(t, tc.marker, "admission and fallback status = %q, want %q", got, tc.want)
						}
						return
					}
				}
				t.Fatalf("SETUP: the helper gave no result: %v, %q", err, out)
			})
		}
	}
}

// TestLedgerMountHelperProcess is the child of TestLedgerMountAtFallbackPath.
func TestLedgerMountHelperProcess(t *testing.T) {
	mode := os.Getenv(ledgerHelperMode)
	if mode == "" {
		return
	}
	mount := func(source, target, kind string, flags uintptr, data string) {
		t.Helper()
		err := unix.Mount(source, target, kind, flags, data)
		if isErrno(err, unix.EPERM, unix.EACCES, unix.ENODEV) {
			fmt.Printf("SKIP the kernel lets no user namespace mount %q here: %v\n", kind, err)
			t.SkipNow()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Unmount(target, unix.MNT_DETACH) })
	}
	p := newLedgerProcess(t)
	if os.Getenv(ledgerHelperNoOpenat2) != "" {
		p.withoutOpenat2(unix.ENOSYS)
		// The mount table has neither the symlink nor these characters as they are.
		root := filepath.Join(p.FallbackRoot, "a b\\c\td")
		link := filepath.Join(p.GateDir, "tmp")
		if err := errors.Join(os.Mkdir(root, 0o700), os.Symlink(root, link)); err != nil {
			t.Fatal(err)
		}
		p.FallbackRoot = link
	}
	path := p.fallbackPath()
	mountForged := func() {
		other := t.TempDir()
		mount("tmpfs", other, "tmpfs", 0, "")
		forged := filepath.Join(other, "ledger")
		p.sibling().writeHeaderAt(forged, ledgerHeader{floor: p.clock})
		mount(forged, path, "", unix.MS_BIND, "")
	}
	switch mode {
	case "readable":
		if err := p.ensure(path); err != nil {
			t.Fatal(err)
		}
		mountForged()
	case "mounted after the look":
		if err := p.ensure(path); err != nil {
			t.Fatal(err)
		}
		isMounted := false
		p.hooks.open = func(opened string, flags int) error {
			if opened == path && flags&unix.O_ACCMODE == unix.O_RDWR && !isMounted {
				isMounted = true
				mountForged()
			}
			return nil
		}
	case "never answers":
		if err := p.ensure(path); err != nil {
			t.Fatal(err)
		}
		fuse, err := unix.Open("/dev/fuse", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			fmt.Printf("SKIP the kernel has no FUSE for this user: %v\n", err)
			t.SkipNow()
		}
		mount("fuse", path, "fuse", unix.MS_NOSUID|unix.MS_NODEV,
			fmt.Sprintf("fd=%d,rootmode=100600,user_id=%d,group_id=%d,allow_other", fuse, os.Getuid(), os.Getgid()))
		// This ends the requests that wait for an answer.
		defer unix.Close(fuse)
	case "root is a mount":
		mount("tmpfs", p.FallbackRoot, "tmpfs", 0, "")
		p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
		p.mustAdmit("m", p.clock)
		p.hooks.open = nil
	}
	done := make(chan string, 1)
	go func() {
		err := p.admit("m", p.clock)
		done <- fmt.Sprintf("%v %s", err, p.Status().Fallback)
	}()
	select {
	case got := <-done:
		fmt.Printf("RESULT %s\n", got)
	case <-time.After(10 * time.Second):
		fmt.Println("RESULT blocked")
	}
}

// ── Hosts without openat2 ─────────────────────────────────────────────────

func TestLedgerWithoutOpenat2(t *testing.T) {
	for _, errno := range []unix.Errno{unix.ENOSYS, unix.EPERM} {
		t.Run("our own file counts, "+unix.ErrnoName(errno), func(t *testing.T) {
			p := newLedgerProcess(t)
			earlier := p.sibling()
			earlier.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
			earlier.mustAdmit("m", p.clock)
			p.withoutOpenat2(errno)
			if err := p.admit("m", p.clock); !errors.Is(err, ErrReplay) {
				failEffect(t, "ledger-own-fallback-ignored", "Admit = %v, want ErrReplay from the fallback", err)
			}
			p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
			p.mustAdmit("n", p.clock)
			if !ledgerHolds(t, p.fallbackPath(), "n", p.clock) {
				t.Fatal("the record is not in the fallback")
			}
		})
	}
	// Without the table a file there may be our own, with the message in it, or
	// a mount that never answers. An absent file is neither.
	for _, tc := range []struct {
		name  string
		table func() ([]byte, error)
	}{
		{"missing", func() ([]byte, error) { return os.ReadFile("/proc/self/no-such-file") }},
		{"forbidden", func() ([]byte, error) { return nil, unix.EACCES }},
		{"empty", func() ([]byte, error) { return nil, nil }},
	} {
		t.Run("mount table "+tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			p.withoutOpenat2(unix.ENOSYS)
			p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
			p.mustAdmit("m", p.clock)
			p.hooks.open = nil
			p.sys.mountinfo = tc.table
			if err := p.admit("m", p.clock); !errors.Is(err, ErrLedgerUnavailable) {
				failEffect(t, "ledger-unknown-mount-ignored", "Admit = %v, want ErrLedgerUnavailable", err)
			}
			if err := os.Remove(p.fallbackPath()); err != nil {
				t.Fatal(err)
			}
			p.mustAdmit("n", p.clock)
			if !ledgerHolds(t, p.homePath(), "n", p.clock) {
				t.Fatal("the record is not in home")
			}
		})
	}
}
