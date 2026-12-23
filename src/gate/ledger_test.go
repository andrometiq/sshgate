//go:build linux

package gate

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// ledgerHooks run before the real call and replace it when they return an
// error. stat runs after the call and may edit the answer.
type ledgerHooks struct {
	open    func(path string, flags int) error
	openat2 func(path string) error
	stat    func(path string, stat *unix.Stat_t)
	lstat   func(path string) error
	flock   func(path string) error
	pread   func(path string) error
	pwrite  func(path string, offset int64, p []byte) error
	sync    func(path string) error
	link    func(temp, path string) error
}

// ledgerProcess is one gate process: its own Ledger, clock and faults over
// directories it may share with others.
type ledgerProcess struct {
	*Ledger
	t     *testing.T
	clock int64
	hooks ledgerHooks
	// noSync keeps a test that only needs the page cache quick on a real disk.
	noSync bool
	// files are the descriptors this process holds, for die.
	files map[int]bool
}

func newLedgerProcess(t *testing.T) *ledgerProcess {
	t.Helper()
	p := &ledgerProcess{t: t, clock: time.Now().Unix()}
	p.Ledger = NewLedger(t.TempDir())
	p.FallbackRoot = t.TempDir()
	p.wire()
	return p
}

// sibling is another process on the same host: same directories and clock, no
// faults.
func (p *ledgerProcess) sibling() *ledgerProcess {
	s := &ledgerProcess{t: p.t, clock: p.clock, Ledger: NewLedger(p.GateDir)}
	s.FallbackRoot = p.FallbackRoot
	s.wire()
	return s
}

func (p *ledgerProcess) wire() {
	p.Now = func() time.Time { return time.Unix(p.clock, 0) }
	p.BootTime = func() (time.Time, error) { return time.Unix(p.clock-1_000_000, 0), nil }
	p.files = map[int]bool{}
	real := p.sys
	p.sys.open = func(path string, flags int, perm uint32) (int, error) {
		if p.hooks.open != nil {
			if err := p.hooks.open(path, flags); err != nil {
				return -1, err
			}
		}
		fd, err := real.open(path, flags, perm)
		if err == nil {
			p.files[fd] = true
		}
		return fd, err
	}
	p.sys.openat2 = func(dirfd int, name string, how *unix.OpenHow) (int, error) {
		if p.hooks.openat2 != nil {
			if err := p.hooks.openat2(filepath.Join(fdPath(dirfd), name)); err != nil {
				return -1, err
			}
		}
		fd, err := real.openat2(dirfd, name, how)
		if err == nil {
			p.files[fd] = true
		}
		return fd, err
	}
	p.sys.openat = func(dirfd int, name string, flags int, perm uint32) (int, error) {
		if p.hooks.open != nil {
			if err := p.hooks.open(filepath.Join(fdPath(dirfd), name), flags); err != nil {
				return -1, err
			}
		}
		fd, err := real.openat(dirfd, name, flags, perm)
		if err == nil {
			p.files[fd] = true
		}
		return fd, err
	}
	p.sys.close = func(fd int) error {
		delete(p.files, fd)
		return real.close(fd)
	}
	p.sys.fstat = func(fd int, stat *unix.Stat_t) error {
		err := real.fstat(fd, stat)
		if err == nil && p.hooks.stat != nil {
			p.hooks.stat(fdPath(fd), stat)
		}
		return err
	}
	p.sys.lstat = func(path string, stat *unix.Stat_t) error {
		if p.hooks.lstat != nil {
			if err := p.hooks.lstat(path); err != nil {
				return err
			}
		}
		err := real.lstat(path, stat)
		if err == nil && p.hooks.stat != nil {
			p.hooks.stat(path, stat)
		}
		return err
	}
	p.sys.flock = func(fd, how int) error {
		if p.hooks.flock != nil {
			if err := p.hooks.flock(fdPath(fd)); err != nil {
				return err
			}
		}
		return real.flock(fd, how)
	}
	p.sys.pread = func(fd int, b []byte, offset int64) (int, error) {
		if p.hooks.pread != nil {
			if err := p.hooks.pread(fdPath(fd)); err != nil {
				return -1, err
			}
		}
		return real.pread(fd, b, offset)
	}
	p.sys.pwrite = func(fd int, b []byte, offset int64) (int, error) {
		if p.hooks.pwrite != nil {
			if err := p.hooks.pwrite(fdPath(fd), offset, b); err != nil {
				return -1, err
			}
		}
		return real.pwrite(fd, b, offset)
	}
	syncWith := func(sync func(int) error) func(int) error {
		return func(fd int) error {
			if p.hooks.sync != nil {
				if err := p.hooks.sync(fdPath(fd)); err != nil {
					return err
				}
			}
			if p.noSync {
				return nil
			}
			return sync(fd)
		}
	}
	p.sys.fsync = syncWith(real.fsync)
	p.sys.fdatasync = syncWith(real.fdatasync)
	p.sys.link = func(temp, path string) error {
		if p.hooks.link != nil {
			if err := p.hooks.link(temp, path); err != nil {
				return err
			}
		}
		return real.link(temp, path)
	}
}

// die closes what a killed process held, as the kernel would.
func (p *ledgerProcess) die() {
	for fd := range p.files {
		_ = p.sys.close(fd)
	}
}

func fdPath(fd int) string {
	path, _ := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	return path
}

func ledgerPayload(name string, ts int64) sigwire.SigPayload {
	return sigwire.SigPayload{Cmd: "touch " + name, TS: ts, Exp: ts + 300, Nonce: "nonce-" + name, Host: "SHA256:host"}
}

func (p *ledgerProcess) admit(name string, ts int64) error {
	return p.Admit(ledgerPayload(name, ts))
}

func (p *ledgerProcess) mustAdmit(name string, ts int64) {
	p.t.Helper()
	if err := p.admit(name, ts); err != nil {
		p.t.Fatalf("Admit(%s) = %v, want admitted", name, err)
	}
}

func (p *ledgerProcess) mustRefuse(want error, name string, ts int64) {
	p.t.Helper()
	if err := p.admit(name, ts); !errors.Is(err, want) {
		p.t.Fatalf("Admit(%s) = %v, want %v", name, err, want)
	}
}

// failEffect fails a leaf test with the marker its source mutant is known by.
func failEffect(t *testing.T, marker, format string, args ...any) {
	t.Helper()
	t.Logf("MUTATION-EFFECT %s", marker)
	t.Fatalf(format, args...)
}

func ledgerImage(t *testing.T, path string) []byte {
	t.Helper()
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return image
}

// writeLedger rewrites path in place, keeping its inode.
func writeLedger(t *testing.T, path string, offset int64, b []byte) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteAt(b, offset); err != nil {
		t.Fatal(err)
	}
}

func ledgerHeaderAt(t *testing.T, path string) ledgerHeader {
	t.Helper()
	header, ok := decodeLedgerHeader(ledgerImage(t, path)[:ledgerHeaderSize])
	if !ok {
		t.Fatalf("%s has a corrupt header", path)
	}
	return header
}

func ledgerHolds(t *testing.T, path, name string, ts int64) bool {
	t.Helper()
	signed, err := sigwire.SigningBytes(ledgerPayload(name, ts))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte("sshgate-ledger-v1\x00"), signed...))
	return bytes.Contains(ledgerImage(t, path), digest[:])
}

// fillLedger puts a record dated dates(i) in every slot of the home ledger.
func (p *ledgerProcess) fillLedger(dates func(slot int) int64) {
	p.t.Helper()
	p.ensureHome()
	var slots []byte
	for i := range ledgerSlotCount {
		slot := encodeLedgerSlot(i, sha256.Sum256(fmt.Appendf(nil, "filler %d", i)), dates(i))
		slots = append(slots, slot[:]...)
	}
	writeLedger(p.t, p.homePath(), ledgerHeaderSize, slots)
}

func (p *ledgerProcess) ensureHome() {
	p.t.Helper()
	if err := p.EnsureHome(); err != nil {
		p.t.Fatal(err)
	}
}

func absent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The literals were computed outside this package from the format's definition.
func TestLedgerFormatGolden(t *testing.T) {
	t.Run("header", func(t *testing.T) {
		got := ledgerHeader{floor: 1700000000, damagedInode: 0x0102030405060708, damagedCtime: 1700000001123456789}.encode()
		want := fromHex(t, "535348474154452d4e4f4e43452d4c45444745522d3100000000100000000040"+
			"000000006553f100010203040506070817979cfe79209715ee6c8f16b8a2248f")
		if !bytes.Equal(got[:], want) {
			t.Fatalf("header = %x\nwant     %x", got, want)
		}
	})
	t.Run("empty file header", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		want := fromHex(t, "535348474154452d4e4f4e43452d4c45444745522d3100000000100000000040"+
			"000000000000000000000000000000000000000000000000f5d9dfd32b9ba75d")
		if got := ledgerImage(t, p.homePath())[:64]; !bytes.Equal(got, want) {
			t.Fatalf("header = %x\nwant     %x", got, want)
		}
	})
	payload := sigwire.SigPayload{
		Cmd: "systemctl restart app", TS: 1700000000, Exp: 1700000300,
		Nonce: "AAAAAAAAAAAAAAAAAAAAAA", Host: "SHA256:host",
	}
	t.Run("first slot", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.clock = 1700000005
		if err := p.Admit(payload); err != nil {
			t.Fatal(err)
		}
		want := fromHex(t, "e26a2118039b913a311b711acbbc4b25da0db1d3f4a986d5ca1b00c11d2b9801"+
			"000000006553f105000000000000000000000000000000005b61e68f861f0aa2")
		if got := ledgerImage(t, p.homePath())[64:128]; !bytes.Equal(got, want) {
			t.Fatalf("slot = %x\nwant   %x", got, want)
		}
	})
	t.Run("last slot", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.clock = 1700000005
		p.fillLedger(func(slot int) int64 {
			if slot == ledgerSlotCount-1 {
				return p.clock - 1000
			}
			return p.clock
		})
		if err := p.Admit(payload); err != nil {
			t.Fatal(err)
		}
		want := fromHex(t, "e26a2118039b913a311b711acbbc4b25da0db1d3f4a986d5ca1b00c11d2b9801"+
			"000000006553f105000000000000000000000000000000002e0e864a91585e97")
		if got := ledgerImage(t, p.homePath())[262208-64:]; !bytes.Equal(got, want) {
			t.Fatalf("slot = %x\nwant   %x", got, want)
		}
	})
	t.Run("v2 digest", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.clock = 1700000005
		v2 := payload
		v2.V, v2.Ctx, v2.Kid, v2.User = sigwire.EnvelopeV2, string(sigwire.ContextExec), "0123456789abcdef", "deploy"
		if err := p.Admit(v2); err != nil {
			t.Fatal(err)
		}
		want := fromHex(t, "f0ac47ef1ccb38aef16c9c22d8e35527794cd927038e312c8b8bc661dc93cf19")
		if got := ledgerImage(t, p.homePath())[64:96]; !bytes.Equal(got, want) {
			t.Fatalf("digest = %x\nwant     %x", got, want)
		}
	})
}

func TestLedgerNewFileIsPreallocatedAndEmpty(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	var stat unix.Stat_t
	if err := unix.Lstat(p.homePath(), &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Mode != unix.S_IFREG|0o600 || stat.Size != 262208 || stat.Nlink != 1 {
		t.Fatalf("mode %o size %d links %d, want 100600 262208 1", stat.Mode, stat.Size, stat.Nlink)
	}
	if stat.Blocks*512 < 262208 {
		t.Fatalf("only %d bytes are allocated; an overwrite could need space", stat.Blocks*512)
	}
	image := ledgerImage(t, p.homePath())
	if _, ok := decodeLedgerHeader(image[:64]); !ok {
		t.Fatal("new file has an invalid header")
	}
	if !bytes.Equal(image[64:], make([]byte, 4096*64)) {
		t.Fatal("new file has occupied slots")
	}
	if entries, _ := os.ReadDir(p.GateDir); len(entries) != 1 {
		t.Fatalf("gate dir holds %v, want only the ledger", entries)
	}
}

func TestLedgerProductionPathsAreFixed(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	l := NewLedger("/gate")
	if got, want := l.fallbackPath(), fmt.Sprintf("/tmp/.sshgate-ledger-%d", os.Geteuid()); got != want {
		t.Errorf("fallback = %s, want %s", got, want)
	}
	if got := l.homePath(); got != "/gate/nonces.ledger" {
		t.Errorf("home = %s", got)
	}
}

func TestLedgerRefusesReplay(t *testing.T) {
	t.Run("same message again", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.mustAdmit("m", p.clock)
		p.mustRefuse(ErrReplay, "m", p.clock)
		p.mustAdmit("other", p.clock)
		p.sibling().mustRefuse(ErrReplay, "m", p.clock)
	})
	t.Run("expired record", func(t *testing.T) {
		p := newLedgerProcess(t)
		ts := p.clock
		p.mustAdmit("m", ts)
		p.clock += 1000
		if err := p.admit("m", ts); !errors.Is(err, ErrReplay) {
			failEffect(t, "ledger-scan-skips-expired", "Admit = %v, want ErrReplay", err)
		}
	})
}

func TestLedgerSlotReuse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		dated int64 // slot 0's admission time, relative to now
		want  error
	}{
		{"359 s old is held", -359, ErrLedgerFull},
		{"360 s old is free", -360, nil},
		{"359 s ahead is held", 359, ErrLedgerFull},
		{"360 s ahead is free", 360, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			p.fillLedger(func(slot int) int64 {
				if slot == 0 {
					return p.clock + tc.dated
				}
				return p.clock
			})
			if err := p.admit("m", p.clock); !errors.Is(err, tc.want) {
				failEffect(t, "ledger-reuse-horizon", "Admit = %v, want %v", err, tc.want)
			}
			if first := ledgerImage(t, p.homePath())[64:128]; tc.want == nil && int64(binary.BigEndian.Uint64(first[32:])) != p.clock {
				t.Fatal("the freed slot was not the one reused")
			}
		})
	}
}

func TestLedgerFullRefusesUntilRecordsAge(t *testing.T) {
	p := newLedgerProcess(t)
	p.fillLedger(func(int) int64 { return p.clock })
	p.mustRefuse(ErrLedgerFull, "m", p.clock)
	if !absent(p.fallbackPath()) {
		t.Fatal("a full home ledger spilled into the fallback")
	}
	p.clock += 360
	p.mustAdmit("m", p.clock)
}

func TestLedgerRebuildsCorruptFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int64
		marker string
	}{
		{"slot", 64 + 5*64 + 3, "ledger-corrupt-slot-ignored"},
		{"header", 33, "ledger-corrupt-header-ignored"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			p.mustAdmit("before", p.clock)
			writeLedger(t, p.homePath(), tc.offset, []byte{0xff})
			p.clock += 10
			rebuilt := p.clock
			if err := p.admit("covered", rebuilt+30); !errors.Is(err, ErrLedgerFloor) || !strings.Contains(err.Error(), "(ledger)") {
				failEffect(t, tc.marker, "Admit(ts = floor+30) = %v, want ErrLedgerFloor", err)
			}
			if got := ledgerHeaderAt(t, p.homePath()).floor; got != rebuilt {
				t.Fatalf("stored floor = %d, want %d", got, rebuilt)
			}
			p.mustRefuse(ErrLedgerFloor, "before", rebuilt-10)
			p.mustAdmit("later", rebuilt+31)
			// From here on the floor covers nothing that is still admissible.
			p.clock = rebuilt + 330
			p.mustAdmit("oldest", p.clock-299)
			if !absent(p.fallbackPath()) {
				t.Fatal("a rebuilt home ledger used the fallback")
			}
		})
	}
}

func TestLedgerFloorCoversClockAllowance(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	header := ledgerHeader{floor: p.clock}.encode()
	writeLedger(t, p.homePath(), 0, header[:])
	if err := p.admit("m", p.clock+30); !errors.Is(err, ErrLedgerFloor) {
		failEffect(t, "ledger-floor-allowance-dropped", "Admit(ts = floor+30) = %v, want ErrLedgerFloor", err)
	}
	p.mustAdmit("m", p.clock+31)
}

func TestLedgerRefusalText(t *testing.T) {
	p := newLedgerProcess(t)
	p.clock = 1700000100
	p.ensureHome()
	header := ledgerHeader{floor: 1700000000}.encode()
	writeLedger(t, p.homePath(), 0, header[:])
	if got, want := fmt.Sprint(p.admit("m", 1700000000)), "signature predates a ledger reset (ledger) at 2023-11-14T22:13:20Z"; got != want {
		t.Errorf("ledger floor text = %q, want %q", got, want)
	}
	p.BootTime = func() (time.Time, error) { return time.Unix(1700000050, 0), nil }
	if got, want := fmt.Sprint(p.admit("m", 1700000000)), "signature predates a ledger reset (boot) at 2023-11-14T22:14:10Z; wait until the host has been up 30 s, then resubmit"; got != want {
		t.Errorf("boot floor text = %q, want %q", got, want)
	}
}

func TestLedgerBootFloor(t *testing.T) {
	t.Run("boundary", func(t *testing.T) {
		p := newLedgerProcess(t)
		boot := p.clock - 100
		p.BootTime = func() (time.Time, error) { return time.Unix(boot, 0), nil }
		p.mustRefuse(ErrLedgerFloor, "m", boot+30)
		p.mustAdmit("m", boot+31)
	})
	t.Run("covers a fallback wiped by a reboot", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		ts := p.clock
		p.mustAdmit("m", ts)
		if err := os.Remove(p.fallbackPath()); err != nil {
			t.Fatal(err)
		}
		p.clock += 60
		p.BootTime = func() (time.Time, error) { return time.Unix(p.clock-20, 0), nil }
		p.mustRefuse(ErrLedgerFloor, "m", ts)
	})
	t.Run("unknown boot time", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.BootTime = func() (time.Time, error) { return time.Time{}, unix.EINVAL }
		p.mustRefuse(ErrLedgerUnavailable, "m", p.clock)
	})
	t.Run("production clock", func(t *testing.T) {
		boot, err := bootTime()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile("/proc/uptime")
		if err != nil {
			t.Fatal(err)
		}
		var uptime float64
		if _, err := fmt.Sscan(string(raw), &uptime); err != nil {
			t.Fatal(err)
		}
		if drift := time.Since(boot).Seconds() - uptime; drift < -2 || drift > 2 {
			t.Fatalf("bootTime is %.1f s away from /proc/uptime", drift)
		}
	})
}

func TestLedgerStallPastExpiry(t *testing.T) {
	p := newLedgerProcess(t)
	ts := p.clock
	p.hooks.sync = func(path string) error {
		if path == p.homePath() {
			p.clock = ts + 300
		}
		return nil
	}
	if err := p.admit("m", ts); !errors.Is(err, ErrExpired) {
		failEffect(t, "ledger-expiry-recheck-dropped", "Admit = %v, want ErrExpired", err)
	}
	if !ledgerHolds(t, p.homePath(), "m", ts) {
		t.Fatal("the stalled message left no record")
	}
}

func TestLedgerRejectsMalformedPayload(t *testing.T) {
	p := newLedgerProcess(t)
	bad := ledgerPayload("m", p.clock)
	bad.V = 7
	if err := p.Admit(bad); !errors.Is(err, ErrBadFormat) {
		t.Fatalf("Admit = %v, want ErrBadFormat", err)
	}
}

func TestLedgerBackwardClockStep(t *testing.T) {
	t.Run("header floor ahead of now", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		header := ledgerHeader{floor: p.clock + 5000, damagedInode: 7, damagedCtime: 9}.encode()
		writeLedger(t, p.homePath(), 0, header[:])
		stepped := p.clock
		if err := p.admit("m", stepped+31); err != nil {
			failEffect(t, "ledger-future-floor-kept", "Admit(ts = now+31) = %v, want admitted", err)
		}
		want := ledgerHeader{floor: stepped, damagedInode: 7, damagedCtime: 9}
		if got := ledgerHeaderAt(t, p.homePath()); got != want {
			t.Fatalf("header = %+v, want %+v", got, want)
		}
		p.mustRefuse(ErrLedgerFloor, "n", stepped+30)
		p.clock = stepped + 330
		p.mustAdmit("oldest", p.clock-299)
	})
	t.Run("rewrite refused", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		header := ledgerHeader{floor: p.clock + 5000}.encode()
		writeLedger(t, p.homePath(), 0, header[:])
		p.hooks.pwrite = func(_ string, offset int64, _ []byte) error {
			if offset == 0 {
				return unix.EIO
			}
			return nil
		}
		p.mustRefuse(ErrLedgerFloor, "n", p.clock+30)
		p.mustAdmit("m", p.clock+31)
	})
	for _, tc := range []struct {
		name  string
		stuck func(p *ledgerProcess) string
		block func(p *ledgerProcess, path string)
	}{
		{"read-only home", (*ledgerProcess).homePath, func(p *ledgerProcess, path string) {
			p.hooks.open = failOpen(path, unix.EROFS, true)
		}},
		{"full home", (*ledgerProcess).homePath, func(p *ledgerProcess, path string) {
			// Each refused write moves the ctime, as a copy-on-write disk may.
			ctime := unix.Timespec{Sec: p.clock + 7200}
			p.hooks.pwrite = func(written string, _ int64, _ []byte) error {
				if written != path {
					return nil
				}
				ctime.Nsec++
				return unix.ENOSPC
			}
			p.hooks.stat = func(asked string, stat *unix.Stat_t) {
				if asked == path {
					stat.Ctim = ctime
				}
			}
		}},
		{"read-only fallback", (*ledgerProcess).fallbackPath, func(p *ledgerProcess, path string) {
			p.hooks.open = failOpen(path, unix.EROFS, true)
		}},
	} {
		t.Run("floor that cannot be lowered, "+tc.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			path := tc.stuck(p)
			start := p.clock
			if path == p.fallbackPath() {
				p.hooks.open = failCreate(p.GateDir, unix.ENOSPC)
			}
			p.mustAdmit("kept", start+31)
			p.hooks.open = nil
			p.ensureHome()
			header := ledgerHeader{floor: start + 7200}.encode()
			writeLedger(t, path, 0, header[:])
			tc.block(p, path)

			p.mustRefuse(ErrLedgerFloor, "n", start+30)
			p.mustRefuse(ErrReplay, "kept", start+31)
			for _, wait := range []int64{100, 200, 330} {
				p.clock = start + wait
				if err := p.admit(fmt.Sprintf("w%d", wait), start+31); err != nil {
					failEffect(t, "ledger-stuck-floor-follows-now", "Admit %d s later = %v, want admitted", wait, err)
				}
				p.mustRefuse(ErrLedgerFloor, "n", start+30)
				p.mustRefuse(ErrReplay, "kept", start+31)
			}
		})
	}
	t.Run("floor that cannot be lowered, then an unreadable file", func(t *testing.T) {
		p := newLedgerProcess(t)
		start := p.clock
		p.mustAdmit("kept", start+31)
		header := ledgerHeader{floor: start + 7200}.encode()
		writeLedger(t, p.homePath(), 0, header[:])
		p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		p.hooks.stat = func(path string, stat *unix.Stat_t) {
			if path == p.homePath() {
				stat.Ctim = unix.Timespec{Sec: start + 7200}
			}
		}
		p.mustRefuse(ErrReplay, "kept", start+31)

		// The ctime has not moved, but home's records are gone.
		p.clock = start + 100
		p.hooks.pread = func(path string) error {
			if path == p.homePath() {
				return unix.EIO
			}
			return nil
		}
		if err := p.admit("kept", start+31); !errors.Is(err, ErrLedgerFloor) {
			failEffect(t, "ledger-stuck-stamp-hides-damage", "Admit = %v, want ErrLedgerFloor", err)
		}
		p.clock = start + 100 + 330
		p.mustAdmit("oldest", p.clock-299)
	})
	t.Run("damaged file's ctime ahead of now", func(t *testing.T) {
		p := newLedgerProcess(t)
		p.ensureHome()
		p.damageHome(p.clock+5000, 0)
		stepped := p.clock
		p.mustRefuse(ErrLedgerFloor, "n", stepped+30)
		if got := ledgerHeaderAt(t, p.fallbackPath()).floor; got != stepped {
			failEffect(t, "ledger-damage-floor-raw-ctime", "stored floor = %d, want now = %d", got, stepped)
		}
		p.clock = stepped + 330
		p.mustAdmit("oldest", p.clock-299)
	})
	t.Run("no floor in force is ever ahead of now", func(t *testing.T) {
		for seed := range int64(20) {
			rng := rand.New(rand.NewSource(seed))
			p := newLedgerProcess(t)
			p.noSync = true
			p.ensureHome()
			start := p.clock
			for step := range 30 {
				p.clock = start + rng.Int63n(4000) - 2000
				switch rng.Intn(5) {
				case 0:
					writeLedger(t, p.homePath(), 64+rng.Int63n(1000), []byte{0xff})
				case 1:
					p.damageHome(start+rng.Int63n(4000)-2000, 0)
				case 2:
					p.hooks.stat = nil
				}
				err := p.admit(fmt.Sprintf("m%d", step), p.clock+31)
				if err != nil {
					t.Fatalf("seed %d step %d: Admit(ts = now+31) = %v; a floor is ahead of now", seed, step, err)
				}
				used := p.homePath()
				if p.hooks.stat != nil {
					used = p.fallbackPath()
				}
				if floor := ledgerHeaderAt(t, used).floor; floor > p.clock {
					t.Fatalf("seed %d step %d: floor %d is ahead of now %d", seed, step, floor, p.clock)
				}
			}
		}
	})
}

// TestLedgerFloorsHeal: 330 s after any floor, no admissible signature is under it.
func TestLedgerFloorsHeal(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	floor := p.clock
	header := ledgerHeader{floor: floor}.encode()
	writeLedger(t, p.homePath(), 0, header[:])
	p.BootTime = func() (time.Time, error) { return time.Unix(floor, 0), nil }
	for _, wait := range []int64{330, 331, 400, 100_000} {
		p.clock = floor + wait
		// Admissible means now < exp <= ts+300 and ts <= now+30.
		for ts := p.clock - 299; ts <= p.clock+30; ts += 47 {
			p.mustAdmit(fmt.Sprintf("w%d-%d", wait, ts), ts)
		}
	}
}

// failOpen fails every open of path, only the writable ones when writes is set.
func failOpen(path string, errno unix.Errno, writes bool) func(string, int) error {
	return func(opened string, flags int) error {
		if opened == path && (!writes || flags&unix.O_ACCMODE == unix.O_RDWR) {
			return errno
		}
		return nil
	}
}

// damageHome makes the home ledger read as a group-readable file of ours with
// the given ctime.
func (p *ledgerProcess) damageHome(ctime, nsec int64) {
	p.hooks.stat = func(path string, stat *unix.Stat_t) {
		if path == p.homePath() {
			stat.Mode = unix.S_IFREG | 0o644
			stat.Ctim = unix.Timespec{Sec: ctime, Nsec: nsec}
		}
	}
}

func TestLedgerRemovesStaleTemps(t *testing.T) {
	p := newLedgerProcess(t)
	write := func(name string, age time.Duration) string {
		path := filepath.Join(p.GateDir, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		when := p.Now().Add(-age)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		return path
	}
	stale := write(".nonces.ledger.dead.tmp", time.Hour+time.Second)
	fresh := write(".nonces.ledger.live.tmp", time.Hour)
	unrelated := write(".gate.pub.dead.tmp", 2*time.Hour)
	p.ensureHome()
	if !absent(stale) {
		t.Error("a temp file older than an hour was kept")
	}
	if absent(fresh) || absent(unrelated) {
		t.Error("removed a file that is not a stale ledger temp")
	}
}
