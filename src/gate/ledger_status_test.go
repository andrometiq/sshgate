//go:build linux

package gate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ledgerDirs describes everything in the ledger's two directories, ctimes
// included, so that any write to them shows.
func (p *ledgerProcess) ledgerDirs() string {
	p.t.Helper()
	var all string
	for _, root := range []string{p.GateDir, p.FallbackRoot} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			var stat unix.Stat_t
			if err := unix.Lstat(path, &stat); err != nil {
				return err
			}
			var data []byte
			if entry.Type().IsRegular() {
				if data, err = os.ReadFile(path); err != nil {
					return err
				}
			}
			all += fmt.Sprintf("%s mode=%o links=%d ctime=%v data=%x\n", path, stat.Mode, stat.Nlink, stat.Ctim, sha256.Sum256(data))
			return nil
		})
		if err != nil {
			p.t.Fatal(err)
		}
	}
	return all
}

func (p *ledgerProcess) writeHeaderAt(path string, header ledgerHeader) {
	p.t.Helper()
	if err := p.ensure(path); err != nil {
		p.t.Fatal(err)
	}
	encoded := header.encode()
	writeLedger(p.t, path, 0, encoded[:])
}

// TestLedgerStatusFloorIsTheNextAdmissions: the status changes nothing, and its
// floor is the one that the next admission applies.
func TestLedgerStatusFloorIsTheNextAdmissions(t *testing.T) {
	refuseLock := func(p *ledgerProcess, path string) {
		p.hooks.flock = func(locked string) error {
			if locked == path {
				return unix.ENOLCK
			}
			return nil
		}
	}
	const none = -1 << 40
	for _, state := range []struct {
		name           string
		make           func(p *ledgerProcess)
		home, fallback string
		floor          int64 // relative to the clock
	}{
		{"empty", func(p *ledgerProcess) {}, "absent", "none", none},
		{"sound", func(p *ledgerProcess) { p.ensureHome() }, "ok", "none", none},
		{"floor about to heal", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock - 329})
		}, "ok", "none", -329},
		{"healed floor", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock - 330})
		}, "ok", "none", none},
		{"floor ahead of now", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock + 5000})
		}, "ok", "none", 0},
		{"floor ahead of now, unlockable", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock + 5000})
			refuseLock(p, p.homePath())
		}, "unlockable", "none", 0},
		{"floor ahead of now, already moved", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock + 5000})
			refuseLock(p, p.homePath())
			p.mustRefuse(ErrLedgerFloor, "earlier", p.clock)
			p.clock += 100
		}, "unlockable", "ok", -100},
		{"read-only", func(p *ledgerProcess) {
			p.writeHeaderAt(p.homePath(), ledgerHeader{floor: p.clock - 90})
			p.hooks.open = failOpen(p.homePath(), unix.EROFS, true)
		}, "read-only", "none", -90},
		{"damaged", func(p *ledgerProcess) {
			p.ensureHome()
			p.damageHome(p.clock-100, 1)
		}, "damaged", "none", -99},
		{"damaged, floor already stored", func(p *ledgerProcess) {
			// The clock stepped back, so the file's ctime is ahead of it.
			p.ensureHome()
			p.damageHome(p.clock+5000, 0)
			p.mustRefuse(ErrLedgerFloor, "earlier", p.clock)
			p.clock += 100
		}, "damaged", "ok", -100},
		{"damaged long ago", func(p *ledgerProcess) {
			p.ensureHome()
			p.damageHome(p.clock-1000, 0)
		}, "damaged", "none", none},
		{"unreadable", func(p *ledgerProcess) {
			p.ensureHome()
			p.setCtime(p.homePath(), p.clock-100)
			p.hooks.pread = func(path string) error {
				if path == p.homePath() {
					return unix.EIO
				}
				return nil
			}
		}, "damaged", "none", -100},
		{"corrupt", func(p *ledgerProcess) {
			p.ensureHome()
			writeLedger(p.t, p.homePath(), 128, []byte{0xff})
			p.setCtime(p.homePath(), p.clock-100)
		}, "corrupt", "none", 0},
		{"corrupt and unlockable", func(p *ledgerProcess) {
			p.ensureHome()
			writeLedger(p.t, p.homePath(), 128, []byte{0xff})
			p.setCtime(p.homePath(), p.clock-100)
			refuseLock(p, p.homePath())
		}, "damaged", "none", -100},
		{"not ours", func(p *ledgerProcess) {
			if err := os.Mkdir(p.homePath(), 0o700); err != nil {
				p.t.Fatal(err)
			}
			p.setCtime(p.homePath(), p.clock-100)
		}, "not-ours", "none", -100},
		{"dead creator's second link", func(p *ledgerProcess) {
			p.ensureHome()
			if err := os.Link(p.homePath(), ledgerTempPrefix(p.homePath())+"dead.tmp"); err != nil {
				p.t.Fatal(err)
			}
		}, "ok", "none", none},
		{"someone's second link", func(p *ledgerProcess) {
			p.ensureHome()
			if err := os.Link(p.homePath(), filepath.Join(p.GateDir, "copy")); err != nil {
				p.t.Fatal(err)
			}
			p.setCtime(p.homePath(), p.clock-100)
		}, "damaged", "none", -100},
		{"fallback damaged", func(p *ledgerProcess) {
			p.ensureHome()
			if err := os.WriteFile(p.fallbackPath(), []byte("short"), 0o600); err != nil {
				p.t.Fatal(err)
			}
			p.setCtime(p.fallbackPath(), p.clock-100)
		}, "ok", "damaged", -100},
		{"fallback unlockable", func(p *ledgerProcess) {
			p.ensureHome()
			p.writeHeaderAt(p.fallbackPath(), ledgerHeader{floor: p.clock - 90})
			refuseLock(p, p.fallbackPath())
		}, "ok", "damaged", -90},
		{"boot", func(p *ledgerProcess) {
			p.ensureHome()
			p.BootTime = func() (time.Time, error) { return time.Unix(p.clock-50, 0), nil }
		}, "ok", "none", -50},
	} {
		t.Run(state.name, func(t *testing.T) {
			p := newLedgerProcess(t)
			state.make(p)
			before := p.ledgerDirs()
			got := p.Status()
			if after := p.ledgerDirs(); after != before {
				t.Fatalf("Status changed the ledger:\n%s\nwas\n%s", after, before)
			}
			if got.Home != state.home || got.Fallback != state.fallback {
				t.Errorf("status = %+v, want home %s, fallback %s", got, state.home, state.fallback)
			}
			if state.floor == none {
				if got.Floor != nil {
					t.Fatalf("floor = clock%+d, want none", *got.Floor-p.clock)
				}
				p.mustAdmit("m", p.clock-299) // the oldest that can still verify
				return
			}
			if got.Floor == nil || *got.Floor != p.clock+state.floor {
				t.Fatalf("status = %+v, want floor clock%+d (%d)", got, state.floor, p.clock+state.floor)
			}
			p.mustRefuse(ErrLedgerFloor, "m", *got.Floor+30)
			p.mustAdmit("m", *got.Floor+31)
		})
	}
}

func TestLedgerStatusCountsLiveRecords(t *testing.T) {
	p := newLedgerProcess(t)
	p.fillLedger(func(slot int) int64 {
		return p.clock + []int64{0, -359, 359, -360, 360, -5000}[min(slot, 5)]
	})
	if got := p.Status().LiveRecords; got != 3 {
		t.Fatalf("live records = %d, want 3", got)
	}
}

// TestLedgerStatusHoldsAndAwaitsNoLock: another holder does not delay the
// status, and the status does not keep an admission out while it reads.
func TestLedgerStatusHoldsAndAwaitsNoLock(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	p.writeHeaderAt(p.fallbackPath(), ledgerHeader{})
	want := LedgerStatus{Home: "ok", Fallback: "ok"}
	for _, isHeld := range []bool{true, false} {
		var others []*os.File
		for _, path := range []string{p.homePath(), p.fallbackPath()} {
			other, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			others = append(others, other)
		}
		tryLock := func() error {
			var err error
			for _, other := range others {
				err = errors.Join(err, unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			}
			return err
		}
		if isHeld {
			if err := tryLock(); err != nil {
				t.Fatal(err)
			}
		} else {
			p.hooks.pread = func(string) error {
				if err := tryLock(); err != nil {
					t.Errorf("a ledger is locked while the status reads: %v", err)
				}
				return nil
			}
		}
		within(t, "ledger-status-waits", func() {
			if got := p.Status(); got != want {
				t.Errorf("held %v: status = %+v, want %+v", isHeld, got, want)
			}
		})
		for _, other := range others {
			other.Close()
		}
	}
}

func TestLedgerStatusIsNotBlockedByAFIFO(t *testing.T) {
	p := newLedgerProcess(t)
	for _, path := range []string{p.homePath(), p.fallbackPath()} {
		if err := unix.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Opening a FIFO for reading alone is what waits for a writer.
	p.hooks.open = func(_ string, flags int) error {
		if flags&unix.O_ACCMODE == unix.O_RDWR {
			return unix.EACCES
		}
		return nil
	}
	within(t, "ledger-status-waits", func() {
		if got := p.Status(); got.Home != "not-ours" || got.Fallback != "not-ours" {
			t.Errorf("status = %+v, want both not-ours", got)
		}
	})
}

// TestLedgerStatusOutlastsAWriteInProgress: a slot read half-written is not
// reported as corruption.
func TestLedgerStatusOutlastsAWriteInProgress(t *testing.T) {
	p := newLedgerProcess(t)
	p.ensureHome()
	slot := encodeLedgerSlot(0, sha256.Sum256([]byte("m")), p.clock)
	writeLedger(t, p.homePath(), ledgerHeaderSize, slot[:40])
	reads := 0
	p.hooks.pread = func(string) error {
		if reads++; reads == 2 {
			writeLedger(t, p.homePath(), ledgerHeaderSize, slot[:])
		}
		return nil
	}
	if got := p.Status(); got.Home != "ok" || got.LiveRecords != 1 {
		t.Fatalf("status = %+v, want ok with one record", got)
	}
}
