//go:build linux && ledgerroot

package gate

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// These tests mount real filesystem images, so they need root. Run them with
// make test-ledger-root on a disposable host; a missing tool is a failure.

func runTool(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %q: %v\n%s", name, args, err, out)
	}
}

func mountAt(t *testing.T, args ...string) string {
	t.Helper()
	dir := t.TempDir()
	runTool(t, "mount", append(args, dir)...)
	t.Cleanup(func() { runTool(t, "umount", dir) })
	return dir
}

func mountImage(t *testing.T, mkfs ...string) string {
	t.Helper()
	image := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(image, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(image, 512<<20); err != nil {
		t.Fatal(err)
	}
	runTool(t, mkfs[0], append(mkfs[1:], image)...)
	return mountAt(t, "-o", "loop", image)
}

func mountTmpfs(t *testing.T) string {
	t.Helper()
	return mountAt(t, "-t", "tmpfs", "tmpfs")
}

// fillFilesystem leaves no room for even one more synced 4 KiB file. Most of
// the space is only reserved, so the image stays sparse.
func fillFilesystem(t *testing.T, dir string) {
	t.Helper()
	filler, err := os.Create(filepath.Join(dir, "filler"))
	if err != nil {
		t.Fatal(err)
	}
	defer filler.Close()
	size := int64(0)
	for chunk := int64(64 << 20); chunk >= 4096; {
		switch err := unix.Fallocate(int(filler.Fd()), 0, size, chunk); err {
		case nil:
			size += chunk
		case unix.ENOSPC:
			chunk /= 2
		default:
			t.Fatal(err)
		}
	}
	block := make([]byte, 4096)
	for refused, i := 0, 0; refused < 2; i++ {
		if i > 50_000 {
			t.Fatal("the filesystem does not fill up")
		}
		file, err := os.Create(filepath.Join(dir, fmt.Sprintf("filler%d", i)))
		if err == nil {
			_, err = file.Write(block)
			err = errors.Join(err, file.Sync(), file.Close())
		}
		switch {
		case err == nil:
			refused = 0
		case errors.Is(err, unix.ENOSPC):
			refused++
			_ = unix.Syncfs(int(filler.Fd())) // a commit may release space
		default:
			t.Fatal(err)
		}
	}
}

// ledgerOn returns a process over the given directories, creating gateDir.
func ledgerOn(t *testing.T, gateDir, fallbackRoot string) *ledgerProcess {
	t.Helper()
	if err := os.MkdirAll(gateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := newLedgerProcess(t)
	p.GateDir, p.FallbackRoot = gateDir, fallbackRoot
	return p
}

func TestLedgerFilesystemFull(t *testing.T) {
	for _, tc := range []struct {
		name string
		mkfs []string
	}{
		{"ext4", []string{"mkfs.ext4", "-q", "-F", "-m", "0"}},
		{"xfs", []string{"mkfs.xfs", "-q", "-f"}},
		{"btrfs with NOCOW", []string{"mkfs.btrfs", "-q", "-f"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mount := mountImage(t, tc.mkfs...)
			p := ledgerOn(t, filepath.Join(mount, "gate"), mountTmpfs(t))
			p.ensureHome()
			fillFilesystem(t, mount)

			for i := range ledgerSlotCount {
				if err := p.admit(fmt.Sprintf("m%d", i), p.clock); err != nil {
					t.Fatalf("admission %d on a full filesystem = %v", i, err)
				}
			}
			p.mustRefuse(ErrLedgerFull, "one more", p.clock)

			// The rebuild must not need space either.
			writeLedger(t, p.homePath(), 64, []byte{0xff, 0xff})
			p.mustRefuse(ErrLedgerFloor, "m1", p.clock)
			p.mustAdmit("after rebuild", p.clock+31)
			if !ledgerHolds(t, p.homePath(), "after rebuild", p.clock+31) {
				t.Fatal("the record is not in the rebuilt home ledger")
			}
			if !absent(p.fallbackPath()) {
				t.Fatal("a full filesystem pushed an admission to the fallback")
			}
		})
	}
}

// A copy-on-write overwrite needs space (THREAT-MODEL residual T2e): admissions
// move to a fallback elsewhere, and are refused when there is none.
func TestLedgerFilesystemCopyOnWriteFull(t *testing.T) {
	for _, tc := range []struct {
		name     string
		snapshot bool
	}{
		{"NOCOW refused", false},
		{"snapshot after creation", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mount := mountImage(t, "mkfs.btrfs", "-q", "-f")
			gateDir, sameDisk := filepath.Join(mount, "gate"), filepath.Join(mount, "fallback")
			runTool(t, "btrfs", "subvolume", "create", gateDir)
			if err := os.Mkdir(sameDisk, 0o700); err != nil {
				t.Fatal(err)
			}
			p := ledgerOn(t, gateDir, sameDisk)
			if !tc.snapshot {
				p.sys.setNoCOW = func(int) error { return unix.EOPNOTSUPP }
			}
			p.ensureHome()
			if tc.snapshot {
				runTool(t, "btrfs", "subvolume", "snapshot", gateDir, filepath.Join(mount, "snapshot"))
			}
			fillFilesystem(t, mount)

			p.mustRefuse(ErrLedgerUnavailable, "no fallback", p.clock)
			p.FallbackRoot = mountTmpfs(t)
			p.mustAdmit("m", p.clock)
			if !ledgerHolds(t, p.fallbackPath(), "m", p.clock) {
				t.Fatal("the record is not in the fallback")
			}
			p.mustRefuse(ErrReplay, "m", p.clock)
		})
	}
}

func TestLedgerFilesystemRemountedReadOnly(t *testing.T) {
	mount := mountImage(t, "mkfs.ext4", "-q", "-F")
	p := ledgerOn(t, filepath.Join(mount, "gate"), mountTmpfs(t))
	p.mustAdmit("in home", p.clock)
	runTool(t, "mount", "-o", "remount,ro", mount)
	p.mustRefuse(ErrReplay, "in home", p.clock)
	p.mustAdmit("m", p.clock)
	if !ledgerHolds(t, p.fallbackPath(), "m", p.clock) {
		t.Fatal("the record is not in the fallback")
	}
	runTool(t, "mount", "-o", "remount,rw", mount)
	p.mustRefuse(ErrReplay, "m", p.clock)
}
