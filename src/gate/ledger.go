//go:build linux

package gate

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The ledger file format: a 64-byte header, then 4096 slots of 64 bytes. All
// integers are big-endian. docs/design.md describes the whole mechanism.
const (
	ledgerMagic      = "SSHGATE-NONCE-LEDGER-1\x00\x00"
	ledgerHeaderSize = 64
	ledgerSlotSize   = 64
	ledgerSlotCount  = 4096
	ledgerFileSize   = ledgerHeaderSize + ledgerSlotCount*ledgerSlotSize

	ledgerDigestDomain = "sshgate-ledger-v1\x00"
	ledgerHeaderDomain = "sshgate-ledger-hdr-v1\x00"
	ledgerSlotDomain   = "sshgate-ledger-slot-v1\x00"
)

const (
	ledgerHomeName     = "nonces.ledger"
	ledgerFallbackRoot = "/tmp"

	// ledgerRecordSeconds is how long a record holds its slot: past the last
	// moment its signature is admissible (330 s), plus the clock allowance.
	ledgerRecordSeconds = 360
	// ledgerFloorAllowance is how far a signature's ts may be ahead of the
	// clock that admitted it, in seconds.
	ledgerFloorAllowance = int64(sigwire.MaxClockSkew / time.Second)
	// ledgerFloorSeconds is how long a floor refuses any admissible signature.
	ledgerFloorSeconds = ledgerFloorAllowance + int64(sigwire.MaxSigValidity/time.Second)

	ledgerLockWait    = 5 * time.Second
	ledgerLockPoll    = 5 * time.Millisecond
	ledgerRetries     = 3
	ledgerStaleTemp   = time.Hour
	ledgerOpenFlags   = unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	ledgerNoCOWFlag   = 0x00800000 // FS_NOCOW_FL, which x/sys/unix does not define
	ledgerPermissions = 0o600
)

var (
	errUseFallback  = errors.New("home ledger cannot take the record")
	errHomeAppeared = errors.New("home ledger appeared while the fallback was locked")
	errPathReplaced = errors.New("ledger file was replaced while it was being locked")
)

// Ledger admits each signed message once. The record lives in the home ledger,
// <GateDir>/nonces.ledger, or in <FallbackRoot>/.sshgate-ledger-<uid> while the
// home ledger cannot be written. NewLedger sets every field; tests replace them.
type Ledger struct {
	GateDir      string
	FallbackRoot string
	Now          func() time.Time
	BootTime     func() (time.Time, error)

	sys ledgerSyscalls
}

// ledgerSyscalls are the calls whose failures the ledger must survive.
type ledgerSyscalls struct {
	open      func(path string, flags int, perm uint32) (int, error)
	close     func(fd int) error
	fstat     func(fd int, stat *unix.Stat_t) error
	lstat     func(path string, stat *unix.Stat_t) error
	openat2   func(dirfd int, name string, how *unix.OpenHow) (int, error)
	openat    func(dirfd int, name string, flags int, perm uint32) (int, error)
	fdinfo    func(fd int) ([]byte, error)
	flock     func(fd int, how int) error
	pread     func(fd int, p []byte, offset int64) (int, error)
	pwrite    func(fd int, p []byte, offset int64) (int, error)
	fsync     func(fd int) error
	fdatasync func(fd int) error
	link      func(oldpath, newpath string) error
	setNoCOW  func(fd int) error
}

// NewLedger returns the production ledger for gateDir. The fallback root is
// fixed: it never follows TMPDIR.
func NewLedger(gateDir string) *Ledger {
	return &Ledger{
		GateDir:      gateDir,
		FallbackRoot: ledgerFallbackRoot,
		Now:          time.Now,
		BootTime:     bootTime,
		sys: ledgerSyscalls{
			open:      unix.Open,
			close:     unix.Close,
			fstat:     unix.Fstat,
			lstat:     unix.Lstat,
			openat2:   unix.Openat2,
			openat:    unix.Openat,
			fdinfo:    func(fd int) ([]byte, error) { return os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd)) },
			flock:     unix.Flock,
			pread:     unix.Pread,
			pwrite:    unix.Pwrite,
			fsync:     unix.Fsync,
			fdatasync: unix.Fdatasync,
			link:      unix.Link,
			setNoCOW:  setNoCOW,
		},
	}
}

func bootTime() (time.Time, error) {
	var uptime unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &uptime); err != nil {
		return time.Time{}, err
	}
	return time.Now().Add(-time.Duration(uptime.Nano())), nil
}

func setNoCOW(fd int) error {
	flags, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, flags|ledgerNoCOWFlag)
}

// Admit records a verified payload and returns nil exactly once per signed
// message. On any error nothing may run: ErrReplay, ErrLedgerFloor,
// ErrLedgerFull, ErrLedgerUnavailable, ErrExpired or ErrBadFormat.
func (l *Ledger) Admit(payload sigwire.SigPayload) error {
	signed, err := sigwire.SigningBytes(payload)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	digest := sha256.Sum256(append([]byte(ledgerDigestDomain), signed...))

	boot, err := l.BootTime()
	if err != nil {
		return fmt.Errorf("%w: boot time: %v", ErrLedgerUnavailable, err)
	}
	if payload.TS <= boot.Unix()+ledgerFloorAllowance {
		return fmt.Errorf("%w; wait until the host has been up 30 s, then resubmit", floorError("boot", boot.Unix()))
	}

	err = errHomeAppeared
	for try := 0; try <= ledgerRetries && errors.Is(err, errHomeAppeared); try++ {
		err = l.admitOnce(payload.TS, digest)
	}
	switch {
	case errors.Is(err, ErrReplay), errors.Is(err, ErrLedgerFloor), errors.Is(err, ErrLedgerFull):
		return err
	case err != nil:
		return fmt.Errorf("%w: %v", ErrLedgerUnavailable, err)
	}
	// A stall since verification must not carry the command past its expiry.
	if l.Now().Unix() >= payload.Exp {
		return ErrExpired
	}
	return nil
}

func floorError(kind string, floor int64) error {
	return fmt.Errorf("%w (%s) at %s", ErrLedgerFloor, kind, time.Unix(floor, 0).UTC().Format(time.RFC3339))
}

// admitOnce holds the home ledger's lock, when it can be locked, until the
// record is durable in either file.
func (l *Ledger) admitOnce(ts int64, digest [32]byte) error {
	home, err := l.openOrCreate(l.homePath(), nil)
	if err != nil {
		return err
	}
	defer home.close()
	if home.state == ledgerUsable {
		if err := l.admitHome(home, ts, digest); !errors.Is(err, errUseFallback) {
			return err
		}
	}
	return l.admitFallback(home, ts, digest)
}

// admitHome records in the locked home ledger. It returns errUseFallback, with
// home still locked, when home turns out damaged or refuses a write.
func (l *Ledger) admitHome(home *ledgerFile, ts int64, digest [32]byte) error {
	if err := home.load(); err != nil {
		return err
	}
	if home.state == ledgerDamaged || home.hasStuckFloor {
		return errUseFallback
	}
	fallback, err := l.checkBoth(home, ts, digest)
	defer fallback.close()
	if err != nil {
		return err
	}
	if err := home.record(digest); err != nil {
		if isUnwritable(err) {
			return errUseFallback
		}
		return err
	}
	if fallback.state != ledgerAbsent && fallback.state != ledgerNotOurs {
		return nil
	}
	// Without a fallback file of ours there was no lock shared with an admission
	// that could not lock home. It may have created the file and admitted this
	// message there since; one that comes later finds the record in home. The
	// loaded copy of home does not include that record.
	late, err := l.checkBoth(home, ts, digest)
	late.close()
	return err
}

// checkBoth opens and locks the fallback ledger beside a loaded home ledger,
// and refuses a message that either of them covers. A fallback file that is
// not ours is ignored, so another local user cannot block a healthy home.
func (l *Ledger) checkBoth(home *ledgerFile, ts int64, digest [32]byte) (*ledgerFile, error) {
	fallback, err := l.open(l.fallbackPath(), home)
	if err != nil {
		return nil, err
	}
	if err := fallback.load(); err != nil {
		return fallback, err
	}
	if fallback.state == ledgerDamaged || fallback.hasStuckFloor {
		if err := home.absorbFloor(fallback); err != nil {
			return fallback, err
		}
	}
	return fallback, refuseKnown(ts, digest, home, fallback)
}

// admitFallback records in the fallback ledger, which must be usable. home is
// absent, read-only, damaged, not ours, or usable but unwritable; in the last
// case admitHome has already loaded it under the lock still held.
func (l *Ledger) admitFallback(home *ledgerFile, ts int64, digest [32]byte) error {
	fallback, err := l.openOrCreate(l.fallbackPath(), home)
	if err != nil {
		return err
	}
	defer fallback.close()
	if home.state == ledgerAbsent {
		// A home ledger created before this point may already hold the message;
		// one created later is used only by admissions that check this file.
		if err := l.sys.lstat(home.path, &home.stat); err == nil {
			return errHomeAppeared
		} else if !isErrno(err, unix.ENOENT) {
			return err
		}
	}
	if err := fallback.load(); err != nil {
		return err
	}
	if fallback.state != ledgerUsable {
		return errors.New("fallback ledger is not usable")
	}
	if home.state == ledgerReadOnly {
		// home may be unlocked, so read it only now, under the fallback's lock.
		if err := home.load(); err != nil {
			return err
		}
	}
	if home.state == ledgerDamaged || home.state == ledgerNotOurs || home.hasStuckFloor {
		if err := fallback.absorbFloor(home); err != nil {
			return err
		}
	}
	if err := refuseKnown(ts, digest, home, fallback); err != nil {
		return err
	}
	if err := fallback.record(digest); err != nil {
		return fmt.Errorf("fallback ledger: %v", err)
	}
	return nil
}

func (l *Ledger) homePath() string {
	return filepath.Join(l.GateDir, ledgerHomeName)
}

func (l *Ledger) fallbackPath() string {
	return filepath.Join(l.FallbackRoot, fmt.Sprintf(".sshgate-ledger-%d", os.Geteuid()))
}

// EnsureHome creates the home ledger if it is absent, so that it is already
// allocated when the disk fills. It never creates the gate directory.
func (l *Ledger) EnsureHome() error {
	return l.ensure(l.homePath())
}

// ensure creates a complete, empty ledger at path unless something is already
// there. It never replaces an existing file.
func (l *Ledger) ensure(path string) error {
	var stat unix.Stat_t
	if err := l.statUnopened(path, &stat); isErrno(err, unix.EXDEV) {
		return nil
	} else if !isErrno(err, unix.ENOENT) {
		return err
	}
	l.removeTemps(path, func(temp *unix.Stat_t) bool {
		return l.Now().Sub(time.Unix(temp.Mtim.Unix())) > ledgerStaleTemp
	})
	temp := ledgerTempPrefix(path) + rand.Text() + ".tmp"
	fd, err := l.sys.open(temp, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|ledgerOpenFlags, ledgerPermissions)
	if err != nil {
		return err
	}
	defer l.sys.close(fd)
	// A fallback that could not be examined would refuse every later command.
	if err = l.statUnopened(temp, &stat); err == nil {
		err = l.publish(fd, temp, path)
	}
	_ = unix.Unlink(temp)
	if isErrno(err, unix.EEXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	// A link lost to a power cut is an empty ledger, which the boot floor covers.
	if dir, err := l.sys.open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
		_ = l.sys.fsync(dir)
		_ = l.sys.close(dir)
	}
	return nil
}

func (l *Ledger) publish(fd int, temp, path string) error {
	// Copy-on-write filesystems need space for an overwrite; this must be set
	// while the file is empty. Real zeros, not fallocate, for the same reason.
	_ = l.sys.setNoCOW(fd)
	header := ledgerHeader{}.encode()
	if err := l.write(fd, append(header[:], make([]byte, ledgerFileSize-ledgerHeaderSize)...), 0); err != nil {
		return err
	}
	if err := l.sys.fsync(fd); err != nil {
		return err
	}
	// Until the temp name is gone the file has two links, which open calls
	// damaged. Holding its lock makes an opener wait that moment out.
	_ = l.sys.flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	err := l.sys.link(temp, path)
	if err != nil && !isErrno(err, unix.EEXIST) {
		err = unix.Renameat2(unix.AT_FDCWD, temp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	}
	return err
}

func ledgerTempPrefix(path string) string {
	return filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".")
}

// tempNames lists the temp names of path. It asks nothing about them: another
// user can mount a filesystem that never answers at such a name in /tmp.
func tempNames(path string) []string {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(-1)
	var temps []string
	for _, name := range names {
		temp := filepath.Join(filepath.Dir(path), name)
		if strings.HasPrefix(temp, ledgerTempPrefix(path)) && strings.HasSuffix(temp, ".tmp") {
			temps = append(temps, temp)
		}
	}
	return temps
}

// removeTemps removes the temp names of path whose creator isDead reports.
func (l *Ledger) removeTemps(path string, isDead func(temp *unix.Stat_t) bool) {
	for _, name := range tempNames(path) {
		var temp unix.Stat_t
		if l.statUnopened(name, &temp) == nil && isDead(&temp) {
			_ = unix.Unlink(name)
		}
	}
}

// LedgerStatus is the ledger part of the SSHGATE_KEYSET_STATUS answer.
type LedgerStatus struct {
	Home        string `json:"home"`     // ok, absent, read-only, unlockable, damaged, not-ours or corrupt
	Fallback    string `json:"fallback"` // none, ok, damaged or not-ours
	LiveRecords int    `json:"live_records"`
	// Floor is the latest floor that still refuses signatures, or nil.
	Floor *int64 `json:"floor"`
}

const (
	ledgerFoundDamaged = "damaged"
	ledgerFoundCorrupt = "corrupt"
)

// Status reports what the next admission would find. It changes nothing: it
// creates, repairs and removes no file, and waits for no lock.
func (l *Ledger) Status() LedgerStatus {
	home, homeFound := l.inspect(l.homePath(), nil)
	fallback, fallbackFound := l.inspect(l.fallbackPath(), home)
	switch fallbackFound {
	case "absent":
		fallbackFound = "none"
	case "ok", "not-ours":
	default: // sound or not, it cannot take a record as it is
		fallbackFound = ledgerFoundDamaged
	}
	status := LedgerStatus{Home: homeFound, Fallback: fallbackFound}

	now := l.Now().Unix()
	for _, file := range []*ledgerFile{home, fallback} {
		for i := range len(file.slots) / ledgerSlotSize {
			if isLiveSlot(file.slot(i), now) {
				status.LiveRecords++
			}
		}
	}

	var floor int64
	if boot, err := l.BootTime(); err == nil {
		floor = boot.Unix()
	}
	// As in an admission, a file that cannot keep its own floor lends it to the
	// other one, which may already hold it.
	if home.state == ledgerDamaged || home.state == ledgerNotOurs || home.hasStuckFloor {
		floor = max(floor, fallback.headerWithFloorOf(home).floor)
	} else {
		floor = max(floor, home.header.floor)
	}
	if fallback.state == ledgerDamaged || fallback.hasStuckFloor {
		floor = max(floor, home.headerWithFloorOf(fallback).floor)
	} else {
		floor = max(floor, fallback.header.floor)
	}
	if now < floor+ledgerFloorSeconds {
		status.Floor = &floor
	}
	return status
}

// inspect examines path for Status and closes it. It holds no lock, so it can
// meet a write in progress: a bad finding counts only if it lasts.
func (l *Ledger) inspect(path string, home *ledgerFile) (*ledgerFile, string) {
	for try := 0; ; try++ {
		file := &ledgerFile{ledger: l, path: path, fd: -1}
		found := file.examine(home)
		file.close()
		if try == ledgerRetries || found != ledgerFoundDamaged && found != ledgerFoundCorrupt {
			return file, found
		}
		time.Sleep(ledgerLockPoll)
	}
}

// examine is openAndLock and load without their waits and repairs. It leaves
// the header that a repair would write.
func (f *ledgerFile) examine(home *ledgerFile) string {
	sys := &f.ledger.sys
	writable, err := f.openUnlocked(home)
	f.changed = f.stat.Ctim
	switch {
	case err != nil:
		f.state = ledgerDamaged
		return ledgerFoundDamaged
	case f.state == ledgerAbsent:
		return "absent"
	case f.state == ledgerNotOurs:
		return "not-ours"
	case f.state == ledgerDamaged:
		return ledgerFoundDamaged
	}

	// Only ask whether the file can be locked. Holding the lock while reading
	// would let a stream of probes keep admissions out.
	lockErr := sys.flock(f.fd, unix.LOCK_SH|unix.LOCK_NB)
	if lockErr == nil {
		_ = sys.flock(f.fd, unix.LOCK_UN)
	}
	isLockable := lockErr == nil || isErrno(lockErr, unix.EWOULDBLOCK)
	if !writable || !isLockable {
		f.state = ledgerReadOnly
	}

	image := make([]byte, ledgerFileSize)
	isSound := f.stat.Mode&0o7777 == ledgerPermissions && f.stat.Size == ledgerFileSize &&
		(f.stat.Nlink == 1 || f.stat.Nlink == 2 && f.hasTempName())
	if isSound {
		n, err := sys.pread(f.fd, image, 0)
		isSound = err == nil && n == len(image)
	}
	now := f.ledger.Now().Unix()
	if !isSound || !f.decode(image) {
		f.header, f.slots = ledgerHeader{}, nil
		if isSound && f.state == ledgerUsable {
			f.header.floor = now // the next admission rebuilds the file
			return ledgerFoundCorrupt
		}
		f.state = ledgerDamaged
		return ledgerFoundDamaged
	}
	if f.header.floor > now {
		f.header.floor = now
		f.hasStuckFloor = f.state == ledgerReadOnly
	}
	switch {
	case !writable:
		return "read-only"
	case !isLockable:
		return "unlockable"
	}
	return "ok"
}

// hasTempName reports whether the file still has its creator's temp name, which
// the creator or the next admission removes.
func (f *ledgerFile) hasTempName() bool {
	return slices.ContainsFunc(tempNames(f.path), func(temp string) bool {
		var stat unix.Stat_t
		return f.ledger.statUnopened(temp, &stat) == nil && sameInode(&stat, &f.stat)
	})
}

type ledgerState int

const (
	ledgerAbsent   ledgerState = iota
	ledgerUsable               // ours, sound and locked
	ledgerReadOnly             // ours and sound, but unwritable or unlocked: read it, never write it
	ledgerDamaged              // ours but unusable: its ctime is a floor
	ledgerNotOurs              // cannot hold our records
)

// ledgerFile is one ledger path as this admission found it. header and slots
// stay zero unless load has read a sound file.
type ledgerFile struct {
	ledger *Ledger
	path   string
	fd     int
	state  ledgerState
	stat   unix.Stat_t
	// changed is the ctime after a refused write, which may itself have moved it.
	changed unix.Timespec
	// hasStuckFloor means the stored floor is ahead of now and cannot be lowered
	// in this file.
	hasStuckFloor bool
	header        ledgerHeader
	slots         []byte
}

func (f *ledgerFile) close() {
	if f != nil && f.fd >= 0 {
		_ = f.ledger.sys.close(f.fd)
	}
}

// openOrCreate is open, after creating an absent file. If that fails the file
// is reported absent.
func (l *Ledger) openOrCreate(path string, home *ledgerFile) (*ledgerFile, error) {
	file, err := l.open(path, home)
	if err != nil {
		return nil, err
	}
	if file.state == ledgerAbsent && l.ensure(path) == nil {
		return l.open(path, home)
	}
	return file, nil
}

// open opens, locks and classifies the file at path. home is the home ledger
// when path is the fallback's. An error means only that this admission failed.
func (l *Ledger) open(path string, home *ledgerFile) (*ledgerFile, error) {
	for try := 0; ; try++ {
		file := &ledgerFile{ledger: l, path: path, fd: -1}
		err := file.openAndLock(home)
		if err == nil {
			file.changed = file.stat.Ctim
			return file, nil
		}
		file.close()
		if !errors.Is(err, errPathReplaced) || try == ledgerRetries {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
}

// openUnlocked opens the file and gives it the state that needs no lock to
// decide. A usable file has yet to be locked and checked.
func (f *ledgerFile) openUnlocked(home *ledgerFile) (writable bool, err error) {
	sys := &f.ledger.sys
	writable = true
	isFallback := home != nil
	var found unix.Stat_t
	if isFallback {
		err := f.ledger.statUnopened(f.path, &found)
		if isErrno(err, unix.ENOENT) {
			return writable, nil
		}
		// A file that this user cannot reach holds no records of this user.
		if isErrno(err, unix.EXDEV, unix.EACCES, unix.EPERM, unix.ENOTDIR) || err == nil && !isOurs(&found, isFallback) {
			f.state = ledgerNotOurs
			return writable, nil
		}
		if err != nil {
			return writable, err
		}
	}
	fd, err := sys.open(f.path, unix.O_RDWR|ledgerOpenFlags, 0)
	if isErrno(err, unix.EROFS, unix.EPERM, unix.EACCES) {
		writable = false
		fd, err = sys.open(f.path, unix.O_RDONLY|ledgerOpenFlags, 0)
	}
	switch {
	case err == nil:
		f.fd = fd
		err = sys.fstat(fd, &f.stat)
	case isErrno(err, unix.ELOOP, unix.EISDIR, unix.ENXIO, unix.EROFS, unix.EPERM, unix.EACCES):
		err = sys.lstat(f.path, &f.stat)
	}
	if isErrno(err, unix.ENOENT) {
		return writable, nil
	}
	if err != nil {
		return writable, err
	}
	if isFallback && !sameInode(&f.stat, &found) {
		return writable, errPathReplaced
	}
	// Decide these before waiting for a lock: another user may hold the lock of
	// a file that is not ours, and we hold home's own.
	if !isOurs(&f.stat, isFallback) {
		f.state = ledgerNotOurs
		return writable, nil
	}
	if f.fd < 0 || isFallback && sameInode(&f.stat, &home.stat) {
		f.state = ledgerDamaged
		return writable, nil
	}
	f.state = ledgerUsable
	return writable, nil
}

// isOurs reports whether the gate may have made this file. Another user can
// move a file of this user to the fallback path, but can open, and so lock,
// only one that is not private, and the gate never creates such a fallback.
func isOurs(stat *unix.Stat_t, isFallback bool) bool {
	isPrivate := stat.Mode&0o7777 == ledgerPermissions
	return stat.Mode&unix.S_IFMT == unix.S_IFREG && stat.Uid == uint32(os.Geteuid()) && (isPrivate || !isFallback)
}

// statUnopened examines the file at path without opening it. Its owner can make
// an open fail, with a lease or by running it, and a filesystem mounted on it
// can answer as it likes or never. Such a mount is EXDEV, decided before that
// filesystem is asked anything; an O_PATH descriptor asks it nothing either.
func (l *Ledger) statUnopened(path string, stat *unix.Stat_t) error {
	dir, err := l.sys.open(filepath.Dir(path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer l.sys.close(dir)
	const flags = unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
	name := filepath.Base(path)
	fd, err := l.sys.openat2(dir, name, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_XDEV})
	hasOpenat2 := !isErrno(err, unix.ENOSYS, unix.EPERM, unix.EACCES)
	if !hasOpenat2 {
		// Linux before 5.6, or a container profile that refuses the call. A file
		// that is really out of reach fails here again.
		fd, err = l.sys.openat(dir, name, flags, 0)
	}
	if err != nil {
		return err
	}
	defer l.sys.close(fd)
	if !hasOpenat2 {
		// Only this account can mount anything in the gate directory, so there an
		// unknown mount is no reason to refuse.
		isHome := filepath.Dir(path) == filepath.Dir(l.homePath())
		if err := l.checkSameMount(dir, fd); isErrno(err, unix.EXDEV) || err != nil && !isHome {
			return err
		}
	}
	return l.sys.fstat(fd, stat)
}

// checkSameMount returns EXDEV if fd is on another mount than dir. A descriptor
// keeps the mount it was opened on, so one that comes or goes meanwhile is not
// missed, and the answer is the kernel's, not the mounted filesystem's. If it is
// not known, ignoring the file could forget a record and asking it could hang,
// so that error refuses the command.
func (l *Ledger) checkSameMount(dir, fd int) error {
	dirMount, err := l.mountID(dir)
	if err != nil {
		return err
	}
	fileMount, err := l.mountID(fd)
	if err != nil {
		return err
	}
	if dirMount != fileMount {
		return unix.EXDEV
	}
	return nil
}

// mountID reads the mnt_id line of fd's fdinfo. Its error hides the errno: an
// ENOENT from /proc must not pass for an absent file.
func (l *Ledger) mountID(fd int) (int, error) {
	info, err := l.sys.fdinfo(fd)
	if err != nil {
		return 0, fmt.Errorf("mount check: %v", err)
	}
	for line := range strings.Lines(string(info)) {
		if value, ok := strings.CutPrefix(line, "mnt_id:"); ok && strings.HasSuffix(line, "\n") {
			id, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil {
				return 0, fmt.Errorf("mount check: %v", err)
			}
			return id, nil
		}
	}
	return 0, errors.New("mount check: no mnt_id")
}

func (f *ledgerFile) openAndLock(home *ledgerFile) error {
	sys := &f.ledger.sys
	writable, err := f.openUnlocked(home)
	if err != nil || f.state != ledgerUsable {
		return err
	}
	// NFS returns ENOLCK without a lock manager, and EBADF for an exclusive lock
	// on a file opened read-only.
	if err := f.ledger.lock(f.fd); isErrno(err, unix.ENOLCK) || !writable && isErrno(err, unix.EBADF) {
		writable = false
	} else if err != nil {
		return err
	}
	if !writable {
		f.state = ledgerReadOnly
	}
	// Earlier lock holders may have written, or the file may have been replaced.
	var current unix.Stat_t
	if err := sys.fstat(f.fd, &f.stat); err != nil {
		return err
	}
	if err := sys.lstat(f.path, &current); err != nil && !isErrno(err, unix.ENOENT) {
		return err
	}
	if !sameInode(&f.stat, &current) {
		return errPathReplaced
	}
	if f.stat.Nlink == 2 {
		// A creator holds the lock from link to unlink, so this one was killed
		// between them, and its temp name is the second link. Where locks do not
		// work it may be alive, but then it only finds the name already gone.
		f.ledger.removeTemps(f.path, func(temp *unix.Stat_t) bool { return sameInode(temp, &f.stat) })
		if err := sys.fstat(f.fd, &f.stat); err != nil {
			return err
		}
	}
	if f.stat.Mode&0o7777 != ledgerPermissions || f.stat.Nlink != 1 || f.stat.Size != ledgerFileSize {
		f.state = ledgerDamaged
	}
	return nil
}

func sameInode(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino
}

func (l *Ledger) lock(fd int) error {
	start := l.Now()
	for {
		err := l.sys.flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if !isErrno(err, unix.EWOULDBLOCK) {
			return err
		}
		if l.Now().Sub(start) > ledgerLockWait {
			return errors.New("lock not released in time")
		}
		time.Sleep(ledgerLockPoll)
	}
}

// load reads a usable or read-only file. A corrupt one is rebuilt in place, or
// becomes damaged if it cannot be; so does an unreadable one, which a rebuild
// might not make readable. Other states are left alone.
func (f *ledgerFile) load() error {
	if f.state != ledgerUsable && f.state != ledgerReadOnly {
		return nil
	}
	image := make([]byte, ledgerFileSize)
	n, err := f.ledger.sys.pread(f.fd, image, 0)
	if isErrno(err, unix.EINTR, unix.ENOMEM) {
		return err // says nothing about the file
	}
	isReadable := err == nil && n == len(image)
	if !isReadable || !f.decode(image) {
		canRebuild := isReadable && f.state == ledgerUsable
		if !canRebuild || f.rebuild() != nil {
			f.state, f.header, f.slots = ledgerDamaged, ledgerHeader{}, nil
			var after unix.Stat_t
			if err := f.ledger.sys.fstat(f.fd, &after); err != nil {
				return err
			}
			f.changed = after.Ctim
			if !canRebuild {
				// An unlocked file may have gained records since it was opened.
				f.stat = after
			}
			return nil
		}
	}
	// Only a backward clock step puts a floor ahead of now. Left there it would
	// refuse for as long as the step.
	if now := f.ledger.Now().Unix(); f.header.floor > now {
		f.header.floor = now
		if f.state == ledgerReadOnly {
			f.hasStuckFloor = true
		} else if isUnwritable(f.writeHeader()) {
			f.hasStuckFloor = true
			var after unix.Stat_t
			if err := f.ledger.sys.fstat(f.fd, &after); err != nil {
				return err
			}
			f.changed = after.Ctim
		}
	}
	return nil
}

func (f *ledgerFile) decode(image []byte) bool {
	var ok bool
	if f.header, ok = decodeLedgerHeader(image[:ledgerHeaderSize]); !ok {
		return false
	}
	f.slots = image[ledgerHeaderSize:]
	for i := range ledgerSlotCount {
		slot := f.slot(i)
		if !isEmptySlot(slot) && !bytes.Equal(slot[56:], slotChecksum(i, slot)) {
			return false
		}
	}
	return true
}

// rebuild empties a corrupt file. The floor that covers its records must be
// durable before the first of them is erased.
func (f *ledgerFile) rebuild() error {
	f.header = ledgerHeader{floor: f.ledger.Now().Unix()}
	if err := f.writeHeader(); err != nil {
		return err
	}
	f.slots = make([]byte, ledgerFileSize-ledgerHeaderSize)
	if err := f.ledger.write(f.fd, f.slots, ledgerHeaderSize); err != nil {
		return err
	}
	return f.ledger.sys.fsync(f.fd)
}

// absorbFloor stores in f's header the floor of a file that cannot keep it: the
// ctime of a damaged file, which covers its records, or a stuck floor. It does
// so once per state of that file.
func (f *ledgerFile) absorbFloor(other *ledgerFile) error {
	header := f.headerWithFloorOf(other)
	other.header.floor = 0
	if header == f.header {
		return nil
	}
	f.header = header
	return f.writeHeader()
}

func (f *ledgerFile) headerWithFloorOf(other *ledgerFile) ledgerHeader {
	header := f.header
	ctime := other.stat.Ctim
	if header.damagedInode != other.stat.Ino || header.damagedCtime != other.stamp(ctime) {
		floor := other.header.floor
		if !other.hasStuckFloor {
			// Round up: the kernel's file clock may lag the one that dated the records.
			floor = int64(ctime.Sec)
			if ctime.Nsec > 0 {
				floor++
			}
			floor = min(floor, f.ledger.Now().Unix())
		}
		header.floor = max(header.floor, floor)
	}
	// Our own refused write may have moved the ctime. Counting that as a new
	// state would raise the floor on every admission, and so refuse for ever.
	header.damagedInode, header.damagedCtime = other.stat.Ino, other.stamp(other.changed)
	return header
}

// stamp encodes ctime for the header that absorbs this file's floor. A stuck
// floor is stored as the complement, so that it never passes for the floor of
// the same file once its records can no longer be read.
func (f *ledgerFile) stamp(ctime unix.Timespec) int64 {
	if f.hasStuckFloor {
		return ^ctime.Nano()
	}
	return ctime.Nano()
}

// refuseKnown refuses a message that a floor or a record in files covers. An
// expired record counts: it still proves the message was admitted.
func refuseKnown(ts int64, digest [32]byte, files ...*ledgerFile) error {
	var floor int64
	for _, file := range files {
		floor = max(floor, file.header.floor)
	}
	if floor != 0 && ts <= floor+ledgerFloorAllowance {
		return floorError("ledger", floor)
	}
	for _, file := range files {
		for i := range len(file.slots) / ledgerSlotSize {
			if [32]byte(file.slot(i)) == digest {
				return ErrReplay
			}
		}
	}
	return nil
}

// record makes the digest durable in the first free slot.
func (f *ledgerFile) record(digest [32]byte) error {
	now := f.ledger.Now().Unix()
	for i := range ledgerSlotCount {
		if isLiveSlot(f.slot(i), now) {
			continue
		}
		record := encodeLedgerSlot(i, digest, now)
		if err := f.ledger.write(f.fd, record[:], int64(ledgerHeaderSize+i*ledgerSlotSize)); err != nil {
			return err
		}
		return f.ledger.sys.fdatasync(f.fd)
	}
	return ErrLedgerFull
}

func (f *ledgerFile) slot(i int) []byte {
	return f.slots[i*ledgerSlotSize:][:ledgerSlotSize]
}

func (f *ledgerFile) writeHeader() error {
	header := f.header.encode()
	if err := f.ledger.write(f.fd, header[:], 0); err != nil {
		return err
	}
	return f.ledger.sys.fsync(f.fd)
}

func (l *Ledger) write(fd int, p []byte, offset int64) error {
	n, err := l.sys.pwrite(fd, p, offset)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return err
}

// ledgerHeader is the mutable part of a file's header. damagedInode and
// damagedCtime name the state of the other file whose floor was stored last, as
// ledgerFile.stamp encodes it.
type ledgerHeader struct {
	floor        int64
	damagedInode uint64
	damagedCtime int64
}

func (h ledgerHeader) encode() (out [ledgerHeaderSize]byte) {
	copy(out[:], ledgerMagic)
	binary.BigEndian.PutUint32(out[24:], ledgerSlotCount)
	binary.BigEndian.PutUint32(out[28:], ledgerSlotSize)
	binary.BigEndian.PutUint64(out[32:], uint64(h.floor))
	binary.BigEndian.PutUint64(out[40:], h.damagedInode)
	binary.BigEndian.PutUint64(out[48:], uint64(h.damagedCtime))
	copy(out[56:], ledgerChecksum([]byte(ledgerHeaderDomain), out[:56]))
	return out
}

func decodeLedgerHeader(raw []byte) (ledgerHeader, bool) {
	header := ledgerHeader{
		floor:        int64(binary.BigEndian.Uint64(raw[32:])),
		damagedInode: binary.BigEndian.Uint64(raw[40:]),
		damagedCtime: int64(binary.BigEndian.Uint64(raw[48:])),
	}
	// The encoding is canonical, so this checks magic, geometry and checksum.
	if header.encode() != [ledgerHeaderSize]byte(raw) {
		return ledgerHeader{}, false
	}
	return header, true
}

func encodeLedgerSlot(index int, digest [32]byte, admittedAt int64) (out [ledgerSlotSize]byte) {
	copy(out[:], digest[:])
	binary.BigEndian.PutUint64(out[32:], uint64(admittedAt))
	copy(out[56:], slotChecksum(index, out[:]))
	return out
}

func slotChecksum(index int, slot []byte) []byte {
	return ledgerChecksum(binary.BigEndian.AppendUint32([]byte(ledgerSlotDomain), uint32(index)), slot[:56])
}

func ledgerChecksum(domain, body []byte) []byte {
	sum := sha256.Sum256(append(domain, body...))
	return sum[:8]
}

func isEmptySlot(slot []byte) bool {
	return [ledgerSlotSize]byte(slot) == [ledgerSlotSize]byte{}
}

func isLiveSlot(slot []byte, now int64) bool {
	age := now - int64(binary.BigEndian.Uint64(slot[32:]))
	return !isEmptySlot(slot) && -ledgerRecordSeconds < age && age < ledgerRecordSeconds
}

// isUnwritable reports whether a filesystem refused a write for good, as
// opposed to failing it.
func isUnwritable(err error) bool {
	return isErrno(err, unix.EROFS, unix.ENOSPC, unix.EDQUOT, unix.EPERM)
}

func isErrno(err error, wanted ...unix.Errno) bool {
	var errno unix.Errno
	return errors.As(err, &errno) && slices.Contains(wanted, errno)
}
