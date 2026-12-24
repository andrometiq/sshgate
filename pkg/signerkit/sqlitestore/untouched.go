package sqlitestore

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// errUntouchedAgain means that a service started meanwhile, so that what was
// read may not be true.
var errUntouchedAgain = errors.New("the database came into use while it was read")

// readUntouched runs read in one transaction on the database at path. Unlike
// any other way to open it, this one makes no file and changes no content: root
// may use it, and a -wal or -shm file that belongs to root would shut the
// service out of its own database. As root, SQLite sets the owner of these two
// files to that of the database, which is the service.
//
// SQLite makes those two files whenever they are missing, also for a reader. So
// this holds a shared lock on the database from before it looks for them: the
// service deletes them only under an exclusive lock.
//   - They are there: read them too, with the -shm file opened read-only.
//   - There is no -wal file: then the database file holds everything, and it is
//     read as an unchanging file. A service that starts meanwhile writes into a
//     new -wal file, which can't go away again under the lock. If there is one
//     afterwards, the read is repeated.
func readUntouched(ctx context.Context, path string, read func(*DB, *sql.Tx) error) error {
	if strings.ContainsAny(path, "%?#\x00") {
		return errors.New("open sqlite: path contains a reserved URI delimiter")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if _, err := regularFile(path); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	// Closing any descriptor of a file drops the locks of SQLite on it, so this
	// one closes last.
	defer file.Close()
	if err := lockShared(ctx, file); err != nil {
		return fmt.Errorf("lock %s: %w", path, err)
	}
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if now, err := regularFile(path); err != nil {
		return err
	} else if !os.SameFile(opened, now) {
		return fmt.Errorf("%s was replaced while it was opened", path)
	}
	for range 3 {
		if err = readLocked(ctx, path, read); !errors.Is(err, errUntouchedAgain) {
			return err
		}
	}
	return err
}

func readLocked(ctx context.Context, path string, read func(*DB, *sql.Tx) error) error {
	// A journal is a change that was cut off. SQLite would undo it first.
	if there, err := isThere(path + "-journal"); err != nil {
		return err
	} else if there {
		return fmt.Errorf("%s-journal exists: the database has an unfinished change; start the service once", path)
	}
	inUse, err := isThere(path + "-wal")
	if err != nil {
		return err
	}
	dsn := "file:" + path + "?mode=ro&_pragma=busy_timeout(5000)"
	if inUse {
		if there, err := isThere(path + "-shm"); err != nil {
			return err
		} else if !there {
			return fmt.Errorf("%[1]s-wal exists without %[1]s-shm; start the service once", path)
		}
		dsn += "&readonly_shm=1"
	} else {
		dsn += "&immutable=1"
	}
	err = readTransaction(ctx, dsn, read)
	if !inUse {
		if there, statErr := isThere(path + "-wal"); there || statErr != nil {
			return cmp.Or(statErr, errUntouchedAgain)
		}
	}
	return err
}

func readTransaction(ctx context.Context, dsn string, read func(*DB, *sql.Tx) error) error {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return read(&DB{db: db}, tx)
}

// isThere reports whether path exists. Anything but a regular file is an error.
func isThere(path string) (bool, error) {
	_, err := regularFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func regularFile(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	return info, err
}

// lockShared takes the lock that every SQLite reader holds on a database file
// (https://www.sqlite.org/fileformat2.html#the_lock_byte_page). SQLite deletes
// the -wal file, and writes to a database that has none, only under a write
// lock on the same bytes.
func lockShared(ctx context.Context, file *os.File) error {
	const pendingByte = 0x40000000
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		lock := syscall.Flock_t{Type: syscall.F_RDLCK, Start: pendingByte + 2, Len: 510}
		err := syscall.FcntlFlock(file.Fd(), setLock, &lock)
		if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EACCES) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.New("the database is locked")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
