//go:build !linux

package sqlitestore

import "syscall"

// setLock takes a lock that belongs to the process.
const setLock = syscall.F_SETLK
