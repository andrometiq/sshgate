package sqlitestore

// setLock is F_OFD_SETLK, which package syscall lacks: the lock belongs to the
// open file, so SQLite in the same process can't drop it.
const setLock = 37
