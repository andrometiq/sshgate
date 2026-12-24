package serverlist

import "time"

// Report is what a client said about the gate of a listed server: the ids of the
// signing keys that it accepts. Nobody signed it, and it came through a client.
// So it is a hint for a person who is about to destroy an old signing key. No
// rule of this package reads it: it never allows or refuses a signature.
type Report struct {
	Account, Fingerprint string
	KeyIDs               []string
	By                   string // the client
	At                   time.Time
}
