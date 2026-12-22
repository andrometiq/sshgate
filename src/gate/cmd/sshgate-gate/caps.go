package main

import "bytes"

// capsMarker says that this binary reads a gate.pub that holds a key set. A
// gate whose gate.pub is a key set installs only binaries that carry it, so
// every later gate must keep these exact bytes and put any new capability in a
// marker of its own.
var capsMarker = "SSHGATE_GATE_CAPS{keyset1}"

// readsKeyset reports whether the gate binary body carries the marker. It looks
// for the whole marker, anywhere. A search for the prefix alone would put a
// second copy of the prefix in this binary, which package gatever has to avoid.
func readsKeyset(body []byte) bool {
	return bytes.Contains(body, []byte(capsMarker))
}
