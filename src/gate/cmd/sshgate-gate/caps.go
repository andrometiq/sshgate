package main

import "bytes"

// capsMarker says that this binary reads a gate.pub that holds a key set. A
// gate whose gate.pub is a key set installs only binaries that carry it, so
// every later gate must keep these exact bytes and put any new capability in a
// marker of its own.
var capsMarker = "SSHGATE_GATE_CAPS{keyset1}"

// leaseMarker says that this binary checks read leases. A gate whose server
// demands them installs only binaries that carry it.
var leaseMarker = "SSHGATE_GATE_CAPS{lease1}"

// checksLeases reports whether the gate binary body carries leaseMarker.
func checksLeases(body []byte) bool {
	return bytes.Contains(body, []byte(leaseMarker))
}

// readsKeyset reports whether the gate binary body carries the marker. It looks
// for the whole marker, anywhere. A search for the prefix alone would put a
// second copy of the prefix in this binary, which package gatever has to avoid.
func readsKeyset(body []byte) bool {
	return bytes.Contains(body, []byte(capsMarker))
}
