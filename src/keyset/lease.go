package keyset

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// LoadLease reads lease.pub: 1..4 lines of 64 lowercase hex, each a public key
// whose leases let a read run. The file is checked as Load checks gate.pub.
// Only a path with nothing at it, not even a dangling link, gives no keys and
// no error.
func LoadLease(path string) ([]ed25519.PublicKey, error) {
	data, err := readKeyFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > MaxKeys {
		return nil, fmt.Errorf("%w: more than %d lease keys", ErrBadFormat, MaxKeys)
	}
	keys := make([]ed25519.PublicKey, len(lines))
	for i, line := range lines {
		pub, err := hex.DecodeString(line)
		if err != nil || len(pub) != ed25519.PublicKeySize || hex.EncodeToString(pub) != line || isLowOrder(pub) {
			return nil, fmt.Errorf("%w: line %d is not a lease key", ErrBadFormat, i+1)
		}
		keys[i] = pub
	}
	return keys, nil
}
