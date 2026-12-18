package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	provisionLockName    = ".sshgate-provision.lock"
	provisionBusyMessage = "provisioning in progress or incomplete"
)

// provisionLockPathFn resolves the fixed account-wide provisioning ownership
// marker path (~/.sshgate-provision.lock). It defaults to homeDirFn() so
// tests can redirect it via withHomeDir or this seam without using the
// environment.
var provisionLockPathFn = defaultProvisionLockPath

func defaultProvisionLockPath() (string, error) {
	home, err := homeDirFn()
	if err != nil {
		return "", err
	}
	if home == "" {
		return "", errors.New("empty home directory")
	}
	return filepath.Join(home, provisionLockName), nil
}

// provisioningBusy reports whether the account-wide provisioning lock marker
// exists or cannot be unambiguously confirmed absent. Any entry (directory,
// regular file, symlink) or any lstat error other than fs.ErrNotExist fails
// closed so a concurrent recovery attempt cannot adopt a provisional install
// that may still roll back.
func provisioningBusy() bool {
	path, err := provisionLockPathFn()
	if err != nil || path == "" {
		return true
	}
	_, err = os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return true
}

// runVersionProbe handles the unsigned SSHGATE_VERSION probe. While a
// provisioning or rotation transaction holds ~/.sshgate-provision.lock (or its
// absence cannot be confirmed), it returns exit 75 with empty stdout and a
// bounded stderr diagnostic. When absent, the successful reply is unchanged.
func runVersionProbe() int {
	if provisioningBusy() {
		logf(provisionBusyMessage)
		return exitTempFail
	}
	fmt.Println(runningGateVersion())
	return exitOK
}
