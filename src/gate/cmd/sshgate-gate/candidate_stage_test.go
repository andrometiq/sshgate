//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/karthikeyan5/sshgate/internal/gatecandidate"
)

// stageNativeGateBinary resolves the native production sshgate-gate binary at
// outPath according to GATE_TEST_MODE:
//   - candidate: verifies and stages the exact candidate bytes without building.
//   - source (default): builds `./src/gate/cmd/sshgate-gate` with CGO_ENABLED=0.
func stageNativeGateBinary(t *testing.T, outPath string) gatecandidate.Staged {
	t.Helper()
	cfg, err := gatecandidate.ConfigFromEnv()
	if err != nil {
		t.Fatalf("SETUP: gatecandidate.ConfigFromEnv: %v", err)
	}
	staged, err := gatecandidate.ResolveOrBuild(cfg, outPath, func(dst string) error {
		src, err := cachedGateTool("sshgate-gate", func(cacheDst string) error {
			build := exec.Command("go", "build", "-trimpath", "-o", cacheDst, ".")
			build.Env = append(os.Environ(), "CGO_ENABLED=0")
			if out, err := build.CombinedOutput(); err != nil {
				return fmt.Errorf("build native gate: %v\n%s", err, out)
			}
			return nil
		})
		if err != nil {
			return err
		}
		return copyGateToolFile(src, dst)
	})
	if err != nil {
		t.Fatalf("SETUP: stageNativeGateBinary: %v", err)
	}
	return staged
}
