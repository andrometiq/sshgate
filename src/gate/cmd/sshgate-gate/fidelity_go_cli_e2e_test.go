//go:build linux && jail_e2e

package main

import (
	"debug/buildinfo"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// TestFidelityGoCLI exercises the substantive Go-CLI compatibility workloads
// at native ABI and forced ABI 1 (especially below Landlock ABI 6):
//   - docker: 50 MiB container log fixture + `docker stats --no-stream -a --format json`
//   - kubectl: disposable local HTTPS API server on the ordinary route under both
//     network-denied (must fail cleanly with 0 hits) and network-allowed (must
//     return the exact PodList nonce matching unjailed control).
func TestFidelityGoCLI(t *testing.T) {
	f := setupDaemonFidelityFixture(t, true)

	prevRedact := redactRules
	redactRules = []redact.Rule{}
	t.Cleanup(func() { redactRules = prevRedact })

	logBinaryMeta := func(t *testing.T, name, binPath string) {
		t.Helper()
		ver := "unknown"
		if bi, err := buildinfo.ReadFile(binPath); err == nil {
			ver = bi.GoVersion
		}
		t.Logf("GO-CLI-META client=%s path=%s go_version=%s", name, binPath, ver)
	}
	if p, err := exec.LookPath("docker"); err == nil {
		logBinaryMeta(t, "docker", p)
		if out, err := exec.Command(p, "--version").CombinedOutput(); err == nil {
			t.Logf("GO-CLI-VERSION docker=%s", strings.TrimSpace(string(out)))
		}
	}

	for _, abi := range []string{"native", "abi1"} {
		t.Run(abi, func(t *testing.T) {
			t.Run("docker", func(t *testing.T) {
				// 1. 50 MiB logs fixture.
				t.Run("logs-50mib", func(t *testing.T) {
					cmdStr := "docker logs " + f.BigLogContainer
					ctrlCmd := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "logs", f.BigLogContainer)
					ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlCmd, 60*time.Second)
					if err != nil {
						t.Fatalf("SETUP: control docker 50MiB logs failed: %v", err)
					}
					if len(ctrlRes.Stdout) < 50*1024*1024 {
						t.Fatalf("SETUP: control 50MiB log stdout only %d bytes", len(ctrlRes.Stdout))
					}
					jailedRes := f.runDaemonProduct(t, abi, cmdStr, true, false, 60*time.Second)
					if err := fidelity.Compare(ctrlRes, jailedRes, fidelity.CompareOptions{
						RowID:         "go-docker-logs-50mib",
						Comparator:    "docker_logs",
						ExpectedExit:  "zero",
						WitnessTokens: []string{f.BigLogEndNonce},
					}); err != nil {
						t.Fatalf("docker 50MiB logs fidelity failed (ctrlLen=%d jailedLen=%d ctrlTail=%q jailedTail=%q): %v",
							len(ctrlRes.Stdout), len(jailedRes.Stdout),
							ctrlRes.Stdout[max(0, len(ctrlRes.Stdout)-120):],
							jailedRes.Stdout[max(0, len(jailedRes.Stdout)-120):], err)
					}
					t.Logf("docker 50MiB logs OK: %d bytes matched identically (abi=%s)", len(jailedRes.Stdout), abi)
				})

				// 2. docker stats --no-stream -a --format json.
				t.Run("stats-all", func(t *testing.T) {
					cmdStr := "docker stats --no-stream -a --format json"
					ctrlCmd := exec.Command("/usr/bin/docker", "--host=unix:///run/docker.sock", "stats", "--no-stream", "-a", "--format={{json .}}")
					ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlCmd, 45*time.Second)
					if err != nil {
						t.Fatalf("SETUP: control docker stats -a failed: %v", err)
					}
					jailedRes := f.runDaemonProduct(t, abi, cmdStr, true, false, 45*time.Second)
					if err := fidelity.Compare(ctrlRes, jailedRes, fidelity.CompareOptions{
						RowID:         "go-docker-stats-all",
						Comparator:    "docker_stats",
						ExpectedExit:  "zero",
						WitnessTokens: []string{f.SteadyContainer},
					}); err != nil {
						t.Fatalf("docker stats --no-stream -a fidelity failed: %v", err)
					}
				})
			})

			t.Run("kubectl", func(t *testing.T) {
				kbin, err := exec.LookPath("kubectl")
				if err != nil {
					t.Fatalf("SETUP: kubectl binary missing on capable host (provision kubectl): %v", err)
				}
				logBinaryMeta(t, "kubectl", kbin)
				if out, err := exec.Command(kbin, "version", "--client").CombinedOutput(); err == nil {
					t.Logf("GO-CLI-VERSION kubectl=%s", strings.TrimSpace(string(out)))
				}

				cmdStr := fmt.Sprintf("kubectl --kubeconfig=%s --request-timeout=10s get pods -o json", f.KubeConfigPath)
				ctrlCmd := exec.Command("/bin/sh", "-c", cmdStr)
				ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlCmd, 20*time.Second)
				if err != nil {
					t.Fatalf("SETUP: control kubectl failed: %v", err)
				}
				if ctrlRes.Exit != 0 || !strings.Contains(ctrlRes.Stdout, f.KubePodNonce) {
					t.Fatalf("SETUP: control kubectl unexpected: exit=%d stdout=%q stderr=%q", ctrlRes.Exit, ctrlRes.Stdout, ctrlRes.Stderr)
				}

				// 1. Network denied (ordinary route, unpinned): must fail cleanly with 0 API hits.
				t.Run("net-deny", func(t *testing.T) {
					hitsBefore := f.KubeHits.Load()
					jailedDeny := f.runDaemonProduct(t, abi, cmdStr, false, false, 20*time.Second)
					if err := fidelity.Compare(ctrlRes, jailedDeny, fidelity.CompareOptions{
						RowID:         "go-kubectl-ordinary/net-deny",
						Comparator:    "net_deny",
						ExpectedDiff:  "NET-DENIED-NO-PIN",
						WitnessTokens: []string{f.KubePodNonce},
						ExtraDiffCheck: func(_, _ fidelity.ChannelResult) error {
							if f.KubeHits.Load() != hitsBefore {
								return fmt.Errorf("denied kubectl still reached local API server (%d -> %d)", hitsBefore, f.KubeHits.Load())
							}
							return nil
						},
					}); err != nil {
						t.Fatalf("kubectl net-deny failed: %v", err)
					}
				})

				// 2. Network allowed (ordinary route, net=allow pin + SSHGATE_READ1 confined,net): must match control!
				t.Run("net-allow", func(t *testing.T) {
					jailedAllow := f.runDaemonProduct(t, abi, cmdStr, false, true, 20*time.Second)
					if err := fidelity.Compare(ctrlRes, jailedAllow, fidelity.CompareOptions{
						RowID:         "go-kubectl-ordinary/net-allow",
						Comparator:    "net_allow",
						ExpectedExit:  "zero",
						WitnessTokens: []string{f.KubePodNonce},
					}); err != nil {
						t.Fatalf("kubectl net-allow failed: %v", err)
					}
				})
			})
		})
	}
}
