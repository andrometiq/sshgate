package execclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
)

func TestDefaultSocketPath(t *testing.T) {
	t.Run("explicit env wins", func(t *testing.T) {
		t.Setenv("SSHGATE_EXECUTOR_SOCK", "/custom/executor.sock")
		t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
		if got := DefaultSocketPath(); got != "/custom/executor.sock" {
			t.Fatalf("DefaultSocketPath() = %q; want /custom/executor.sock", got)
		}
	})
	t.Run("xdg runtime fallback", func(t *testing.T) {
		t.Setenv("SSHGATE_EXECUTOR_SOCK", "")
		t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")
		want := filepath.Join("/run/user/1000", "sshgate", "executor.sock")
		if got := DefaultSocketPath(); got != want {
			t.Fatalf("DefaultSocketPath() = %q; want %q", got, want)
		}
	})
	t.Run("empty when both unset", func(t *testing.T) {
		t.Setenv("SSHGATE_EXECUTOR_SOCK", "")
		t.Setenv("XDG_RUNTIME_DIR", "")
		if got := DefaultSocketPath(); got != "" {
			t.Fatalf("DefaultSocketPath() = %q; want empty", got)
		}
	})
	t.Run("ignores relative XDG_RUNTIME_DIR", func(t *testing.T) {
		t.Setenv("SSHGATE_EXECUTOR_SOCK", "")
		t.Setenv("XDG_RUNTIME_DIR", "relative/dir")
		if got := DefaultSocketPath(); got != "" {
			t.Fatalf("DefaultSocketPath() = %q; want empty", got)
		}
	})
}

func TestTimeoutBounds(t *testing.T) {
	if DefaultSubmitTimeout < 75*time.Second {
		t.Fatalf("DefaultSubmitTimeout = %v; must be >= 75s (E63 65s + margin)", DefaultSubmitTimeout)
	}
	if AwaitGrace < 10*time.Second {
		t.Fatalf("AwaitGrace = %v; must be >= 10s", AwaitGrace)
	}
}

func TestEmptySocketPathUnavailable(t *testing.T) {
	c := &Client{}
	if err := c.Probe(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Probe err = %v; want ErrUnavailable", err)
	}
	if _, err := c.Get(context.Background(), "a2_ABEiM0RVZneImaq7zN3u_w"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get err = %v; want ErrUnavailable", err)
	}
}

// TestC2iGetGoldensDecode verifies that the frozen C2i exec_get response
// goldens for a final revoke_server job and a final transfer job decode
// strictly into executorwire.Response (C3 Q3 port, P3-4).
func TestC2iGetGoldensDecode(t *testing.T) {
	cases := []struct {
		file   string
		wantID string
	}{
		{file: "get-revoke-final.json", wantID: "a2_ABEiM0RVZneImaq7zN3u_w"},
		{file: "get-transfer-final.json", wantID: "a2_AQIDBAUGBwgJCgsMDQ4PEA"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "executorwire", "testdata", tc.file))
			if err != nil {
				t.Fatalf("read golden %s: %v", tc.file, err)
			}
			resp, err := executorwire.DecodeResponse(executorwire.KindGet, raw)
			if err != nil {
				t.Fatalf("DecodeResponse(%s): %v", tc.file, err)
			}
			if !resp.OK || resp.Job == nil {
				t.Fatalf("decoded %s = %+v; want ok job", tc.file, resp)
			}
			if resp.Job.RequestID != tc.wantID || resp.Job.ExecutionStatus != ap.JobFinal || resp.Job.Class != ap.ClassSucceeded || len(resp.Job.Steps) != 1 || resp.Job.Steps[0] != ap.StepSucceeded {
				t.Fatalf("decoded %s job = %+v; want id=%s final/succeeded", tc.file, *resp.Job, tc.wantID)
			}
		})
	}
}
