package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func buildValidStream() []byte {
	lines := []string{
		`{"Action":"start","Package":"pkg/a"}`,
		`{"Action":"run","Package":"pkg/a","Test":"TestAlpha"}`,
		`{"Action":"pass","Package":"pkg/a","Test":"TestAlpha"}`,
		`{"Action":"run","Package":"pkg/a","Test":"TestAlpha/Leaf1"}`,
		`{"Action":"pass","Package":"pkg/a","Test":"TestAlpha/Leaf1"}`,
		`{"Action":"run","Package":"pkg/a","Test":"TestOptional"}`,
		`{"Action":"skip","Package":"pkg/a","Test":"TestOptional"}`,
		`{"Action":"pass","Package":"pkg/a"}`,
		`{"Action":"start","Package":"pkg/b"}`,
		`{"Action":"run","Package":"pkg/b","Test":"TestBeta"}`,
		`{"Action":"pass","Package":"pkg/b","Test":"TestBeta"}`,
		`{"Action":"pass","Package":"pkg/b"}`,
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func sampleManifest() StrictManifest {
	return StrictManifest{
		RequiredPackages: []string{"pkg/a", "pkg/b"},
		RequiredTests: map[string][]string{
			"pkg/a": {"TestAlpha", "TestAlpha/Leaf1"},
			"pkg/b": {"TestBeta"},
		},
	}
}

// TestIntegrationStrictJudge verifies every required positive and negative
// strict-acceptance rule from Phase 5 §9.
func TestIntegrationStrictJudge(t *testing.T) {
	t.Parallel()

	t.Run("accepts_valid_and_records_nonrequired_skips", func(t *testing.T) {
		rep, err := Judge(buildValidStream(), 0, nil, sampleManifest())
		if err != nil {
			t.Fatalf("Judge rejected valid stream: %v", err)
		}
		if len(rep.PackagesPassed) != 2 || len(rep.RequiredPassed) != 3 {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if len(rep.NonRequiredSkips) != 1 || rep.NonRequiredSkips[0] != "pkg/a:TestOptional" {
			t.Fatalf("non-required skip not recorded: %+v", rep.NonRequiredSkips)
		}
	})

	t.Run("rejects_missing_required_test", func(t *testing.T) {
		stream := bytes.ReplaceAll(buildValidStream(), []byte(`"TestBeta"`), []byte(`"TestOther"`))
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "TestBeta") {
			t.Fatalf("expected missing TestBeta error; got %v", err)
		}
	})

	t.Run("rejects_skipped_required_test", func(t *testing.T) {
		stream := bytes.Replace(buildValidStream(),
			[]byte(`{"Action":"pass","Package":"pkg/b","Test":"TestBeta"}`),
			[]byte(`{"Action":"skip","Package":"pkg/b","Test":"TestBeta"}`), 1)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "skipped") {
			t.Fatalf("expected required skip rejection; got %v", err)
		}
	})

	t.Run("rejects_parent_only_success", func(t *testing.T) {
		// Parent TestAlpha passes, but required descendant TestAlpha/Leaf1 never ran.
		lines := []string{
			`{"Action":"start","Package":"pkg/a"}`,
			`{"Action":"run","Package":"pkg/a","Test":"TestAlpha"}`,
			`{"Action":"pass","Package":"pkg/a","Test":"TestAlpha"}`,
			`{"Action":"pass","Package":"pkg/a"}`,
			`{"Action":"start","Package":"pkg/b"}`,
			`{"Action":"run","Package":"pkg/b","Test":"TestBeta"}`,
			`{"Action":"pass","Package":"pkg/b","Test":"TestBeta"}`,
			`{"Action":"pass","Package":"pkg/b"}`,
		}
		stream := []byte(strings.Join(lines, "\n") + "\n")
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "TestAlpha/Leaf1") {
			t.Fatalf("expected parent-only rejection; got %v", err)
		}
	})

	t.Run("rejects_missing_package_terminal", func(t *testing.T) {
		stream := bytes.Replace(buildValidStream(), []byte(`{"Action":"pass","Package":"pkg/b"}`), nil, 1)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "missing terminal") {
			t.Fatalf("expected missing package terminal error; got %v", err)
		}
	})

	t.Run("rejects_package_skip", func(t *testing.T) {
		stream := bytes.Replace(buildValidStream(), []byte(`{"Action":"pass","Package":"pkg/b"}`), []byte(`{"Action":"skip","Package":"pkg/b"}`), 1)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "skipped") {
			t.Fatalf("expected package skip rejection; got %v", err)
		}
	})

	t.Run("rejects_malformed_or_truncated_json", func(t *testing.T) {
		stream := append(buildValidStream(), []byte(`{"Action":"pass","Package":"pkg/c"`)...)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "malformed JSON") {
			t.Fatalf("expected malformed JSON error; got %v", err)
		}
	})

	t.Run("rejects_empty_stream", func(t *testing.T) {
		if _, err := Judge(nil, 0, nil, sampleManifest()); err == nil {
			t.Fatal("expected empty stream rejection")
		}
	})

	t.Run("rejects_no_tests_to_run", func(t *testing.T) {
		stream := append([]byte(`{"Action":"output","Package":"pkg/b","Output":"testing: warning: no tests to run\n"}`+"\n"), buildValidStream()...)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "no tests to run") {
			t.Fatalf("expected no-tests-to-run rejection; got %v", err)
		}
	})

	t.Run("rejects_compile_build_fail", func(t *testing.T) {
		stream := append(buildValidStream(), []byte(`{"Action":"build-fail","Package":"pkg/c"}`+"\n")...)
		if _, err := Judge(stream, 0, nil, sampleManifest()); err == nil || !strings.Contains(err.Error(), "build-fail") {
			t.Fatalf("expected build-fail rejection; got %v", err)
		}
	})

	t.Run("rejects_nonzero_exit_signal_or_timeout_despite_passing_json", func(t *testing.T) {
		if _, err := Judge(buildValidStream(), 1, errors.New("exit status 1"), sampleManifest()); err == nil {
			t.Fatal("expected nonzero exit rejection despite passing JSON")
		}
		if _, err := Judge(buildValidStream(), -1, errors.New("signal: killed"), sampleManifest()); err == nil {
			t.Fatal("expected signal/timeout rejection despite passing JSON")
		}
		if _, err := Judge(buildValidStream(), 2, nil, sampleManifest()); err == nil {
			t.Fatal("expected nonzero exit code rejection")
		}
	})

	t.Run("rejects_deliberately_masked_producer_failure", func(t *testing.T) {
		// Execute a real child shell process that prints completely valid passing
		// JSON events to stdout and then exits 1 — simulating a pipeline where a
		// downstream parser/tee would mask exit status. runProducerCommand MUST
		// capture exit 1 and Judge MUST reject it.
		var stderr bytes.Buffer
		valid := strings.ReplaceAll(string(buildValidStream()), "'", "")
		script := "cat <<'EOF'\n" + valid + "EOF\nexit 1\n"
		stream, procErr, exitCode := runProducerCommand("/bin/sh", []string{"-c", script}, nil, &stderr)
		if exitCode != 1 || procErr == nil {
			t.Fatalf("runProducerCommand did not capture real exit 1: exit=%d err=%v", exitCode, procErr)
		}
		if _, err := Judge(stream, exitCode, procErr, sampleManifest()); err == nil {
			t.Fatal("Judge accepted deliberately failing producer with passing JSON events")
		}
	})
}
