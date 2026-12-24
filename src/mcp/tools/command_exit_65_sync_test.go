package tools_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// A write that exits 65 itself has run. The gate uses 65 for its refusals too,
// and "retry once" would run the write a second time.
func TestWriteThatExits65ItselfIsNotRetried(t *testing.T) {
	t.Parallel()
	for name, own := range map[string]struct{ stdout, stderr string }{
		"silent":             {},
		"own text":           {"", "sendmail: bad data\n"},
		"output before":      {"half done\n", "gate: signature expired\n"},
		"more than one line": {"", "restarting\ngate: signature expired\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fx := newSyncFixture(t)
			fx.phased.stdout, fx.phased.stderr, fx.phased.exit = own.stdout, own.stderr, 65
			out, err := fx.runner.Run(context.Background(), syncWrite())
			if err != nil || out.Denial != nil || out.ExitCode != 65 || out.ExecutionStatus != "failed" || len(out.ExecutedOrdinals) != 1 || out.Stderr != own.stderr {
				t.Logf("run = %+v, %v; want the command's own result", out, err)
				t.Error("MUTATION-EFFECT own-exit-65-run")
			}
			batch := newBatchFixture(t, sshResponse{match: "restart app", exit: 65, stdout: own.stdout, stderr: own.stderr})
			got, err := batch.runner.RunBatch(context.Background(), batchInput("systemctl restart app", "systemctl restart web"))
			if err != nil || got.Denial != nil || got.Results[0].ExitCode != 65 || got.Results[0].SignatureRefused || strings.Contains(fmt.Sprintf("%+v", got), "retry") {
				t.Logf("run_batch = %+v, %v; want the command's own result", got, err)
				t.Error("MUTATION-EFFECT own-exit-65-batch")
			}
		})
	}
}
