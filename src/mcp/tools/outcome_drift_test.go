package tools

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// The drift test (spec A13b c7; wave3-lanes.md:684-689): the classes the
// tools switch on and the texts they restate are pinned to jobplan's
// StepOutcome and constants. The three gate-exit texts c5 and c6 deleted
// (revoke, RECV default, update default) have no tool copy left to compare:
// the tools return Outcome.Message (design §1.6).

var stepKinds = []jobplan.StepKind{jobplan.UnsignedRead, jobplan.SignedWrite, jobplan.SignedReveal,
	jobplan.AdminRevoke, jobplan.AdminUpdate, jobplan.AdminKeyset, jobplan.XferSend, jobplan.XferRecv}

// TestOutcomeDrift_EveryJobplanClassIsAToolClass: every Denial class
// StepOutcome or AdminOutcome can name is one of the tools' 20 classes, so no
// step ends with a class the surface cannot render.
func TestOutcomeDrift_EveryJobplanClassIsAToolClass(t *testing.T) {
	t.Parallel()
	errs := []error{nil, errors.New("transport"), &gatessh.PhasedError{Class: "failed_not_started"},
		gatessh.LeaseError(errors.New("down")), &gatessh.PhasedError{Class: "guard_refused"}, &gatessh.PhasedError{Class: "indeterminate"}}
	stderrs := []string{"", "gate: something else\n", "gate: signature expired\n", "gate: " + sigwire.GateDenyUnknownKid + "\n", "gate: " + sigwire.GateDenyAccount + "\n", gateReadJailMarker + "\n", gateReadJailMarker + ": the jail failed after the read may have started\n"}
	seen := map[string]bool{}
	for _, kind := range stepKinds {
		for _, earlier := range []bool{false, true} {
			for _, err := range errs {
				for _, exit := range []int{-1, 0, 1, 3, 65, 70, 77, 255} {
					for _, stderr := range stderrs {
						phased := jobplan.PhasedResult{Stderr: []byte(stderr), ExitCode: exit, Err: err}
						o := jobplan.StepOutcome(kind, earlier, phased)
						seen[o.VerdictClass] = true
						seen[jobplan.AdminOutcome(kind, false, phased, jobplan.Evidence{}, "", 1, o).VerdictClass] = true
					}
				}
			}
		}
	}
	delete(seen, "")
	for _, class := range []string{VerdictBadSignature, VerdictMissingSignature, VerdictReadJailUnavailable,
		VerdictExpiredUnexecuted, VerdictExecutionIndeterminate, VerdictSignerKeyNotAccepted, VerdictAccountMismatch, VerdictReadLeaseUnavailable} {
		if !seen[class] {
			t.Errorf("jobplan never names %q; the tools' switch on it is dead", class)
		}
	}
	for class := range seen {
		if d := newDenial(class); d == nil || d.VerdictClass != class {
			t.Errorf("jobplan names class %q, which the tools do not define", class)
		}
	}
}

// TestOutcomeDrift_ToolSwitchesMatchStepOutcome: the inputs behind each
// class run.go and run_batch.go switch on give that class, and the tools'
// own read-jail marker is the one StepOutcome recognises.
func TestOutcomeDrift_ToolSwitchesMatchStepOutcome(t *testing.T) {
	t.Parallel()
	jail := gateReadJailMarker + "\n"
	for _, tc := range []struct {
		kind   jobplan.StepKind
		exit   int
		stderr string
		class  string
		status approvalplan.StepStatus
	}{
		{jobplan.SignedWrite, 65, "", "", approvalplan.StepFailed},
		{jobplan.SignedWrite, 65, "gate: signature expired\n", VerdictBadSignature, approvalplan.StepFailed},
		{jobplan.SignedWrite, 77, "", VerdictMissingSignature, approvalplan.StepFailed},
		{jobplan.SignedWrite, 77, "gate: something else\n", VerdictMissingSignature, approvalplan.StepFailed},
		{jobplan.SignedWrite, 77, jail, VerdictReadJailUnavailable, approvalplan.StepFailed},
		{jobplan.SignedReveal, 77, jail, VerdictReadJailUnavailable, approvalplan.StepFailed},
		{jobplan.UnsignedRead, 77, jail, VerdictReadJailUnavailable, approvalplan.StepFailedNotStarted},
	} {
		o := jobplan.StepOutcome(tc.kind, false, jobplan.PhasedResult{ExitCode: tc.exit, Stderr: []byte(tc.stderr)})
		if o.VerdictClass != tc.class || o.Status != tc.status {
			t.Errorf("%s exit %d stderr %q: jobplan gives %q/%s; the tools expect %q/%s", tc.kind, tc.exit, tc.stderr, o.VerdictClass, o.Status, tc.class, tc.status)
		}
		if got := readJailDenied(tc.exit, []byte(tc.stderr)); got != (tc.class == VerdictReadJailUnavailable) {
			t.Errorf("readJailDenied(%d, %q) = %v; jobplan gives %q", tc.exit, tc.stderr, got, o.VerdictClass)
		}
	}
	guard := jobplan.StepOutcome(jobplan.SignedWrite, false, jobplan.PhasedResult{Err: &gatessh.PhasedError{Class: "guard_refused"}})
	if guard.VerdictClass != VerdictExpiredUnexecuted || guard.Annotation != "signature window closed before dispatch" {
		t.Errorf("guard refusal: %+v", guard)
	}
}

// doctorCommand is the command jobplan's read-jail remediation names.
func doctorCommand(t *testing.T) string {
	t.Helper()
	msg, ok := jobplan.ReadJailRemediation(jobplan.ReadJailSigned)
	m := regexp.MustCompile("`([^`]+)`").FindStringSubmatch(msg)
	if !ok || m == nil {
		t.Fatalf("ReadJailRemediation = %q, %v; want a backticked command", msg, ok)
	}
	return m[1]
}

// TestOutcomeDrift_ToolTextsQuoteJobplan: the tool texts that restate a
// jobplan text carry it: a signed refusal's annotation and check advice,
// and the read-jail remediation's command.
func TestOutcomeDrift_ToolTextsQuoteJobplan(t *testing.T) {
	t.Parallel()
	refused := jobplan.StepOutcome(jobplan.SignedWrite, true, jobplan.PhasedResult{ExitCode: 65, Stderr: []byte("gate: signature expired\n")})
	advice := strings.ToLower(strings.TrimSuffix(refused.Message, "."))
	note := otherStepsRanNote(65)
	if !strings.HasPrefix(note, refused.Annotation+" (exit 65)") || !strings.Contains(strings.ToLower(note), advice) {
		t.Errorf("otherStepsRanNote = %q; want jobplan's %q and %q", note, refused.Annotation, refused.Message)
	}
	doctor := doctorCommand(t)
	if howTo := strings.Join(newDenial(VerdictReadJailUnavailable).HowTo, " "); !strings.Contains(howTo, "`"+doctor+"`") {
		t.Errorf("read_jail_unavailable HowTo %q; want jobplan's %q", howTo, doctor)
	}
	step := jobplan.StepExecution{Outcome: jobplan.StepOutcome(jobplan.SignedWrite, false, jobplan.PhasedResult{ExitCode: 77, Stderr: []byte(gateReadJailMarker + "\n")})}
	step.Result.Status = step.Outcome.Status
	if _, _, err := batchStepEnd(step, 77, 1, "a2_x", []int{1}); err == nil || !strings.Contains(err.Error(), "`"+doctor+"`") {
		t.Errorf("batchStepEnd read jail: %v; want jobplan's %q", err, doctor)
	}
}

// TestNoSecondReceiptParser (A13b c7): jobplan owns the gate receipts.
// No non-test file of src/mcp/tools names a receipt prefix in a string, and
// no function there is a receipt or marker parser. The prefixes are checked
// against jobplan's parsers, so the list cannot drift from them.
func TestNoSecondReceiptParser(t *testing.T) {
	t.Parallel()
	prefixes := map[string]func([]byte, bool) (jobplan.ReceiptClass, jobplan.Receipt){
		"SSHGATE_REVOKED": jobplan.ParseRevokeReceipt, "SSHGATE_UPDATED": jobplan.ParseUpdateReceipt, "SSHGATE_XFER_RECEIVED": jobplan.ParseXferReceipt,
	}
	for prefix, parse := range prefixes {
		if class, _ := parse([]byte(prefix+"\n"), false); class != jobplan.ReceiptMalformed {
			t.Fatalf("jobplan reads %q as %s; it is not jobplan's receipt prefix", prefix, class)
		}
	}
	parserName := regexp.MustCompile(`(?i)^parse.*(receipt|marker)`)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob: %v (%d files)", err, len(files))
	}
	fset := token.NewFileSet()
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.BasicLit:
				if n.Kind != token.STRING {
					break
				}
				text, err := strconv.Unquote(n.Value)
				if err != nil {
					t.Errorf("%s: %v", fset.Position(n.Pos()), err)
				}
				for prefix := range prefixes {
					if strings.Contains(text, prefix) {
						t.Errorf("%s: a second receipt parser? %q names %s", fset.Position(n.Pos()), text, prefix)
					}
				}
			case *ast.FuncDecl:
				if parserName.MatchString(n.Name.Name) {
					t.Errorf("%s: %s parses a gate receipt; jobplan owns them", fset.Position(n.Pos()), n.Name.Name)
				}
			}
			return true
		})
	}
}
