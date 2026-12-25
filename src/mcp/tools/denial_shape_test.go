package tools

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestNewDenial_ShapePinned pins the closed verdict_class + required_action
// enums and the retryable flag for every #26-core Denial class. It is a
// white-box test (package tools) so it reaches the unexported newDenial
// constructor directly — the single source of truth all refusal branches build
// from. If a class's action/retryable ever drifts, this fails loudly.
func TestNewDenial_ShapePinned(t *testing.T) {
	t.Parallel()
	cases := []struct {
		class      string
		wantAction string
		wantRetry  bool
	}{
		{VerdictNetworkNeedsReason, ActionProvideReason, false},
		{VerdictNetworkNotPermitted, ActionEscalateToHuman, false},
		{VerdictNetworkUnsupportedSigner, ActionEscalateToHuman, false},
		{VerdictNetworkUnsupportedGate, ActionEscalateToHuman, false},
		{VerdictNetworkGrantReadOnly, ActionRephraseAsRead, false},
		{VerdictNetworkRequiresConfinement, ActionEscalateToHuman, false},

		{VerdictReadOnlyServer, ActionRephraseAsRead, false},
		{VerdictNoSignerConfigured, ActionEscalateToHuman, false},
		{VerdictApprovalDenied, ActionStopDoNotRetry, false},
		{VerdictApprovalTimeout, ActionRetry, true},
		{VerdictSignerUnreachable, ActionEscalateToHuman, false},
		{VerdictSignerPermission, ActionEscalateToHuman, false},
		{VerdictUnknown, ActionStopDoNotRetry, false},
		{VerdictBadSignature, ActionRetry, true},
		{VerdictMissingSignature, ActionEscalateToHuman, false}, // M1: exit 77 is NOT retryable
		{VerdictRevealNeedsReason, ActionProvideReason, false},
		{VerdictReadJailUnavailable, ActionEscalateToHuman, false},
		// A13b's nine v2 classes (E11; named bump 11 -> 20).
		{VerdictReasonRequired, ActionProvideReason, false},
		{VerdictRequestTooLarge, ActionStopDoNotRetry, false},
		{VerdictRequestUnrenderable, ActionStopDoNotRetry, false},
		{VerdictExpiredUnexecuted, ActionStopDoNotRetry, false},
		{VerdictApprovalCanceled, ActionStopDoNotRetry, false},
		{VerdictStaleTarget, ActionEscalateToHuman, false},
		{VerdictExecutionIndeterminate, ActionStopDoNotRetry, false},
		{VerdictSignerIncompatible, ActionEscalateToHuman, false},
		{VerdictApprovalPending, ActionStopDoNotRetry, false},
		// C3's executor_unavailable class (E11; named bump 20 -> 21, plus 6 network classes -> 27).
		{VerdictExecutorUnavailable, ActionEscalateToHuman, false},
		// v0.4's single-use signature classes (GNK-6; named bump 27 -> 29).
		{VerdictGateUpdateRequired, ActionEscalateToHuman, false},
		{VerdictSignatureAlreadyUsed, ActionStopDoNotRetry, false},
		// v0.4's signing key and account classes (named bump 29 -> 31).
		{VerdictSignerKeyNotAccepted, ActionEscalateToHuman, false},
		{VerdictAccountMismatch, ActionEscalateToHuman, false},
		// v0.4's server list classes (named bump 31 -> 33).
		{VerdictServerNotEnrolled, ActionEscalateToHuman, false},
		{VerdictServerNameMismatch, ActionEscalateToHuman, false},
		// v0.4's read lease class (named bump 33 -> 34).
		{VerdictReadLeaseUnavailable, ActionEscalateToHuman, false},
		// v0.4's AI check of a grant (named bump 34 -> 36).
		{VerdictNoAICheck, ActionEscalateToHuman, false},
		{VerdictRequestSecret, ActionEscalateToHuman, false},
	}
	if len(cases) != 36 {
		t.Fatalf("expected 36 verdict classes pinned; got %d", len(cases))
	}
	pinned := make(map[string]bool, len(cases))
	for _, tc := range cases {
		pinned[tc.class] = true
		tc := tc
		t.Run(tc.class, func(t *testing.T) {
			t.Parallel()
			d := newDenial(tc.class)
			if d == nil {
				t.Fatalf("newDenial(%q) = nil; want a Denial", tc.class)
			}
			if d.VerdictClass != tc.class {
				t.Errorf("VerdictClass=%q; want %q", d.VerdictClass, tc.class)
			}
			if d.RequiredAction != tc.wantAction {
				t.Errorf("RequiredAction=%q; want %q", d.RequiredAction, tc.wantAction)
			}
			if d.Retryable != tc.wantRetry {
				t.Errorf("Retryable=%v; want %v", d.Retryable, tc.wantRetry)
			}
			// retryable must be true ONLY for the "retry" action — the whole
			// point of the flag is that an agent never auto-resubmits a
			// stop/escalate/rephrase/provide-reason verdict.
			if (d.RequiredAction == ActionRetry) != d.Retryable {
				t.Errorf("retryable/action mismatch: action=%q retryable=%v", d.RequiredAction, d.Retryable)
			}
			if d.Summary == "" {
				t.Error("Summary is empty; want a one-line class-level summary")
			}
			if len(d.HowTo) == 0 {
				t.Error("HowTo is empty; want at least one concrete step")
			}
		})
	}
	// AST exhaustiveness guard: every Verdict* constant in denial.go must be pinned above.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "denial.go", nil, 0)
	if err != nil {
		t.Fatalf("parse denial.go: %v", err)
	}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "Verdict") || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok {
					continue
				}
				val := strings.Trim(lit.Value, `"`)
				if !pinned[val] {
					t.Errorf("denial.go constant %s (%q) is not pinned in TestNewDenial_ShapePinned", name.Name, val)
				}
			}
		}
	}
}

// TestNewDenial_UnknownClass confirms an unrecognised class yields nil (callers
// treat that as "no structured denial", prose-only).
func TestNewDenial_UnknownClass(t *testing.T) {
	t.Parallel()
	if d := newDenial("not_a_real_class"); d != nil {
		t.Errorf("newDenial(bogus) = %+v; want nil", d)
	}
}

// TestDenialForGateExit pins the exit-code → verdict-class mapping, including
// the M1 correction (77 = missing_signature, escalate, NOT retryable).
func TestDenialForGateExit(t *testing.T) {
	t.Parallel()
	if d := denialForGateExit(77); d == nil || d.VerdictClass != VerdictMissingSignature || d.Retryable {
		t.Errorf("denialForGateExit(77) = %+v; want missing_signature, retryable=false", d)
	}
	if d := denialForGateExit(65); d == nil || d.VerdictClass != VerdictBadSignature || !d.Retryable {
		t.Errorf("denialForGateExit(65) = %+v; want bad_signature, retryable=true", d)
	}
	if d := denialForGateExit(0); d != nil {
		t.Errorf("denialForGateExit(0) = %+v; want nil", d)
	}
	if d := denialForGateExit(1); d != nil {
		t.Errorf("denialForGateExit(1) = %+v; want nil", d)
	}
}
