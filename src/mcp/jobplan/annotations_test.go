package jobplan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
)

// Each constant's exact text (q3-tool-port-design.md §1.2, §1.3).
var annotationTexts = []struct{ name, got, want string }{
	{"AnnXferSendNotStarted", AnnXferSendNotStarted, "transfer send leg not started; nothing was transferred"},
	{"AnnXferSendLost", AnnXferSendLost, "transfer send leg lost; the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferSendRefused65", AnnXferSendRefused65, "source gate refused the transfer send (exit 65); the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferSendRefused70", AnnXferSendRefused70, "source gate refused the transfer send (exit 70); the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferSendRefused77", AnnXferSendRefused77, "source gate refused the transfer send (exit 77); the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferSendUnexpectedExit", AnnXferSendUnexpectedExit, "source gate send leg ended with an unexpected exit; the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferNoEnvelope", AnnXferNoEnvelope, "source gate returned no usable envelope; the receive leg was never dispatched; nothing was transferred"},
	{"AnnXferDestChanged", AnnXferDestChanged, "destination changed before the receive leg; nothing was transferred"},
	{"AnnXferRecvWindowClosed", AnnXferRecvWindowClosed, "signature window closed before the receive leg; nothing was transferred"},
	{"AnnXferRecvNotStarted", AnnXferRecvNotStarted, "transfer receive leg not started; nothing was transferred"},
	{"AnnXferRecvLost", AnnXferRecvLost, "transfer receive leg lost after dispatch; the destination file may have been written"},
	{"AnnXferRecvRefused65", AnnXferRecvRefused65, "destination gate refused the transfer receive (exit 65); nothing was written"},
	{"AnnXferRecvRefused70", AnnXferRecvRefused70, "destination gate refused the transfer receive (exit 70); nothing was written"},
	{"AnnXferRecvRefused77", AnnXferRecvRefused77, "destination gate refused the transfer receive (exit 77); nothing was written"},
	{"AnnXferRecvUnexpectedExit", AnnXferRecvUnexpectedExit, "destination gate receive leg ended with an unexpected exit; the destination file may have been written; not confirmed"},
	{"AnnXferReceiptMissing", AnnXferReceiptMissing, "destination gate exited 0 without a transfer receipt; the file may have been written; not confirmed"},
	{"AnnXferReceiptMalformed", AnnXferReceiptMalformed, "destination gate exited 0 but printed a malformed transfer receipt; the file may have been written; not confirmed"},
	{"AnnXferReceiptWrongID", AnnXferReceiptWrongID, "destination gate exited 0 but confirmed a different transfer id than approved; the file may have been written; not confirmed"},
	{"AnnXferSendReused", AnnXferSendReused, "source leg: the gate refused a reused signature; this step may already have run; check the host before anything else"},
	{"AnnXferRecvReused", AnnXferRecvReused, "destination leg: the gate refused a reused signature; this step may already have run; check the host before anything else"},
	{"AnnRevokeReceiptNonZeroExit", AnnRevokeReceiptNonZeroExit, "gate printed the revoke receipt but exited non-zero; the server may have been revoked; not confirmed; the registry entry was kept"},
	{"AnnRevokeRefused", AnnRevokeRefused, "gate refused the revoke; the registry entry was kept"},
	{"AnnRevokeFailedPartway", AnnRevokeFailedPartway, "gate revoke failed partway; the server may have been partly revoked and may be unreachable; not confirmed; the registry entry was kept"},
	{"AnnRevokeReceiptMissing", AnnRevokeReceiptMissing, "gate exited 0 without the revoke receipt; the server may have been revoked; not confirmed; the registry entry was kept"},
	{"AnnRevokeReceiptMalformed", AnnRevokeReceiptMalformed, "gate exited 0 but printed a malformed revoke receipt; the server may have been revoked; not confirmed; the registry entry was kept"},
	{"AnnRevokeRegistryKept", AnnRevokeRegistryKept, "server revoked; the executor does not edit the registry; remove the alias by hand (sshgate revoke ALIAS prints the steps)"},
	{"AnnRevokeReused", AnnRevokeReused, "the gate refused a reused signature; this step may already have run; check the host before anything else; the registry entry was kept"},
	{"AnnUpdateRefused", AnnUpdateRefused, "gate refused the signed update (exit 65); the old gate is unchanged"},
	{"AnnUpdateReplaceFailed", AnnUpdateReplaceFailed, "gate could not replace its binary; the old gate is still in place"},
	{"AnnUpdateDenied", AnnUpdateDenied, "server denied the signed update; nothing was changed"},
	{"AnnUpdateUnexpectedExit", AnnUpdateUnexpectedExit, "gate update ended with an unexpected exit; the new binary may be installed; not confirmed"},
	{"AnnUpdateReceiptMissing", AnnUpdateReceiptMissing, "gate exited 0 without the update receipt; the new binary may be installed; not confirmed"},
	{"AnnUpdateReceiptMalformed", AnnUpdateReceiptMalformed, "gate exited 0 but printed a malformed update receipt; the new binary may be installed; not confirmed"},
	{"AnnUpdateHashMismatch", AnnUpdateHashMismatch, "gate exited 0 but confirmed a different binary hash than approved; the installed binary is unknown; not confirmed"},
	{"AnnUpdateSizeMismatch", AnnUpdateSizeMismatch, "gate exited 0 but confirmed a different binary size than was streamed; not confirmed"},
	{"AnnUpdateStagedChanged", AnnUpdateStagedChanged, "staged gate binary changed or unreadable since approval; nothing was dispatched"},
	{"AnnUpdateReused", AnnUpdateReused, "the gate refused a reused signature; this step may already have run; check the host before anything else"},
	{"AnnKeysetRefused", AnnKeysetRefused, "gate refused the signing key change (exit 65 or 77); to check the server and go on, run the same sshgate keyset command again"},
	{"AnnKeysetReplaceFailed", AnnKeysetReplaceFailed, "gate could not lock, read or replace its key file (exit 70); check the disk and permissions of ~/.sshgate-gate on the server, then run the same sshgate keyset command again"},
	{"AnnKeysetUnconfirmed", AnnKeysetUnconfirmed, "signing key change not confirmed; the server may have the old keys or the new ones; to check the server and go on, run the same sshgate keyset command again"},
}

// Every exported constant is stored as a step annotation, so each must pass
// StepResult.validate (reached through EncodeR2) and carry its exact text.
func TestAnnotationsValidate(t *testing.T) {
	if got, want := exportedConsts(t, "annotations.go"), annotationNames(); !slices.Equal(got, want) {
		t.Fatalf("annotations.go exports %v; the table pins %v", got, want)
	}
	for _, a := range annotationTexts {
		if a.got != a.want {
			t.Errorf("%s = %q; want %q", a.name, a.got, a.want)
		}
		if err := encodeAnnotated(t, a.got); err != nil {
			t.Errorf("%s fails StepResult.validate: %v", a.name, err)
		}
	}
	// The path above does check annotations.
	for _, bad := range []string{`a "quoted" text`, "a<b", " edge", strings.Repeat("a", approvalplan.MaxAnnotationBytes+1)} {
		if encodeAnnotated(t, bad) == nil {
			t.Fatalf("%q passed validate", bad)
		}
	}
}

func annotationNames() []string {
	names := make([]string, len(annotationTexts))
	for i, a := range annotationTexts {
		names[i] = a.name
	}
	slices.Sort(names)
	return names
}

func exportedConsts(t *testing.T, file string) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, decl := range f.Decls {
		if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.CONST {
			for _, spec := range g.Specs {
				for _, name := range spec.(*ast.ValueSpec).Names {
					if name.IsExported() {
						names = append(names, name.Name)
					}
				}
			}
		}
	}
	slices.Sort(names)
	return names
}

// encodeAnnotated stores annotation in the one step result of an executor
// revoke job and encodes the job.
func encodeAnnotated(t *testing.T, annotation string) error {
	t.Helper()
	options, target := draftFixture()
	options.Coordinator = approvalplan.CoordinatorExecutor
	d, err := BuildRevoke(options, target)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := approvalplan.DraftHash(d)
	if err != nil {
		t.Fatal(err)
	}
	result := approvalplan.NoOutputResult(approvalplan.StepIndeterminate, annotation)
	job := approvalplan.R2{Version: approvalplan.R2Version, RequestID: d.RequestID, Draft: d, DraftHash: hash, InputHash: hash,
		CreatedAt: target.AddedAt, Reservation: int64(approvalplan.R2Reservation(d, approvalplan.PermittedOutputBytes(d))),
		Steps: []approvalplan.JobStep{{Ordinal: 1, Result: &result}}}
	_, err = approvalplan.EncodeR2(job)
	if err != nil && !strings.Contains(err.Error(), "annotation") {
		t.Fatalf("job fixture is invalid: %v", err)
	}
	return err
}
