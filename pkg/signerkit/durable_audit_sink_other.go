//go:build !linux

package signerkit

import (
	"context"
	"errors"
)

// errDurableAuditSinkNeedsLinux is what every non-Linux DurableFileAuditSink
// entry point returns. The real sink (durable_audit_sink_linux.go) depends on
// Linux directory-handle, openat and fsync semantics for its crash boundary,
// and only the hosted signer-server's policy plane uses it. This stub exists so
// the rest of the module (the laptop binaries, and the hosted signer-server
// without its policy plane) still compiles on macOS. It never pretends to
// record anything: a policy plane requested off Linux fails at startup.
var errDurableAuditSinkNeedsLinux = errors.New("durable policy audit sink requires Linux: the hosted signer-server policy plane (--policy-audit-file) is supported only on Linux")

// DurableFileAuditSink has no implementation off Linux; see
// durable_audit_sink_linux.go.
type DurableFileAuditSink struct{}

// NewDurableFileAuditSink always fails off Linux.
func NewDurableFileAuditSink(string) (*DurableFileAuditSink, error) {
	return nil, errDurableAuditSinkNeedsLinux
}

func (*DurableFileAuditSink) Call(context.Context, AuditCall) error {
	return errDurableAuditSinkNeedsLinux
}

func (*DurableFileAuditSink) Verdict(context.Context, AuditVerdict) error {
	return errDurableAuditSinkNeedsLinux
}

func (*DurableFileAuditSink) PolicyAuditReady(context.Context) error {
	return errDurableAuditSinkNeedsLinux
}

// Close has nothing to release.
func (*DurableFileAuditSink) Close() error { return nil }
