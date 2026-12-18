package tools

import (
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/mcp/capability"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// isReadCommand is the single authority for attaching read-command metadata
// (enforcement:"unknown" + stored host_capability). Keyed strictly on
// classify.Classify(cmd) == classify.KindRead so reveal reads and signed-network
// reads carry read metadata while write commands rejected on network:true do not.
func isReadCommand(cmd string) bool {
	return classify.Classify(cmd) == classify.KindRead
}

// singleReadEnforcement returns the per-command read-jail enforcement reported
// on single-command read results. Until deferred P5.3, a host capability
// observation never establishes how a particular command ran.
func singleReadEnforcement(hostCap *capability.Snapshot) string {
	_ = hostCap
	return capability.EnforcementUnknown
}

// batchReadEnforcement returns the per-command read-jail enforcement reported
// on run_batch read rows (always literal "unknown" until deferred P5.3).
func batchReadEnforcement(hostCap *capability.Snapshot) string {
	_ = hostCap
	return capability.EnforcementUnknown
}

// revealReadEnforcement returns the per-command read-jail enforcement reported
// on reveal reads (always literal "unknown" until deferred P5.3).
func revealReadEnforcement(hostCap *capability.Snapshot) string {
	_ = hostCap
	return capability.EnforcementUnknown
}

func annotateSingleRead(out *RunOutput, cmd string, entry registry.Entry) {
	if out == nil || !isReadCommand(cmd) {
		return
	}
	out.Enforcement = singleReadEnforcement(entry.HostCapability)
	v := capability.ViewFromSnapshot(entry.HostCapability)
	out.HostCapability = &v
}

func annotateRevealRead(out *RunOutput, cmd string, entry registry.Entry) {
	if out == nil || !isReadCommand(cmd) {
		return
	}
	out.Enforcement = revealReadEnforcement(entry.HostCapability)
	v := capability.ViewFromSnapshot(entry.HostCapability)
	out.HostCapability = &v
}

func annotateBatchRead(row *CommandResult, cmd string, entry registry.Entry) {
	if row == nil || !isReadCommand(cmd) {
		return
	}
	row.Enforcement = batchReadEnforcement(entry.HostCapability)
	v := capability.ViewFromSnapshot(entry.HostCapability)
	row.HostCapability = &v
}

// readJailDenialWithDiagnostic constructs the structured read_jail_unavailable
// Denial carrying the gate's stderr diagnostic independently of output caps.
func readJailDenialWithDiagnostic(exit int, stderr []byte) *Denial {
	if !readJailDenied(exit, stderr) {
		return nil
	}
	d := newDenial(VerdictReadJailUnavailable)
	d.Diagnostic = gateLines(string(stderr))
	return d
}

// selectBatchReadJailDenial preserves the earliest recognized refusal across
// batch rows and promotes a recognized read-jail exit 77 to the batch-level
// Denial when none has been recorded yet.
func selectBatchReadJailDenial(current *Denial, exit int, stderr []byte) *Denial {
	if current != nil {
		return current
	}
	return readJailDenialWithDiagnostic(exit, stderr)
}
