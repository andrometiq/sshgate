package jobplan

// Fixed step annotations for admin and transfer results (spec E29a; rows of
// q3-tool-port-design.md §1.2 and §1.3). Each is stored and reported as is, so
// none holds a runtime value. Text after a possible write says it may have
// been applied.
const (
	// Transfer: the receive leg was never sent (T4-T10).
	AnnXferSendNotStarted     = "transfer send leg not started; nothing was transferred"                                                            // T4
	AnnXferSendLost           = "transfer send leg lost; the receive leg was never dispatched; nothing was transferred"                             // T5
	AnnXferSendRefused65      = "source gate refused the transfer send (exit 65); the receive leg was never dispatched; nothing was transferred"    // T6
	AnnXferSendRefused70      = "source gate refused the transfer send (exit 70); the receive leg was never dispatched; nothing was transferred"    // T6
	AnnXferSendRefused77      = "source gate refused the transfer send (exit 77); the receive leg was never dispatched; nothing was transferred"    // T6
	AnnXferSendUnexpectedExit = "source gate send leg ended with an unexpected exit; the receive leg was never dispatched; nothing was transferred" // T6
	AnnXferNoEnvelope         = "source gate returned no usable envelope; the receive leg was never dispatched; nothing was transferred"            // T7
	AnnXferDestChanged        = "destination changed before the receive leg; nothing was transferred"                                               // T8
	AnnXferRecvWindowClosed   = "signature window closed before the receive leg; nothing was transferred"                                           // T9
	AnnXferRecvNotStarted     = "transfer receive leg not started; nothing was transferred"                                                         // T10

	// Transfer: the receive leg may have run (T11-T15).
	AnnXferRecvLost           = "transfer receive leg lost after dispatch; the destination file may have been written"                                         // T11
	AnnXferRecvRefused65      = "destination gate refused the transfer receive (exit 65); nothing was written"                                                 // T12
	AnnXferRecvRefused70      = "destination gate refused the transfer receive (exit 70); nothing was written"                                                 // T12
	AnnXferRecvRefused77      = "destination gate refused the transfer receive (exit 77); nothing was written"                                                 // T12
	AnnXferRecvUnexpectedExit = "destination gate receive leg ended with an unexpected exit; the destination file may have been written; not confirmed"        // T12
	AnnXferReceiptMissing     = "destination gate exited 0 without a transfer receipt; the file may have been written; not confirmed"                          // T13
	AnnXferReceiptMalformed   = "destination gate exited 0 but printed a malformed transfer receipt; the file may have been written; not confirmed"            // T14
	AnnXferReceiptWrongID     = "destination gate exited 0 but confirmed a different transfer id than approved; the file may have been written; not confirmed" // T15

	// Transfer: the gate refused a leg's signature as already used (v0.4 §3.5).
	AnnXferSendReused = "source leg: the gate refused a reused signature; this step may already have run; check the host before anything else"
	AnnXferRecvReused = "destination leg: the gate refused a reused signature; this step may already have run; check the host before anything else"

	// revoke_server (A1-A5).
	AnnRevokeReceiptNonZeroExit = "gate printed the revoke receipt but exited non-zero; the server may have been revoked; not confirmed; the registry entry was kept"      // A1
	AnnRevokeRefused            = "gate refused the revoke; the registry entry was kept"                                                                                   // A2a
	AnnRevokeFailedPartway      = "gate revoke failed partway; the server may have been partly revoked and may be unreachable; not confirmed; the registry entry was kept" // A2b
	AnnRevokeReceiptMissing     = "gate exited 0 without the revoke receipt; the server may have been revoked; not confirmed; the registry entry was kept"                 // A3
	AnnRevokeReceiptMalformed   = "gate exited 0 but printed a malformed revoke receipt; the server may have been revoked; not confirmed; the registry entry was kept"     // A4
	AnnRevokeRegistryKept       = "server revoked; the executor does not edit the registry; remove the alias by hand (sshgate revoke ALIAS prints the steps)"              // A5, executor only
	AnnRevokeReused             = "the gate refused a reused signature; this step may already have run; check the host before anything else; the registry entry was kept"  // v0.4 §3.5

	// update_gate (U1a-U7).
	AnnUpdateRefused          = "gate refused the signed update (exit 65); the old gate is unchanged"                                               // U1a
	AnnUpdateReplaceFailed    = "gate could not replace its binary; the old gate is still in place"                                                 // U1b
	AnnUpdateDenied           = "server denied the signed update; nothing was changed"                                                              // U1c
	AnnUpdateUnexpectedExit   = "gate update ended with an unexpected exit; the new binary may be installed; not confirmed"                         // U1d
	AnnUpdateReceiptMissing   = "gate exited 0 without the update receipt; the new binary may be installed; not confirmed"                          // U2
	AnnUpdateReceiptMalformed = "gate exited 0 but printed a malformed update receipt; the new binary may be installed; not confirmed"              // U3
	AnnUpdateHashMismatch     = "gate exited 0 but confirmed a different binary hash than approved; the installed binary is unknown; not confirmed" // U4
	AnnUpdateSizeMismatch     = "gate exited 0 but confirmed a different binary size than was streamed; not confirmed"                              // U5
	AnnUpdateStagedChanged    = "staged gate binary changed or unreadable since approval; nothing was dispatched"                                   // U7, executor only
	AnnUpdateReused           = "the gate refused a reused signature; this step may already have run; check the host before anything else"          // v0.4 §3.5

	// sshgate keyset (key-rotation-plan.md §3.8). None says that the keys are
	// unchanged: only a new probe of the host shows that.
	AnnKeysetRefused       = "gate refused the signing key change (exit 65 or 77); to check the server and go on, run the same sshgate keyset command again"
	AnnKeysetReplaceFailed = "gate could not lock, read or replace its key file (exit 70); check the disk and permissions of ~/.sshgate-gate on the server, then run the same sshgate keyset command again"
	AnnKeysetUnconfirmed   = "signing key change not confirmed; the server may have the old keys or the new ones; to check the server and go on, run the same sshgate keyset command again"
)
