//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
	"github.com/karthikeyan5/sshgate/src/xferwire"
)

const (
	goldenRevokeID   = "a2_ABEiM0RVZneImaq7zN3u_w"
	goldenTransferID = "a2_AQIDBAUGBwgJCgsMDQ4PEA"
)

func readExecutorWireGolden(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "executorwire", "testdata", name+".json"))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return b
}

// TestQ3SubmitRequestGoldens verifies the C2i exec_submit request goldens for
// revoke_server, update_gate, and transfer: exact canonical match, strict
// decode, byte-equal re-encode, and rejection of tampered input_hash/extra fields.
func TestQ3SubmitRequestGoldens(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name string
		in   executorwire.Input
	}{
		{
			name: "submit-revoke",
			in: executorwire.Input{
				RequestID:      goldenRevokeID,
				SubmitNotAfter: ts,
				Tool:           "revoke_server",
				Server:         "example",
				Reason:         "Revoke the example server",
				MaxOutputBytes: 1024,
			},
		},
		{
			name: "submit-update",
			in: executorwire.Input{
				RequestID:      goldenRevokeID,
				SubmitNotAfter: ts,
				Tool:           "update_gate",
				Server:         "example",
				Reason:         "Update the example gate",
				MaxOutputBytes: 1024,
			},
		},
		{
			name: "submit-transfer",
			in: executorwire.Input{
				RequestID:      goldenTransferID,
				SubmitNotAfter: ts,
				Tool:           "transfer",
				Reason:         "Copy file to destination",
				MaxOutputBytes: 1024,
				Transfer: &executorwire.TransferInput{
					SourceAlias:      "source",
					SourcePath:       "/tmp/source",
					DestinationAlias: "destination",
					DestinationPath:  "/tmp/destination",
					Mode:             ap.TransferMode,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := tc.in.Hash()
			if err != nil {
				t.Fatalf("hash input: %v", err)
			}
			req := executorwire.SubmitRequest{
				ProtoVersion: executorwire.Proto,
				Kind:         executorwire.KindSubmit,
				Input:        tc.in,
				InputHash:    h,
			}
			encoded, err := executorwire.MarshalRequest(req)
			if err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			want := readExecutorWireGolden(t, tc.name)
			if !bytes.Equal(encoded, want) {
				t.Fatalf("golden %s mismatch\ngot:  %s\nwant: %s", tc.name, encoded, want)
			}
			decoded, err := executorwire.DecodeRequest(want)
			if err != nil {
				t.Fatalf("strict decode %s: %v", tc.name, err)
			}
			again, err := executorwire.MarshalRequest(decoded)
			if err != nil {
				t.Fatalf("re-encode %s: %v", tc.name, err)
			}
			if !bytes.Equal(again, want) {
				t.Fatalf("re-encode %s mismatch\ngot:  %s\nwant: %s", tc.name, again, want)
			}

			// Strictness checks: trailing garbage, unknown field, and tampered hash must fail.
			if _, err := executorwire.DecodeRequest(append(append([]byte{}, want...), '\n')); err == nil {
				t.Fatal("accepted trailing newline")
			}
			if _, err := executorwire.DecodeRequest(bytes.Replace(want, []byte(`"kind":`), []byte(`"extra":1,"kind":`), 1)); err == nil {
				t.Fatal("accepted unknown field")
			}
			tampered := bytes.Replace(want, []byte(h), []byte("0"+h[1:]), 1)
			if bytes.Equal(tampered, want) {
				tampered = bytes.Replace(want, []byte(h), []byte("1"+h[1:]), 1)
			}
			if _, err := executorwire.DecodeRequest(tampered); err == nil {
				t.Fatal("accepted tampered input_hash")
			}
		})
	}
}

// TestQ3GetResponseGoldens runs one real revoke_server job and one real
// transfer job to final through Service, verifies their Service.Get wire frames
// match the C2i exec_get response goldens byte-for-byte, and verifies strict
// decode and byte-equal re-encode (C2i / P3-4 / P3-g).
func TestQ3GetResponseGoldens(t *testing.T) {
	t.Parallel()
	t.Run("get-revoke-final", func(t *testing.T) {
		const revokeReceipt = "SSHGATE_REVOKED lines=1 dir=removed\n"
		h := newAdminHarness(t, nil, func(wireCmd string, _ []byte) adminGateReply {
			if decodeSignedWireCmd(t, wireCmd) != "SSHGATE_REVOKE" {
				return adminGateReply{exit: 65}
			}
			return adminGateReply{stdout: []byte(revokeReceipt), exit: 0}
		})
		startAutoApprover(t, h.engine, h.notifier)
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.gate.client); err != nil {
			t.Fatal(err)
		}

		in := executorwire.Input{
			RequestID:      goldenRevokeID,
			SubmitNotAfter: h.clock.Wall().Add(time.Minute),
			Tool:           "revoke_server",
			Server:         "server",
			Reason:         "Revoke the example server",
			MaxOutputBytes: 1024,
		}
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatal(err)
		}
		waitCommand(t, h.service, goldenRevokeID, commandFinal)

		gotJob, err := h.service.Get(executorwire.GetRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindGet,
			RequestID:    goldenRevokeID,
		})
		if err != nil {
			t.Fatalf("service.Get revoke: %v", err)
		}
		assertGetResponseGolden(t, "get-revoke-final", gotJob)

		// Also confirm await carries the expected revoke annotation.
		awaitResp, err := h.service.Await(context.Background(), executorwire.AwaitRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindAwait,
			RequestIDs:   []string{goldenRevokeID},
			WaitSeconds:  5,
		})
		if err != nil {
			t.Fatalf("service.Await revoke: %v", err)
		}
		if len(awaitResp.Items) != 1 || awaitResp.Items[0].Job == nil || len(awaitResp.Items[0].Job.Results) != 1 ||
			awaitResp.Items[0].Job.Results[0].Annotation != jobplan.AnnRevokeRegistryKept {
			t.Fatalf("revoke await results = %+v; want annotation %q", awaitResp.Items, jobplan.AnnRevokeRegistryKept)
		}
	})

	t.Run("get-transfer-final", func(t *testing.T) {
		envelope := []byte("sealed-transfer-golden-payload")
		h := newTransferHarness(t, nil,
			func(wireCmd string, _ []byte) adminGateReply {
				if _, err := xferwire.ParseSend(decodeSignedWireCmd(t, wireCmd)); err != nil {
					return adminGateReply{exit: 65}
				}
				return adminGateReply{stdout: envelope, exit: 0}
			},
			func(wireCmd string, stdin []byte) adminGateReply {
				recv, err := xferwire.ParseRecv(decodeSignedWireCmd(t, wireCmd))
				if err != nil || !bytes.Equal(stdin, envelope) {
					return adminGateReply{exit: 65}
				}
				return adminGateReply{stdout: []byte("SSHGATE_XFER_RECEIVED xfer=" + recv.XferID + " bytes=30\n"), exit: 0}
			},
		)
		startAutoApprover(t, h.engine, h.notifier)
		if err := h.service.StartCommandJobs(commandLifecycleAdapter{h.engine}, h.ssh); err != nil {
			t.Fatal(err)
		}

		in := executorwire.Input{
			RequestID:      goldenTransferID,
			SubmitNotAfter: h.clock.Wall().Add(time.Minute),
			Tool:           "transfer",
			Reason:         "Copy file to destination",
			MaxOutputBytes: 1024,
			Transfer: &executorwire.TransferInput{
				SourceAlias:      "server",
				SourcePath:       "/tmp/source",
				DestinationAlias: "dest",
				DestinationPath:  "/tmp/destination",
				Mode:             ap.TransferMode,
			},
		}
		if _, err := h.service.Submit(requestWith(t, in)); err != nil {
			t.Fatal(err)
		}
		waitCommand(t, h.service, goldenTransferID, commandFinal)

		gotJob, err := h.service.Get(executorwire.GetRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindGet,
			RequestID:    goldenTransferID,
		})
		if err != nil {
			t.Fatalf("service.Get transfer: %v", err)
		}
		assertGetResponseGolden(t, "get-transfer-final", gotJob)

		awaitResp, err := h.service.Await(context.Background(), executorwire.AwaitRequest{
			ProtoVersion: executorwire.Proto,
			Kind:         executorwire.KindAwait,
			RequestIDs:   []string{goldenTransferID},
			WaitSeconds:  5,
		})
		if err != nil {
			t.Fatalf("service.Await transfer: %v", err)
		}
		if len(awaitResp.Items) != 1 || awaitResp.Items[0].Job == nil || len(awaitResp.Items[0].Job.Results) != 1 ||
			awaitResp.Items[0].Job.Results[0].Status != ap.StepSucceeded {
			t.Fatalf("transfer await results = %+v; want succeeded step result", awaitResp.Items)
		}
	})
}

func assertGetResponseGolden(t *testing.T, name string, job executorwire.Job) {
	t.Helper()
	resp := executorwire.Response{
		ProtoVersion: executorwire.Proto,
		Kind:         executorwire.KindGet,
		OK:           true,
		Job:          &job,
	}
	encoded, err := executorwire.MarshalResponse(resp)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	want := readExecutorWireGolden(t, name)
	if !bytes.Equal(encoded, want) {
		t.Fatalf("golden %s mismatch\ngot:  %s\nwant: %s", name, encoded, want)
	}
	for _, forbidden := range []string{"approval_status", "claim_token", "draft"} {
		if bytes.Contains(want, []byte(forbidden)) {
			t.Fatalf("golden %s leaked forbidden key %q", name, forbidden)
		}
	}
	decoded, err := executorwire.DecodeResponse(executorwire.KindGet, want)
	if err != nil {
		t.Fatalf("strict decode %s: %v", name, err)
	}
	again, err := executorwire.MarshalResponse(decoded)
	if err != nil {
		t.Fatalf("re-encode %s: %v", name, err)
	}
	if !bytes.Equal(again, want) {
		t.Fatalf("re-encode %s mismatch\ngot:  %s\nwant: %s", name, again, want)
	}
	// Strictness checks: wrong kind and unknown field must fail.
	if _, err := executorwire.DecodeResponse(executorwire.KindAwait, want); err == nil {
		t.Fatal("accepted response under wrong kind")
	}
	if _, err := executorwire.DecodeResponse(executorwire.KindGet, bytes.Replace(want, []byte(`"execution_status"`), []byte(`"approval_status":"approved","execution_status"`), 1)); err == nil {
		t.Fatal("accepted unknown field in response")
	}
}
