//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/executorwire"
	"github.com/karthikeyan5/sshgate/src/gatever"
	"github.com/karthikeyan5/sshgate/src/mcp/jobplan"
)

// maxStagedGateBytes bounds the staged gate binary at both admission and
// dispatch re-read (C2g, q3-tool-port-design.md §3.4).
const maxStagedGateBytes = 64 << 20

// readStagedGate reads a regular, non-empty staged gate binary bounded to
// maxStagedGateBytes without io.ReadAll slice-doubling overhead. Opening with
// O_NONBLOCK before fstat prevents a FIFO from stalling admission or dispatch.
// Any unreadable, non-regular, empty, or oversized file returns an error.
func readStagedGate(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("executor: staged gate path is empty")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("executor: staged gate path is not a regular file")
	}
	size := info.Size()
	if size <= 0 || size > maxStagedGateBytes {
		return nil, errors.New("executor: staged gate size out of bounds")
	}
	buf := make([]byte, size+1)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	if n == 0 || n > maxStagedGateBytes {
		return nil, errors.New("executor: staged gate size out of bounds")
	}
	if int64(n) == size+1 {
		// File grew past the stated size during the read; read at most up to
		// maxStagedGateBytes+1 so concurrent growth past the cap is still refused.
		rem := maxStagedGateBytes - n + 1
		if rem <= 0 {
			return nil, errors.New("executor: staged gate size out of bounds")
		}
		tail, readErr := io.ReadAll(io.LimitReader(f, int64(rem)))
		if readErr != nil {
			return nil, readErr
		}
		body := make([]byte, 0, n+len(tail))
		body = append(body, buf[:n]...)
		body = append(body, tail...)
		if len(body) > maxStagedGateBytes {
			return nil, errors.New("executor: staged gate size out of bounds")
		}
		return body, nil
	}
	return buf[:n], nil
}

type stagedGateMeta struct {
	hash    string
	display ap.TrustedDisplay
}

func (s *Service) readStagedGateMeta() (stagedGateMeta, error) {
	body, err := readStagedGate(s.stagedGatePath)
	if err != nil {
		return stagedGateMeta{}, err
	}
	hash := sha256.Sum256(body)
	return stagedGateMeta{
		hash: hex.EncodeToString(hash[:]),
		display: ap.TrustedDisplay{
			StagedBasename: filepath.Base(s.stagedGatePath),
			StagedVersion:  gatever.Scan(body),
			RunningVersion: gatever.Unknown,
			Size:           int64(len(body)),
		},
	}, nil
}

func (s *Service) buildDraft(in executorwire.Input, tokenHash string) (ap.ApprovalDraft, error) {
	return s.buildDraftWithStaged(in, tokenHash, nil)
}

func (s *Service) buildDraftWithStaged(in executorwire.Input, tokenHash string, cached *stagedGateMeta) (ap.ApprovalDraft, error) {
	options := jobplan.DraftOptions{RequestID: in.RequestID, Reason: in.Reason,
		ClaimTokenHash: tokenHash, SubmitNotAfter: in.SubmitNotAfter,
		Coordinator: ap.CoordinatorExecutor, MaxOutputBytes: in.MaxOutputBytes}
	alias := in.Server
	if in.Transfer != nil {
		alias = in.Transfer.SourceAlias
	}
	target, _, err := s.servers.ReadCurrent(alias)
	if err != nil {
		return ap.ApprovalDraft{}, refusal("invalid_request")
	}
	switch in.Tool {
	case "run":
		return jobplan.BuildRun(options, target, in.Command, in.Reveal)
	case "run_batch":
		return jobplan.BuildBatch(options, target, in.Commands, in.StopOnError)
	case "revoke_server":
		return jobplan.BuildRevoke(options, target)
	case "update_gate":
		var meta stagedGateMeta
		if cached != nil {
			meta = *cached
		} else {
			meta, err = s.readStagedGateMeta()
			if err != nil {
				return ap.ApprovalDraft{}, refusal("invalid_request")
			}
		}
		return jobplan.BuildUpdate(options, target, meta.hash, meta.display)
	case "transfer":
		transfer := in.Transfer
		destination, _, err := s.servers.ReadCurrent(transfer.DestinationAlias)
		if err != nil {
			return ap.ApprovalDraft{}, refusal("invalid_request")
		}
		return jobplan.BuildTransfer(options, target, transfer.SourcePath, destination, transfer.DestinationPath, transfer.Mode)
	}
	return ap.ApprovalDraft{}, refusal("invalid_request")
}
