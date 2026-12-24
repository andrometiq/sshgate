package jobplan

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Both SSH output streams share the job budget, but own their stream state.
type captureBudget struct {
	sync.Mutex
	remaining int64
}

// evidenceHeadBytes of stdout are kept as receipt evidence whatever the body
// cap (spec E29a); a gate prints one receipt line and nothing else.
const evidenceHeadBytes = 4096

// Evidence is the head of an admin step's or a RECV leg's stdout. It lives in
// memory only: receipts are parsed from it, never from the stored body.
type Evidence struct {
	Head     []byte
	Overflow bool // stdout went past the head
}

type capture struct {
	body             []byte
	count            int64
	limit            int64
	budget           *captureBudget
	tail             string
	jail, afterStart bool
	reused, boot     bool   // the gate's refusal of a signature reuse, and its boot-floor form
	refused          string // the gate's text of a refused v2 key or account
	head             []byte // receipt evidence; nil unless keepEvidence was called
}

func newCapture(limit int64, budget *captureBudget) *capture {
	return &capture{limit: limit, budget: budget}
}

func (c *capture) keepEvidence() { c.head = make([]byte, 0, evidenceHeadBytes) }

func (c *capture) evidence() *Evidence {
	if c.head == nil {
		return nil
	}
	return &Evidence{Head: c.head, Overflow: c.count > evidenceHeadBytes}
}

func (c *capture) Write(p []byte) (int, error) {
	c.count += int64(len(p))
	if c.head != nil {
		c.head = append(c.head, p[:min(len(p), evidenceHeadBytes-len(c.head))]...)
	}
	// Preserve execution evidence even when the retained output cap is tiny.
	const jailLine = "gate: read jail unavailable"
	const afterLine = "the jail failed after the read may have started"
	joined := c.tail + string(p)
	c.jail = c.jail || strings.Contains(joined, jailLine)
	c.afterStart = c.afterStart || strings.Contains(joined, afterLine)
	c.reused = c.reused || strings.Contains(joined, sigwire.GateDenyReplay) || strings.Contains(joined, sigwire.GateDenyFloor)
	c.boot = c.boot || strings.Contains(joined, gateBootFloor)
	for _, r := range v2Refusals {
		if c.refused == "" && strings.Contains(joined, r.gateText) {
			c.refused = r.gateText
		}
	}
	c.tail = strings.Clone(joined[max(0, len(joined)-max(len(afterLine), len(gateBootFloor), len(sigwire.GateDenyAccount))+1):])
	// Without a budget the caller caps the body; only memory is bounded here.
	keep := min(int64(len(p)), gatessh.MaxOutputBytes-int64(len(c.body)))
	if c.budget != nil {
		c.budget.Lock()
		keep = min(keep, max(0, c.limit-int64(len(c.body))), c.budget.remaining)
		c.budget.remaining -= keep
		c.budget.Unlock()
	}
	c.body = append(c.body, p[:keep]...)
	return len(p), nil
}

func (c *capture) finish() ([]byte, bool) {
	truncated := c.count > int64(len(c.body))
	if truncated {
		marker := []byte("\n[...truncated]")
		n := min(len(marker), len(c.body))
		copy(c.body[len(c.body)-n:], marker[:n])
	}
	return c.body, truncated
}

func outputDigest(body []byte) string { sum := sha256.Sum256(body); return hex.EncodeToString(sum[:]) }

func (c *capture) outcomeBytes(body []byte) []byte {
	if !c.jail && !c.reused && c.refused == "" {
		return body
	}
	var text string
	if c.jail {
		text = "gate: read jail unavailable"
		if c.afterStart {
			text += ": the jail failed after the read may have started"
		}
	}
	switch {
	case c.boot:
		text += "\n" + gateBootFloor
	case c.reused:
		text += "\n" + sigwire.GateDenyReplay
	}
	if c.refused != "" {
		text += "\n" + c.refused
	}
	return []byte(text)
}
