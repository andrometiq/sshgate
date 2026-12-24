package ssh

import (
	"bytes"
	"fmt"
)

// MaxOutputBytes is how much of one output stream is kept in memory. A
// compromised server can send without end. It is far above what fits a tool
// result, so it cuts no output that is of use.
const MaxOutputBytes = 64 << 20

// keptTailBytes of a cut stream are kept too: the gate's own line about a read
// comes last.
const keptTailBytes = 4096

// output keeps the first limit bytes and the last keptTailBytes of a stream.
// It reads the rest and drops it, so the command still ends by itself with its
// own exit status.
type output struct {
	limit   int
	head    bytes.Buffer
	tail    []byte
	dropped int64 // bytes after the head, the kept tail included
}

func (o *output) Write(p []byte) (int, error) {
	n := min(len(p), o.limit-o.head.Len())
	o.head.Write(p[:n])
	if rest := p[n:]; len(rest) > 0 {
		o.dropped += int64(len(rest))
		o.tail = append(o.tail, rest[max(0, len(rest)-keptTailBytes):]...)
		o.tail = append(o.tail[:0], o.tail[max(0, len(o.tail)-keptTailBytes):]...)
	}
	return len(p), nil
}

// Bytes is the whole stream, or its head, a marker and its tail.
func (o *output) Bytes() []byte {
	if cut := o.dropped - int64(len(o.tail)); cut > 0 {
		fmt.Fprintf(&o.head, "\n[...%d bytes dropped: SSHGate keeps %d bytes of a stream]\n", cut, o.limit)
	}
	o.head.Write(o.tail)
	o.tail, o.dropped = nil, 0
	return o.head.Bytes()
}
