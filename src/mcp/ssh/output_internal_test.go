package ssh

import (
	"strings"
	"testing"
)

func TestOutputKeepsHeadMarkerAndTail(t *testing.T) {
	t.Parallel()
	tail := strings.Repeat("t", keptTailBytes)
	for _, tc := range []struct{ name, in, want string }{
		{"empty", "", ""},
		{"at the limit", "0123456789", "0123456789"},
		{"tail joins the head", "0123456789" + tail, "0123456789" + tail},
		{"cut", "0123456789" + "xyz" + tail, "0123456789\n[...3 bytes dropped: SSHGate keeps 10 bytes of a stream]\n" + tail},
	} {
		for _, chunk := range []int{1, 7, len(tc.in) + 1} {
			o := &output{limit: 10}
			for rest := tc.in; rest != ""; rest = rest[min(chunk, len(rest)):] {
				if n, err := o.Write([]byte(rest[:min(chunk, len(rest))])); err != nil || n != min(chunk, len(rest)) {
					t.Fatalf("%s: Write = %d, %v", tc.name, n, err)
				}
			}
			if got := string(o.Bytes()); got != tc.want {
				t.Errorf("%s in chunks of %d: %d bytes %.80q; want %d", tc.name, chunk, len(got), got, len(tc.want))
			}
		}
	}
}
