package tools

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	sshpkg "github.com/karthikeyan5/sshgate/src/mcp/ssh"
)

// Only a listing says whether the keys are there. A refused read is not "no".
func TestXferKeysOnHost(t *testing.T) {
	t.Parallel()
	const both = "gate\nxfer-box.key\nxfer-id.key\n"
	for name, c := range map[string]struct {
		stdout         string
		exit           int
		err            error
		present, known bool
	}{
		"both":             {both, 0, nil, true, true},
		"one":              {"gate\nxfer-box.key\n", 0, nil, false, true},
		"another file":     {"xfer-box.key.old\nxfer-id.key\n", 0, nil, false, true},
		"no lease":         {"", 0, sshpkg.LeaseError(errors.New("down")), false, false},
		"refused":          {"", 77, nil, false, false},
		"lease ended":      {both, 77, nil, true, false},
		"no directory":     {"", 2, nil, false, false},
		"connection fails": {"", 0, errors.New("dial"), false, false},
	} {
		host := phasedFunc(func(_ context.Context, host, user string, port int, wire string, _ io.Reader, _ func() error, out, _ io.Writer) (int, error) {
			if host != "h" || user != "u" || port != 23 || wire != "ls ~/.sshgate-gate" {
				t.Errorf("%s: sent %q to %s@%s:%d", name, wire, user, host, port)
			}
			_, _ = io.WriteString(out, c.stdout)
			return c.exit, c.err
		})
		if present, known := XferKeysOnHost(t.Context(), host, registry.Entry{Host: "h", User: "u", Port: 23}); present != c.present || known != c.known {
			t.Errorf("%s: present %v, known %v", name, present, known)
		}
	}
}
