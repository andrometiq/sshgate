package tools

import (
	"context"

	"github.com/karthikeyan5/sshgate/src/mcp/registry"
)

// CapNetForTest reads the network capability cache for the external tests
// (update_gate's invalidation, spec A13b c5): whether a capability is known
// for alias, and whether it allows the network.
func (r *Runner) CapNetForTest(ctx context.Context, alias string, entry registry.Entry) (known, net bool) {
	c := r.fetchCap(ctx, alias, entry)
	return c != nil, c != nil && c.Net
}
