//go:build provision_jail

package tools

import "context"

// SetProvisionBeforeAcquireHook installs a deterministic barrier hook invoked
// right after a plain bootstrap session opens and right before ownership lock
// acquisition. Compiled ONLY under -tags=provision_jail for real-SSH race and
// stale-bootstrap tests; never compiled into production binaries.
func SetProvisionBeforeAcquireHook(fn func(ctx context.Context, op string)) func() {
	prev := provisionBeforeAcquireHook
	provisionBeforeAcquireHook = fn
	return func() { provisionBeforeAcquireHook = prev }
}
