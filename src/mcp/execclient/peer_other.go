//go:build !linux

package execclient

import (
	"context"
	"fmt"
	"net"
)

func (c *Client) dialVerified(context.Context) (*net.UnixConn, error) {
	return nil, fmt.Errorf("%w: sshgate-executor is supported on Linux only", ErrUnavailable)
}
