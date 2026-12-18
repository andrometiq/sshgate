package tools

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/capability"
)

// ListServersInput is the JSON input to the sshgate.list_servers tool.
// The tool takes no parameters; the empty struct keeps the SDK's
// schema-derivation machinery happy.
type ListServersInput struct{}

// ServerInfo is one row in a ListServersOutput. AddedAt and LastSeen
// are RFC3339 strings (omitted when zero). ReadOnly surfaces the server's
// WRITE TIER from the registry (true = Tier-1 writes denied at the gate;
// false/absent = Tier-2 signed-write). HostCapability projects the stored
// registry observation only (never runs SSH).
type ServerInfo struct {
	Alias          string          `json:"alias"`
	Host           string          `json:"host"`
	Port           int             `json:"port"`
	User           string          `json:"user"`
	AddedAt        string          `json:"added_at"`
	LastSeen       string          `json:"last_seen,omitempty"`
	ReadOnly       bool            `json:"read_only,omitempty" jsonschema:"write tier only: true means Tier-1 (writes denied at the gate); false/omitted means Tier-2 (signed writes). Independent of read-jail enforcement."`
	HostCapability capability.View `json:"host_capability"`
}

// ListServersOutput is the structured result of sshgate.list_servers.
// Servers is sorted alphabetically by alias so the order is stable
// across calls — Claude can refer to the same server by index in a
// follow-up.
type ListServersOutput struct {
	Servers []ServerInfo `json:"servers"`
	Total   int          `json:"total"`
}

// ListServers returns every registered alias with its connection
// details. v1 does not track last-seen timestamps; the field is left
// empty and may be populated in v1.1.
func (r *Runner) ListServers(_ context.Context, _ ListServersInput) (ListServersOutput, error) {
	if r.Servers == nil {
		return ListServersOutput{}, errors.New("tools: Servers is nil")
	}
	raw := r.Servers.List()
	aliases := make([]string, 0, len(raw))
	for a := range raw {
		aliases = append(aliases, a)
	}
	sort.Strings(aliases)

	out := ListServersOutput{
		Servers: make([]ServerInfo, 0, len(aliases)),
		Total:   len(aliases),
	}
	for _, alias := range aliases {
		e := raw[alias]
		out.Servers = append(out.Servers, ServerInfo{
			Alias:          alias,
			Host:           e.Host,
			Port:           e.Port,
			User:           e.User,
			AddedAt:        e.AddedAt.UTC().Format(time.RFC3339),
			ReadOnly:       e.ReadOnly,
			HostCapability: capability.ViewFromSnapshot(e.HostCapability),
		})
	}
	return out, nil
}
