package tools_test

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"testing"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/karthikeyan5/sshgate/src/mcp"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

// Only the human's `sshgate keyset` changes which keys a server accepts. No
// tool that the MCP server offers speaks of key sets, and no function of the
// server refers, over any number of steps, to the command or its builder.
func TestNoMCPToolReachesKeyset(t *testing.T) {
	t.Parallel()
	for _, tool := range servedTools(t) {
		text, err := json.Marshal(tool)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(text)), "keyset") {
			t.Errorf("tool %s speaks of key sets: %s", tool.Name, text)
		}
	}

	refs, declared := sourceReferences(t, "../../..", "src/mcp")
	cliRefs, _ := sourceReferences(t, "../../..", "src/mcp", "src/cli")
	server := append(declared["src/mcp"], declared["src/mcp/cmd/sshgate-mcp"]...)
	for _, name := range []string{"KeysetCommand", "KeysetCeremony", "BuildKeysetChange"} {
		if path := referencePath(refs, server, name); path != nil {
			t.Errorf("the MCP server reaches %s: %s", name, strings.Join(path, " > "))
		}
		// The same search finds the way from the CLI, so it is not blind.
		if referencePath(cliRefs, []string{"runKeyset"}, name) == nil {
			t.Errorf("no way from the CLI to %s: this test no longer sees calls", name)
		}
	}
	if referencePath(refs, server, "newSyncJob") == nil {
		t.Error("no way from the MCP server to newSyncJob: this test no longer sees calls")
	}
}

func servedTools(t *testing.T) []*mcpsdk.Tool {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	toServer, clientOut := io.Pipe()
	toClient, serverOut := io.Pipe()
	served := make(chan error, 1)
	go func() {
		srv := &mcp.Server{Runner: &tools.Runner{}, Logger: log.New(io.Discard, "", 0)}
		served <- srv.Serve(ctx, toServer, serverOut)
	}()
	t.Cleanup(func() {
		cancel()
		_ = clientOut.Close()
		_ = serverOut.Close()
		<-served
	})
	session, err := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "keyset-test", Version: "0"}, nil).
		Connect(ctx, &mcpsdk.IOTransport{Reader: toClient, Writer: clientOut}, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) < 10 {
		t.Fatalf("only %d tools", len(list.Tools))
	}
	return list.Tools
}

// sourceReferences maps every function, method and package variable of the
// trees to all names its code uses, and lists the names by directory.
// Names stand for every declaration that has them, so the graph can only have
// too many edges, never miss a call, a method value or a callback.
func sourceReferences(t *testing.T, root string, trees ...string) (refs map[string]map[string]bool, declared map[string][]string) {
	t.Helper()
	refs, declared = map[string]map[string]bool{}, map[string][]string{}
	for _, tree := range trees {
		err := filepath.WalkDir(filepath.Join(root, tree), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			dir, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return err
			}
			add := func(name string, code ast.Node) {
				declared[filepath.ToSlash(dir)] = append(declared[filepath.ToSlash(dir)], name)
				if refs[name] == nil {
					refs[name] = map[string]bool{}
				}
				ast.Inspect(code, func(n ast.Node) bool {
					if id, ok := n.(*ast.Ident); ok {
						refs[name][id.Name] = true
					}
					return true
				})
			}
			for _, decl := range file.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					add(decl.Name.Name, decl)
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						if v, ok := spec.(*ast.ValueSpec); ok {
							for _, name := range v.Names {
								add(name.Name, v)
							}
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return refs, declared
}

// referencePath is one way from any of the names to target, or nil.
func referencePath(refs map[string]map[string]bool, from []string, target string) []string {
	parent := map[string]string{}
	queue := []string{}
	for _, name := range from {
		if _, seen := parent[name]; !seen {
			parent[name] = ""
			queue = append(queue, name)
		}
	}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if name == target {
			var path []string
			for ; name != ""; name = parent[name] {
				path = append([]string{name}, path...)
			}
			return path
		}
		for next := range refs[name] {
			if _, seen := parent[next]; !seen {
				parent[next] = name
				queue = append(queue, next)
			}
		}
	}
	return nil
}

// Only a person at a terminal asks to put a server on the signer's list. No
// tool that the MCP server offers speaks of it, and no function of the server
// refers, over any number of steps, to what builds or sends such a request.
func TestNoToolSubmitsEnroll(t *testing.T) {
	t.Parallel()
	for _, tool := range servedTools(t) {
		text, err := json.Marshal(tool)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(text)), "enroll") {
			t.Errorf("tool %s speaks of enrolling: %s", tool.Name, text)
		}
	}

	refs, declared := sourceReferences(t, "../../..", "src/mcp")
	cliRefs, _ := sourceReferences(t, "../../..", "src/mcp", "src/cli")
	server := append(declared["src/mcp"], declared["src/mcp/cmd/sshgate-mcp"]...)
	names := []string{"ServersCommand", "EnrollAddedServer", "PlanXferKeys", "ServersCeremony", "LeaseCommand", "BuildEnrollServers", "KindEnrollServers"}
	for _, name := range names {
		if path := referencePath(refs, server, name); path != nil {
			t.Errorf("the MCP server reaches %s: %s", name, strings.Join(path, " > "))
		}
	}
	// The same search finds the ways of the person's commands, so it is not blind.
	for from, reached := range map[string][]string{
		"runXferRegister": {"PlanXferKeys", "BuildEnrollServers", "KindEnrollServers"},
		"runXferRotate":   {"PlanXferKeys", "BuildEnrollServers", "KindEnrollServers"},
		"runServers":      {"ServersCommand", "ServersCeremony", "LeaseCommand", "BuildEnrollServers", "KindEnrollServers"},
		"runAdd":          {"EnrollAddedServer", "ServersCeremony", "BuildEnrollServers", "KindEnrollServers"},
	} {
		for _, name := range reached {
			if referencePath(cliRefs, []string{from}, name) == nil {
				t.Errorf("no way from %s to %s: this test no longer sees calls", from, name)
			}
		}
	}
	// It also finds a tool that starts to use one of them.
	for _, tool := range []string{"RevokeServer", "ListServers", "RequestGrant"} {
		if referencePath(refs, server, tool) == nil {
			t.Fatalf("the MCP server doesn't reach its tool %s", tool)
		}
		for _, name := range names[:6] {
			had := refs[tool][name]
			refs[tool][name] = true
			if referencePath(refs, server, name) == nil || referencePath(refs, server, "KindEnrollServers") == nil && name != "ServersCeremony" && name != "LeaseCommand" {
				t.Errorf("%s uses %s, and this test doesn't see it", tool, name)
			}
			if !had {
				delete(refs[tool], name)
			}
		}
	}
}
