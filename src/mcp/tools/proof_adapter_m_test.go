//go:build linux

package tools

import (
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut"
	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut/harness"
)

const mcpProofPackage = "./src/mcp/tools"

// mcpProofCases is a literal copy of the confine manifest's cases for this
// package (proofCasesPhase4); TestMCPProofCasesMatchManifest keeps the two
// equal so the jail runner's manifest check and these legs cannot drift apart.
func mcpProofCases() []harness.Case {
	var cases []harness.Case
	add := func(name, kind, mode string, modes, obligations, markers []string) {
		cases = append(cases, harness.Case{
			Name: name, Package: mcpProofPackage, Kind: kind, Mode: mode, Modes: modes, ABIs: []string{"native", "abi1"},
			Names:       map[string]string{"native": "TestJailMatrixM/native/" + name, "abi1": "TestJailMatrixM/abi1/" + name},
			Obligations: obligations, Markers: markers,
		})
	}
	add("M-NET-CACHED-OLD-GATE", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	add("M-NET-CACHED-OLD-GATE-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	add("M-NET-PIN-REMOVED-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:ran-unconfined"})
	add("M-NET-PIN-REMOVED-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	add("M-NET-LANE2-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:lane2-ran"})
	add("M-NET-LANE2-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	for _, name := range []string{"M-REVEAL-NET-ALLOW", "M-REVEAL-NET-DENY", "M-REVEAL-NET-PIN-REMOVED", "M-REVEAL-NET-OLD-GATE", "M-REVEAL-NET-ABSENT"} {
		add(name, "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	}
	return cases
}

// mcpHooks are the gate protections whose jailmut mutation may show an effect
// through the MCP end-to-end M-legs.
var mcpHooks = []string{"P-G-ENVELOPE-EXPECT-NET", "P-G-NET-DAEMON-READ", "P-G-CONFINE-REQUIRED"}

type mcpProof struct {
	t        *testing.T
	abi      string
	caseDef  harness.Case
	done     map[string]bool
	markers  []string
	finished bool
}

func newMCPProof(t *testing.T, name string) *mcpProof {
	t.Helper()
	cases := mcpProofCases()
	index := slices.IndexFunc(cases, func(c harness.Case) bool { return c.Name == name })
	if index < 0 {
		t.Fatalf("SETUP: unknown MCP proof %s", name)
	}
	c := cases[index]
	abi := ""
	for _, part := range strings.Split(t.Name(), "/") {
		if slices.Contains(c.ABIs, part) {
			if abi != "" {
				t.Fatal("SETUP: ambiguous proof ABI")
			}
			abi = part
		}
	}
	if abi == "" || c.Names[abi] != t.Name() {
		t.Fatalf("SETUP: proof %s runs as %s", name, t.Name())
	}
	p := &mcpProof{t: t, abi: abi, caseDef: c, done: map[string]bool{}}
	t.Cleanup(func() {
		if !p.finished {
			t.Error("SETUP: proof not finished")
		}
	})
	return p
}

func (p *mcpProof) Control(name string, valid bool) { p.t.Helper(); p.complete("control:"+name, valid) }
func (p *mcpProof) Jailed(name string, valid bool)  { p.t.Helper(); p.complete("jailed:"+name, valid) }
func (p *mcpProof) Observed(name string, valid bool) {
	p.t.Helper()
	p.complete("observe:"+name, valid)
}

func (p *mcpProof) complete(key string, valid bool) {
	p.t.Helper()
	if p.finished || !slices.Contains(p.caseDef.Obligations, key) || p.done[key] {
		p.t.Fatalf("SETUP: invalid or duplicate obligation %s", key)
	}
	if !valid {
		p.t.Fatalf("SETUP: %s failed", key)
	}
	p.done[key] = true
}

func (p *mcpProof) Effect(assertion string, observed bool) {
	marker := "EFFECT:" + assertion
	if observed && !slices.Contains(p.markers, marker) {
		p.markers = append(p.markers, marker)
	}
}

func (p *mcpProof) Finish() {
	p.t.Helper()
	if p.finished {
		p.t.Fatal("SETUP: duplicate proof finalization")
	}
	for _, key := range p.caseDef.Obligations {
		if !p.done[key] {
			p.t.Fatalf("SETUP: unfinished obligation %s", key)
		}
	}
	if p.t.Failed() {
		return
	}
	mutated := slices.ContainsFunc(mcpHooks, jailmut.On)
	if len(p.markers) > 0 && !mutated {
		p.t.Fatalf("protection effects observed in a normal build: %v", p.markers)
	}
	slices.Sort(p.markers)
	line := "PROOF-COMPLETE " + p.caseDef.Name + " " + p.abi + " markers=" + strings.Join(p.markers, ",")
	record, err := harness.ParseProof(line)
	if err != nil {
		p.t.Fatal(err)
	}
	if err := harness.CheckProof(p.caseDef, record, os.Getuid() == 0, os.Getenv("SSHGATE_JAIL_CI") == "1"); err != nil {
		p.t.Fatal(err)
	}
	p.finished = true
	p.t.Log(line)
}

func TestMCPProofCasesMatchManifest(t *testing.T) {
	if err := harness.ValidateCases(mcpProofCases()); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command("go", "test", "-count=1", "-run", "^TestProofCasesJSON$", "-v", "../../gate/confine").CombinedOutput()
	if err != nil {
		t.Fatalf("read the confine manifest: %v\n%s", err, output)
	}
	var manifest []harness.Case
	for _, line := range strings.Split(string(output), "\n") {
		if data, ok := strings.CutPrefix(line, "JAIL-PROOF-CASES "); ok {
			if err := json.Unmarshal([]byte(data), &manifest); err != nil {
				t.Fatal(err)
			}
		}
	}
	var ours []harness.Case
	for _, c := range manifest {
		if c.Package == mcpProofPackage {
			ours = append(ours, c)
		}
	}
	if !reflect.DeepEqual(ours, mcpProofCases()) {
		t.Fatalf("manifest cases for %s:\n%+v\nadapter copy:\n%+v", mcpProofPackage, ours, mcpProofCases())
	}
}
