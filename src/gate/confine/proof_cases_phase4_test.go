package confine

import "github.com/karthikeyan5/sshgate/src/gate/confine/jailmut/harness"

func proofCasesPhase4() []harness.Case {
	var cases []harness.Case
	add := gateCaseAdder(&cases, "Phase4")
	for _, name := range []string{"U-EnvelopeParse", "U-EnvelopeFlags", "U-EnvelopeExpectNet", "U-DaemonReadNetRefused"} {
		add(name, "Unit", "", nil, []string{"control:decision"}, []string{"EFFECT:decision"}, nil)
	}
	add("G-ENVELOPE-GRAMMAR", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:agent-bytes"}, nil)
	add("G-ENVELOPE-NO-NET-UNPINNED", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:connected"}, nil)
	add("G-ENVELOPE-NO-NET-DENY", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:connected"}, nil)
	add("G-ENVELOPE-PIN-SNAPSHOT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:ran-without-network"}, nil)
	add("G-NET-LANE2-AVAILABLE", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:lane2-ran"}, nil)
	add("G-NET-LANE2-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:lane2-ran"}, nil)
	add("G-NET-LANE2-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-NET-NO-FALLBACK-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-NET-GRANT-CONNECT", "Execution", "Execute", nil, []string{"jailed:connect", "observe:listener"}, nil, nil)
	add("G-ENVELOPE-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:ran-unconfined"}, nil)
	add("G-ENVELOPE-NET-ALLOW", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-ENVELOPE-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-ENVELOPE-NEW-GATE", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-ENVELOPE-OLD-GATE", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil, nil)
	add("G-ENVELOPE-UNMET", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:facility", "jailed:probe", "observe:effects"}, []string{"ABORT:selfcheck", "EFFECT:fuse-ioctl"}, []string{"fuse-unavailable"})
	addMCP := func(name, kind, mode string, modes, obligations, markers []string) {
		cases = append(cases, harness.Case{
			Name: name, Package: "./src/mcp/tools", Kind: kind, Mode: mode, Modes: modes, ABIs: []string{"native", "abi1"},
			Names:       map[string]string{"native": "TestJailMatrixM/native/" + name, "abi1": "TestJailMatrixM/abi1/" + name},
			Obligations: obligations, Markers: markers,
		})
	}
	addMCP("M-NET-CACHED-OLD-GATE", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	addMCP("M-NET-CACHED-OLD-GATE-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	addMCP("M-NET-PIN-REMOVED-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:ran-unconfined"})
	addMCP("M-NET-PIN-REMOVED-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	addMCP("M-NET-LANE2-ABSENT", "Effect", "Execute", []string{"SetupAbort"}, []string{"control:effect", "jailed:attempt", "observe:effect"}, []string{"EFFECT:lane2-ran"})
	addMCP("M-NET-LANE2-ABSENT-TWIN", "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	for _, name := range []string{"M-REVEAL-NET-ALLOW", "M-REVEAL-NET-DENY", "M-REVEAL-NET-PIN-REMOVED", "M-REVEAL-NET-OLD-GATE", "M-REVEAL-NET-ABSENT"} {
		addMCP(name, "Execution", "Execute", nil, []string{"jailed:attempt", "observe:effect"}, nil)
	}
	return cases
}
