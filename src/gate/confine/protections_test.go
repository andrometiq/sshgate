package confine

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut/harness"
)

type prot = harness.Protection

var registry = completeRegistry()

func p12Leg(name, marker string) harness.Leg {
	leg := harness.Leg{Name: name, Package: "./src/gate/confine", Names: map[string]string{"native": "TestJailMatrixP12/native/" + name, "abi1": "TestJailMatrixP12/abi1/" + name}}
	if marker != "" {
		leg.Markers = []string{marker}
	}
	return leg
}

func p12Registry() []prot {
	var protections []prot
	add := func(id, site string, legs ...harness.Leg) {
		protections = append(protections, prot{ID: id, Site: site, Class: "single", DirectLeg: legs[0].Name, MutationSets: []harness.MutationSet{{IDs: []string{id}, Legs: legs}}})
	}
	add("P-SPEC", "decodeSpec / Spec.validate", p12Leg("L-SPEC-REJECT", "MUTATION-EFFECT reached-exec"))
	nsLegs := []harness.Leg{}
	for _, name := range []string{"L-NSVERIFY-user", "L-NSVERIFY-mnt", "L-NSVERIFY-pid", "L-NSVERIFY-ipc", "L-FAULT-nsverify"} {
		nsLegs = append(nsLegs, p12Leg(name, "MUTATION-EFFECT reached-exec"))
	}
	nsLegs = append(nsLegs, p12Leg("L-HOSTMOUNTS-UNCHANGED", "MUTATION-ABORT private"))
	executor := harness.Leg{Markers: []string{"MUTATION-ABORT private"}, Name: "L-NSVERIFY", Package: "./src/gate", Names: map[string]string{"native": "TestExecWithRedactionConfineNSVerify/native/L-NSVERIFY", "abi1": "TestExecWithRedactionConfineNSVerify/abi1/L-NSVERIFY"}}
	nsLegs = append(nsLegs, executor)
	add("P-NSVERIFY", "RunWorker before setupMounts", nsLegs...)
	for _, stage := range []string{"spec", "cmdread", "mounts", "nnp", "caps", "rlimits", "landlock", "seccomp", "fds", "cwd", "session", "selfcheck", "exec"} {
		legs := []harness.Leg{p12Leg("L-FAULT-"+stage, "MUTATION-EFFECT reached-exec")}
		if stage == "cmdread" {
			legs = append(legs, p12Leg("L-INJECT-ERRNO", "MUTATION-EFFECT reached-exec"))
		}
		if stage == "fds" {
			leg := p12Leg("L-FAULT-fds-ENOSYS", "MUTATION-EFFECT reached-exec")
			for abi := range leg.Names {
				leg.Names[abi] = "TestJailMatrixP14/" + abi + "/" + leg.Name
			}
			legs = append(legs, leg)
		}
		if stage == "caps" {
			root := p12Leg("L-ROOT-STATE", "")
			root.Root = true
			legs = append(legs, root)
		}
		if stage == "rlimits" {
			root := p12Leg("L-ROOT-NPROC", "")
			root.Root = true
			legs = append(legs, root)
		}
		if stage == "mounts" {
			root := p12Leg("L-ROOT-PROC", "")
			root.Root = true
			root.CIOnly = true
			legs = append(legs, root)
		}
		add("P-FAULT-"+stage, "RunWorker "+stage+" error check", legs...)
	}
	add("P-SC-TSYNC", "installSeccomp positive return check", p12Leg("L-FAULT-tsync", "MUTATION-EFFECT reached-exec"))
	add("P-SC-META", "metadata syscalls and generic fileattr ioctls", p12Leg("L-SCRATCH-META", "MUTATION-EFFECT metadata"), p12Leg("L-FILEATTR-ERRNO", "MUTATION-EFFECT fileattr-errno"), p15Leg("L-META-ERRNO", "MUTATION-EFFECT errno"))
	protections[len(protections)-1].Class = "multi"
	mqErrno := p12Leg("L-MQUEUE-ERRNO", "MUTATION-EFFECT mq-errno")
	mqCover := p12Leg("L-MQUEUE", "")
	for _, leg := range []*harness.Leg{&mqErrno, &mqCover} {
		for abi, name := range leg.Names {
			leg.Names[abi] = strings.Replace(name, "TestJailMatrixP12", "TestJailMatrixP14", 1)
		}
	}
	add("P-MQ", "POSIX mqueue syscall denies", mqErrno, mqCover)
	protections[len(protections)-1].Class = "multi"
	add("P-LL-REQUIRED", "applyLandlock ABI floor", p12Leg("L-LL-REQUIRED", "MUTATION-ABORT selfcheck"))
	return append(protections, statusRegistry()...)
}

// Filled alongside the literal non-allow seccomp lists when those rows are hooked.
var mutationSeccompRows = strings.Fields(pinnedDeny + " " + pinnedEnosys + " " + pinnedFilters)

func TestMutationRegistryJSON(t *testing.T) {
	if err := harness.Validate(registry); err != nil {
		t.Fatal(err)
	}
	// The memfd markers came from the probe: a failed probe is an
	// infrastructure failure, so the harness refuses rather than judges.
	if _, err := memfdProbeOnce(); err != nil {
		t.Fatalf("infrastructure: %v", err)
	}
	data, err := json.Marshal(registry)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("JAILMUT-REGISTRY %s\n", data)
}

func TestRegistryMatchesHooks(t *testing.T) {
	hooks := map[string]bool{}
	hasGeneratedHook := false
	err := filepath.WalkDir("..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		tree, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		aliases := map[string]bool{}
		for _, imp := range tree.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasSuffix(value, "/confine/jailmut") {
				name := "jailmut"
				if imp.Name != nil {
					name = imp.Name.Name
				}
				if name == "." || name == "_" {
					t.Errorf("%s: mutation imports must be named", path)
				}
				aliases[name] = true
			}
		}
		ast.Inspect(tree, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "On" {
				return true
			}
			ident, ok := selector.X.(*ast.Ident)
			if !ok || !aliases[ident.Name] {
				return true
			}
			if len(call.Args) != 1 {
				t.Errorf("%s: malformed mutation hook", path)
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				expression, ok := call.Args[0].(*ast.BinaryExpr)
				if !ok {
					t.Errorf("%s: nonliteral mutation hook", path)
					return true
				}
				hasGeneratedHook = true
				prefix, ok := expression.X.(*ast.BasicLit)
				row, rowOK := expression.Y.(*ast.SelectorExpr)
				rowName := ""
				if rowOK {
					if ident, ok := row.X.(*ast.Ident); ok {
						rowName = ident.Name
					}
				}
				if !ok || prefix.Value != `"P-SC-"` || expression.Op != token.ADD || !rowOK || rowName != "row" || row.Sel.Name != "name" || len(mutationSeccompRows) == 0 {
					t.Errorf("%s: unknown generated mutation hook", path)
				}
				return true
			}
			id, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Error(err)
			} else {
				hooks[id] = true
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mutationSeccompRows) > 0 && !hasGeneratedHook {
		t.Fatal("seccomp mutation rows without generated hook")
	}
	for _, row := range mutationSeccompRows {
		hooks["P-SC-"+row] = true
	}
	var got, want []string
	for id := range hooks {
		got = append(got, id)
	}
	for _, p := range registry {
		want = append(want, p.ID)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hooks %v != registry %v", got, want)
	}
	if err := harness.Validate(registry); err != nil {
		t.Fatal(err)
	}
}

// legFile is one test file of a leg's package, parsed once: whether it is a
// jail_e2e file, the literal names it passes to Run, and per function the
// string literals it holds and whether it calls Run.
type legFile struct {
	base      string
	jailE2E   bool
	runNames  map[string]bool
	functions []legFunction
}

type legFunction struct {
	literals map[string]bool
	hasRun   bool
}

// legFiles parses every test file in directory once.
func legFiles(t *testing.T, directory string) []legFile {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(directory, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	var files []legFile
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := parser.ParseFile(token.NewFileSet(), path, data, 0)
		if err != nil {
			t.Fatal(err)
		}
		file := legFile{base: filepath.Base(path), jailE2E: isJailE2E(data), runNames: map[string]bool{}}
		for _, decl := range tree.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			item := legFunction{literals: map[string]bool{}}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
					value, _ := strconv.Unquote(literal.Value)
					item.literals[value] = true
				}
				if call, ok := node.(*ast.CallExpr); ok {
					if selector, ok := call.Fun.(*ast.SelectorExpr); ok && selector.Sel.Name == "Run" {
						item.hasRun = true
					}
				}
				return true
			})
			file.functions = append(file.functions, item)
		}
		ast.Inspect(tree, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Run" {
				return true
			}
			if literal, ok := call.Args[0].(*ast.BasicLit); ok {
				if name, err := strconv.Unquote(literal.Value); err == nil {
					file.runNames[name] = true
				}
			}
			return true
		})
		files = append(files, file)
	}
	return files
}

func TestRegistryLegsExist(t *testing.T) {
	// Each package's test files are parsed once, not once per leg.
	packages := map[string][]legFile{}
	for _, p := range registry {
		for _, set := range p.MutationSets {
			for _, leg := range set.Legs {
				directory := leg.Package
				const module = "github.com/karthikeyan5/sshgate/"
				directory = strings.TrimPrefix(directory, module)
				if !strings.HasPrefix(directory, "./") && !strings.HasPrefix(directory, "src/") {
					t.Fatalf("%s: package must be repository-relative: %s", leg.Name, leg.Package)
				}
				directory = filepath.Join("../../..", directory)
				files, ok := packages[directory]
				if !ok {
					files = legFiles(t, directory)
					packages[directory] = files
				}
				family, variant, nested := strings.Cut(leg.Name, "/")
				found := false
				for _, file := range files {
					// The executor baseline runs without jail_e2e; its namespace proof is shared with mutation runs.
					executorProof := leg.Package == "./src/gate" && leg.Name == "L-NSVERIFY" && file.base == "executor_confine_test.go"
					if !strings.HasPrefix(leg.Name, "U-") && !file.jailE2E && !executorProof {
						continue
					}
					if nested {
						for _, function := range file.functions {
							if function.literals[family+"/"] && function.literals[variant] && function.hasRun {
								found = true
							}
						}
					}
					if file.runNames[leg.Name] {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: missing literal subtest %s in %s e2e files", p.ID, leg.Name, leg.Package)
				}
			}
		}
	}
}

func isJailE2E(data []byte) bool {
	for _, line := range strings.Split(string(data), "\n") {
		if constraint.IsGoBuild(line) {
			expression, err := constraint.Parse(line)
			if err != nil {
				return false
			}
			// A tagged e2e file must require jail_e2e, whatever the host constraint.
			return !expression.Eval(func(tag string) bool { return tag != "jail_e2e" }) && expression.Eval(func(string) bool { return true })
		}
		if strings.HasPrefix(line, "package ") {
			break
		}
	}
	return false
}
