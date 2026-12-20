//go:build linux

package executor

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const faultpointPath = "github.com/karthikeyan5/sshgate/internal/faultpoint"

// Ruling 23: a cut name is a literal, so release builds keep no residue of it.
// The production set is exactly faultCuts, and the README names each one.
func TestFaultCutsAreLiteral(t *testing.T) {
	t.Parallel()
	found := map[string]bool{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "testdata" {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		name := ""
		for _, spec := range file.Imports {
			if spec.Path.Value == strconv.Quote(faultpointPath) {
				name = "faultpoint"
				if spec.Name != nil {
					name = spec.Name.Name
				}
			}
		}
		if name == "" {
			return nil
		}
		calls := map[ast.Expr]bool{}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !isIdent(selector.X, name) || selector.Sel.Name != "Exit" && selector.Sel.Name != "Error" {
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Errorf("%s: %s cut name is not a string literal", path, selector.Sel.Name)
				return true
			}
			cut, _ := strconv.Unquote(literal.Value)
			found[cut] = true
			calls[call.Fun] = true
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			if selector, ok := n.(*ast.SelectorExpr); ok && isIdent(selector.X, name) && !calls[selector] {
				t.Errorf("%s: faultpoint.%s is used other than as a literal cut", path, selector.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for cut := range found {
		got = append(got, cut)
	}
	want := slices.Clone(faultCuts)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("production cuts = %q; want %q", got, want)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range faultCuts {
		if !bytes.Contains(readme, []byte("`"+cut+"`")) {
			t.Errorf("README does not name %s", cut)
		}
	}
}

func isIdent(expr ast.Expr, name string) bool {
	ident, ok := expr.(*ast.Ident)
	return ok && ident.Name == name
}

// Ruling 23's release proof for the executor binary. The tagged build is the
// positive control: the cuts sit in the binary's reachable code, so their
// absence from the release build is not vacuous. Builds are unstripped.
func TestExecutorReleaseBuildCarriesNoCuts(t *testing.T) {
	t.Parallel()
	residue := append([]string{"SSHGATE_TEST_FAULT"}, faultCuts...)
	for _, tc := range []struct {
		name, tags string
	}{{"release", ""}, {"tagged", "sshgate_faults"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			binary := filepath.Join(t.TempDir(), "sshgate-executor")
			build := exec.Command("go", "build", "-tags="+tc.tags, "-ldflags=", "-buildvcs=false", "-o", binary, "./cmd/sshgate-executor")
			if out, err := build.CombinedOutput(); err != nil {
				t.Fatalf("build: %v: %s", err, out)
			}
			symbols, err := exec.Command("go", "tool", "nm", binary).CombinedOutput()
			if err != nil {
				t.Fatalf("nm: %v: %s", err, symbols)
			}
			body, err := os.ReadFile(binary)
			if err != nil {
				t.Fatal(err)
			}
			linked := bytes.Contains(symbols, []byte("/internal/faultpoint.Exit"))
			if tc.tags == "" {
				if bytes.Contains(symbols, []byte("/internal/faultpoint.")) {
					t.Error("release binary links faultpoint")
				}
				for _, s := range residue {
					if bytes.Contains(body, []byte(s)) {
						t.Errorf("release binary carries %q", s)
					}
				}
				return
			}
			if !linked {
				t.Error("tagged binary does not link faultpoint.Exit")
			}
			for _, s := range residue {
				if !bytes.Contains(body, []byte(s)) {
					t.Errorf("tagged binary lacks %q", s)
				}
			}
		})
	}
}
