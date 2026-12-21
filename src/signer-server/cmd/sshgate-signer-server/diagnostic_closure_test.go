package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// closureFile is one non-test source file of an in-module package in this
// binary's dependency closure. Path honours SSHGATE_TEST_SOURCE_OVERLAY.
type closureFile struct{ ImportPath, Name, Path string }

func closureFiles(t *testing.T) []closureFile {
	t.Helper()
	args := []string{"list", "-deps", "-json"}
	overlay := struct{ Replace map[string]string }{}
	// Go overlays affect compilation, not runtime source reads.
	if path := os.Getenv("SSHGATE_TEST_SOURCE_OVERLAY"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &overlay); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-overlay", path)
	}
	args = append(args, ".")
	output, err := exec.Command("go", args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(output))
	var files []closureFile
	for {
		var pkg struct {
			ImportPath, Dir   string
			GoFiles, CgoFiles []string
		}
		err := decoder.Decode(&pkg)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(pkg.ImportPath, moduleRoot) {
			continue
		}
		for _, name := range append(pkg.GoFiles, pkg.CgoFiles...) {
			path := filepath.Join(pkg.Dir, name)
			if replacement, ok := overlay.Replace[path]; ok {
				path = replacement
			}
			files = append(files, closureFile{pkg.ImportPath, name, path})
		}
	}
	return files
}

const moduleRoot = "github.com/karthikeyan5/sshgate/"

func checkHostedDiagnosticClosure(t *testing.T) {
	t.Helper()
	transports := 0
	for _, f := range closureFiles(t) {
		if !hostedDiagnosticPackage(f.ImportPath) {
			continue
		}
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f.Path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		allowed := f.ImportPath == moduleRoot+"src/signer-server/cmd/sshgate-signer-server" && f.Name == "main.go"
		count, violations := diagnosticViolations(file, allowed)
		transports += count
		for _, pos := range violations {
			t.Errorf("raw stderr access on signer-server dependency path: %s", fs.Position(pos))
		}
	}
	if transports != 1 {
		t.Fatalf("process transport constructions = %d, want 1", transports)
	}
}

// Custody control diagnostics (custody.go) and local handlers (daemon.go,
// daemon_approvals.go, socket.go) are unreachable from signer-server, per gap
// ruling 6. A dependency source scan cannot distinguish their unreachable paths
// from shared signing code, so inspect only the hosted front-end packages.
func hostedDiagnosticPackage(path string) bool {
	const root = moduleRoot
	return path == root+"src/signer-server" || path == root+"pkg/signerkit/hosted" || strings.HasPrefix(path, root+"pkg/signerkit/hosted/") || strings.HasPrefix(path, root+"src/signer-server/")
}

// Inspect direct stderr access, including aliases and literal fd-2 writes.
func diagnosticViolations(file *ast.File, allowTransport bool) (int, []token.Pos) {
	imports := map[string]string{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		name := filepath.Base(path)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		imports[name] = path
	}
	allowed := map[ast.Node]bool{}
	if allowTransport {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			fun, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || fun.Sel.Name != "NewProcessAuditSink" {
				return true
			}
			pkg, ok := fun.X.(*ast.Ident)
			if ok && imports[pkg.Name] == "github.com/karthikeyan5/sshgate/pkg/signerkit/hosted" {
				if arg, ok := call.Args[0].(*ast.SelectorExpr); ok && arg.Sel.Name == "Stderr" {
					if pkg, ok := arg.X.(*ast.Ident); ok && imports[pkg.Name] == "os" {
						allowed[arg] = true
					}
				}
			}
			return true
		})
	}
	var violations []token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := node.X.(*ast.Ident); ok && node.Sel.Name == "Stderr" && !allowed[node] {
				switch imports[pkg.Name] {
				case "os", "syscall", "golang.org/x/sys/unix":
					violations = append(violations, node.Pos())
				}
			}
		case *ast.CallExpr:
			if fun, ok := node.Fun.(*ast.Ident); ok && (fun.Name == "print" || fun.Name == "println") {
				violations = append(violations, node.Pos())
			}
			if fun, ok := node.Fun.(*ast.SelectorExpr); ok && len(node.Args) > 0 {
				if pkg, ok := fun.X.(*ast.Ident); ok && (imports[pkg.Name] == "os" || imports[pkg.Name] == "syscall" || imports[pkg.Name] == "golang.org/x/sys/unix") {
					if path, ok := node.Args[0].(*ast.BasicLit); ok && path.Kind == token.STRING && (fun.Sel.Name == "Open" || fun.Sel.Name == "OpenFile" || fun.Sel.Name == "Create" || fun.Sel.Name == "WriteFile") {
						value, _ := strconv.Unquote(path.Value)
						if value == "/dev/stderr" || value == "/proc/self/fd/2" {
							violations = append(violations, node.Pos())
						}
					}
					if fd, ok := node.Args[0].(*ast.BasicLit); ok && fd.Kind == token.INT && (fun.Sel.Name == "NewFile" || fun.Sel.Name == "Write" || fun.Sel.Name == "Writev") {
						value, _ := strconv.ParseInt(fd.Value, 0, 64)
						if value == 2 {
							violations = append(violations, node.Pos())
						}
					}
				}
			}
		}
		return true
	})
	return len(allowed), violations
}

func TestDiagnosticClosureRejectsRawWriters(t *testing.T) {
	for _, body := range []string{`fmt.Fprint(o.Stderr,"bad")`, `o.Stderr.Write(nil)`, `syscall.Write(2,nil)`, `o.NewFile(2,"stderr")`, `println("bad")`, `o.OpenFile("/dev/stderr",1,0)`, `o.WriteFile("/dev/stderr",nil,0600)`} {
		source := `package fixture; import (o "os"; "fmt"; "syscall"); func f(){` + body + `}`
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, bad := diagnosticViolations(file, false); len(bad) == 0 {
			t.Errorf("raw writer accepted: %s", body)
		}
	}
}

func TestHostedDiagnosticPackageScope(t *testing.T) {
	const root = "github.com/karthikeyan5/sshgate/"
	for path, want := range map[string]bool{
		"src/signer-server":                           true,
		"src/signer-server/cmd/sshgate-signer-server": true,
		"pkg/signerkit/hosted":                        true,
		"pkg/signerkit/hosted/refapp":                 true,
		"pkg/signerkit":                               false,
		"pkg/signerkit/lifecycle":                     false,
		"pkg/signerkit/hosted-other":                  false,
		"src/signer-server-other":                     false,
	} {
		if got := hostedDiagnosticPackage(root + path); got != want {
			t.Errorf("scope %s = %v, want %v", path, got, want)
		}
	}
}

const (
	signerServerCmd = moduleRoot + "src/signer-server/cmd/sshgate-signer-server."
	hostedPkg       = moduleRoot + "pkg/signerkit/hosted."
	storePkg        = moduleRoot + "pkg/signerkit/sqlitestore."
)

// Account-table writers, the auth flows that wrap them, and the only functions
// that may call each (design §2.1): offline bootstrap, and the two handlers
// that enroll a factor after a current-TOTP proof. No HTTP route may create an
// account, set a role or enroll a first factor. Callers are named by package,
// receiver and function; a callee is any selector with the writer's name.
var accountWriterCallers = map[string][]string{
	"CreateUser":         {signerServerCmd + "bootstrapAccount"},
	"SetTOTP":            {signerServerCmd + "bootstrapAccount", hostedPkg + "AuthManager.EnrollTOTP"},
	"AddCredential":      {hostedPkg + "AuthManager.FinishRegistration"},
	"UpdateCredential":   {hostedPkg + "AuthManager.updateCredential"}, // FinishLogin/FinishStepUp sign-count update
	"DeleteCredential":   {hostedPkg + "AuthManager.DeleteCredential", hostedPkg + "HumanAPI.handleWebAuthnCredentialDelete"},
	"EnrollTOTP":         {hostedPkg + "HumanAPI.handleTOTPEnroll"},
	"FinishRegistration": {hostedPkg + "HumanAPI.handleWebAuthnRegisterFinish"},
}

// SQL that writes the account tables may appear only in the five store
// writers. The table may be quoted or schema-qualified.
var accountWriteSQL = regexp.MustCompile("(?i)\\b(insert\\s+(or\\s+\\w+\\s+)?into|replace\\s+into|update(\\s+or\\s+\\w+)?|delete\\s+from)\\s+" +
	"([\"`\\[]?\\w+[\"`\\]]?\\s*\\.\\s*)?[\"`\\[]?(users|totp_secrets|webauthn_credentials)\\b")

var accountWriteSQLFuncs = []string{
	storePkg + "DB.CreateUser", storePkg + "DB.AddCredential", storePkg + "DB.UpdateCredential", storePkg + "DB.DeleteCredential", storePkg + "DB.SetTOTP",
}

// funcOwner names a declaration as <import path>.[<receiver type>.]<name>.
func funcOwner(importPath string, fn *ast.FuncDecl) string {
	owner := importPath + "."
	if fn.Recv != nil && len(fn.Recv.List) == 1 {
		recv := fn.Recv.List[0].Type
		if star, ok := recv.(*ast.StarExpr); ok {
			recv = star.X
		}
		if index, ok := recv.(*ast.IndexExpr); ok {
			recv = index.X
		}
		if ident, ok := recv.(*ast.Ident); ok {
			owner += ident.Name + "."
		}
	}
	return owner + fn.Name.Name
}

// accountWriterViolations returns writer references and account-table SQL
// outside the allowlists, and the allowlisted functions it saw doing either.
func accountWriterViolations(importPath string, file *ast.File) (calls, sql []token.Pos, seen []string) {
	for _, decl := range file.Decls {
		owner := ""
		if fn, ok := decl.(*ast.FuncDecl); ok {
			owner = funcOwner(importPath, fn)
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if allowed, ok := accountWriterCallers[node.Sel.Name]; ok {
					if !slices.Contains(allowed, owner) {
						calls = append(calls, node.Pos())
					} else {
						seen = append(seen, node.Sel.Name+"@"+owner)
					}
				}
			case *ast.BasicLit:
				if value, err := strconv.Unquote(node.Value); node.Kind == token.STRING && err == nil && accountWriteSQL.MatchString(value) {
					if !slices.Contains(accountWriteSQLFuncs, owner) {
						sql = append(sql, node.Pos())
					} else {
						seen = append(seen, "SQL@"+owner)
					}
				}
			}
			return true
		})
	}
	return calls, sql, seen
}

func TestHostedAccountWriterClosure(t *testing.T) {
	var calls, sql int
	seen := map[string]bool{}
	for _, f := range closureFiles(t) {
		fs := token.NewFileSet()
		file, err := parser.ParseFile(fs, f.Path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		c, s, ok := accountWriterViolations(f.ImportPath, file)
		for _, pos := range c {
			t.Logf("account writer referenced outside its allowlist: %s", fs.Position(pos))
		}
		for _, pos := range s {
			t.Logf("account-table write SQL outside the store writers: %s", fs.Position(pos))
		}
		calls, sql = calls+len(c), sql+len(s)
		for _, site := range ok {
			seen[site] = true
		}
	}
	// Every allowlisted site must be reached, or the scan proved nothing.
	for name, owners := range accountWriterCallers {
		for _, owner := range owners {
			if !seen[name+"@"+owner] {
				t.Errorf("scan never reached %s in %s", name, owner)
			}
		}
	}
	for _, owner := range accountWriteSQLFuncs {
		if !seen["SQL@"+owner] {
			t.Errorf("scan never reached the SQL in %s", owner)
		}
	}
	if calls != 0 {
		t.Errorf("MUTATION-EFFECT writer-call")
	}
	if sql != 0 {
		t.Errorf("MUTATION-EFFECT writer-sql")
	}
}

func TestAccountWriterCheckFlagsFixtures(t *testing.T) {
	const hostedPath, storePath = moduleRoot + "pkg/signerkit/hosted", moduleRoot + "pkg/signerkit/sqlitestore"
	for _, tc := range []struct {
		pkg, body  string
		calls, sql int
	}{
		{hostedPath, "func (h *H) handleLogin() { h.store.CreateUser(nil, nil) }", 1, 0},
		{hostedPath, "var enroll = s.SetTOTP", 1, 0},
		{hostedPath, "func (m *AuthManager) EnrollTOTP() { m.store.SetTOTP(nil, \"\", \"\") }", 0, 0},
		{hostedPath, "func (m *Shadow) EnrollTOTP() { m.store.SetTOTP(nil, \"\", \"\") }", 1, 0},
		{hostedPath, "func EnrollTOTP() { store.SetTOTP(nil, \"\", \"\") }", 1, 0},
		{hostedPath, "func (h *HumanAPI) handleTOTPEnroll() { h.Auth.EnrollTOTP(nil, \"\", \"\") }", 0, 0},
		{hostedPath, "func (h *HumanAPI) handleSignup() { h.Auth.EnrollTOTP(nil, \"\", \"\") }", 1, 0},
		{hostedPath, "func (h *HumanAPI) handleSignup() { h.Auth.FinishRegistration(nil, \"\", \"\", \"\", nil) }", 1, 0},
		{storePath, "func (s *DB) Promote() { s.db.Exec(`update USERS set role = 'admin'`) }", 0, 1},
		{storePath, "func (s *DB) Purge() { s.db.Exec(\"DELETE FROM webauthn_credentials\") }", 0, 1},
		{storePath, "func (s *DB) Seed() { s.db.Exec(\"INSERT OR REPLACE INTO totp_secrets VALUES (1)\") }", 0, 1},
		{storePath, "func (s *DB) Swap() { s.db.Exec(\"REPLACE INTO \\\"users\\\" VALUES (1)\") }", 0, 1},
		{storePath, "func (s *DB) SetTOTP() { s.db.Exec(\"INSERT INTO totp_secrets VALUES (1)\") }", 0, 0},
		{storePath, "func (s *DB) Archive() { s.db.Exec(\"UPDATE users_archive SET x = 1\") }", 0, 0},
		{storePath, "func (s *DB) Promote() { s.db.Exec(\"UPDATE OR REPLACE users SET role = 'admin'\") }", 0, 1},
		{storePath, "func (s *DB) Seed() { s.db.Exec(\"INSERT INTO main.users VALUES (1)\") }", 0, 1},
		{storePath, "func (s *DB) Purge() { s.db.Exec(`DELETE FROM \"main\" . \"totp_secrets\"`) }", 0, 1},
		{storePath, "func (s *DB) Read() { s.db.Query(\"SELECT id FROM main.users\") }", 0, 0},
		{storePath, "func (o *Other) SetTOTP() { o.db.Exec(\"INSERT INTO totp_secrets VALUES (1)\") }", 0, 1},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "fixture.go", "package fixture\n"+tc.body, 0)
		if err != nil {
			t.Fatal(err)
		}
		if calls, sql, _ := accountWriterViolations(tc.pkg, file); len(calls) != tc.calls || len(sql) != tc.sql {
			t.Errorf("%s: calls=%d sql=%d, want %d %d", tc.body, len(calls), len(sql), tc.calls, tc.sql)
		}
	}
}
