// Package main implements the Phase 6/7 matrix, probe, provisioning, receipt,
// collection, and read-safe closure harness (read-jail-p6-p7-plan.md §§4-9).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	if err := runCLI(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runCLI(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: jailmatrix <run|check-closure|verify-provisioning|collect> [flags]")
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "run":
		return cmdRun(rest, stdout, stderr)
	case "check-closure":
		return cmdCheckClosure(rest, stdout)
	case "verify-provisioning":
		return cmdVerifyProvisioning(rest, stdout)
	case "collect":
		return cmdCollect(rest, stdout)
	default:
		return fmt.Errorf("jailmatrix: unknown subcommand %q", sub)
	}
}

func cmdRun(args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configID := fs.String("config", "", "matrix configuration ID")
	probeID := fs.String("probe", "", "P6.0 probe ID from tests/testdata/p60-probes.json")
	evidenceDir := fs.String("evidence", "", "fresh evidence directory for this invocation")
	probesPath := fs.String("probes-manifest", "tests/testdata/p60-probes.json", "path to p60-probes.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		return errors.New("jailmatrix run: missing command after --")
	}
	if *evidenceDir == "" {
		return errors.New("jailmatrix run: --evidence is required")
	}
	var wantRoots, wantLeaves []string
	if *probeID != "" {
		pm, err := loadProbeManifest(*probesPath)
		if err != nil {
			return err
		}
		found := false
		for _, p := range pm.Probes {
			if p.ID == *probeID {
				found = true
				wantRoots = []string{p.Root}
				wantLeaves = append([]string(nil), p.Leaves...)
				break
			}
		}
		if !found {
			return fmt.Errorf("jailmatrix run: unknown probe %q", *probeID)
		}
	}
	res, err := executeOuterJSONCommand(outerRunSpec{
		ConfigID:    *configID,
		ProbeID:     *probeID,
		EvidenceDir: *evidenceDir,
		Command:     cmdArgs,
		WantRoots:   wantRoots,
		WantLeaves:  wantLeaves,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "jailmatrix run: OK config=%s probe=%s leaves_passed=%d evidence=%s\n",
		*configID, *probeID, len(res.LeavesPassed), res.EvidenceDir)
	return nil
}

func cmdCheckClosure(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("check-closure", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "path to read-safe closure bundle JSON")
	wantSHA := fs.String("sha256", "", "expected hex SHA-256 of the closure bundle")
	fstypesPath := fs.String("fstypes-source", "src/gate/confine/fstypes_linux.go", "path to fstypes_linux.go")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bundlePath == "" || *wantSHA == "" {
		return errors.New("check-closure: --bundle and --sha256 are required")
	}
	data, err := os.ReadFile(*bundlePath)
	if err != nil {
		return fmt.Errorf("check-closure: read bundle: %w", err)
	}
	sum := sha256.Sum256(data)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != strings.ToLower(strings.TrimSpace(*wantSHA)) {
		return fmt.Errorf("check-closure: bundle sha256 mismatch: got %s want %s", gotSHA, *wantSHA)
	}
	var bundle ReadSafeClosureBundle
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil {
		return fmt.Errorf("check-closure: decode bundle: %w", err)
	}
	codeList, err := parseReadSafeFstypesFromSource(*fstypesPath)
	if err != nil {
		return err
	}
	if err := ValidateReadSafeClosure(bundle, codeList, currentGitSHA()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "check-readsafe-closure: OK types=%d bundle_sha256=%s\n", len(codeList), gotSHA)
	return nil
}

func cmdVerifyProvisioning(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("verify-provisioning", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "tests/testdata/jail-provision-inputs.json", "provisioning manifest")
	artifactPath := fs.String("artifact", "", "local downloaded artifact path to verify")
	expectedSHA := fs.String("sha256", "", "expected hex SHA-256")
	if err := fs.Parse(args); err != nil {
		return err
	}
	m, err := loadProvisionInputs(*manifestPath)
	if err != nil {
		return err
	}
	if err := validateProvisionInputs(m); err != nil {
		return err
	}
	if *artifactPath != "" {
		if err := VerifyArtifactBeforeUse(*artifactPath, *expectedSHA); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "verify-provisioning: OK go=%s images=%d\n", m.GoVersion, len(m.Images))
	return nil
}

func cmdCollect(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	receiptPath := fs.String("receipt", "", "path to receipt JSON")
	sourceRoot := fs.String("source-root", "", "directory containing receipt-indexed artifacts")
	exportDir := fs.String("export-dir", "", "fresh destination directory (created 0700, files 0600)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *receiptPath == "" || *sourceRoot == "" || *exportDir == "" {
		return errors.New("collect: --receipt, --source-root, and --export-dir are required")
	}
	rep, err := ExportVerifiedArtifacts(*receiptPath, *sourceRoot, *exportDir)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "collect: OK exported=%d dir=%s manifest_sha256=%s\n",
		rep.ExportedCount, filepath.Clean(*exportDir), rep.ExportManifestSHA256)
	return nil
}
