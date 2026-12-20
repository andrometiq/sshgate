// jailmut runs the registry's mutation tests and validates their JSON events.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/karthikeyan5/sshgate/src/gate/confine/jailmut/harness"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	render := flag.String("render-json", "", "render only Output fields from an authoritative go test JSON stream")
	proofLog := flag.String("proof-log", "", "baseline test2json log (requires .status companion)")
	manifest := flag.String("check-manifest", "", "validate a jail log against the proof case table")
	mutate := flag.String("mutate", "", "select protection IDs")
	reportPath := flag.String("report", "", "write checked lane report")
	union := flag.String("union", "", "comma-separated non-root and root CI reports")
	mergeShardsFlag := flag.String("merge-shards", "", "comma-separated shard reports for one lane to merge and validate")
	shardFlag := flag.String("shard", "", "deterministic shard selector K/N (1-indexed)")
	workersFlag := flag.Int("workers", 0, "parallel workers for host-safe mutation sets (0 = auto)")
	binary := flag.String("check-binary", "", "check release build metadata")
	evidenceDir := flag.String("evidence-dir", "", "retain raw per-leg mutation evidence and hashes (also JAILMUT_EVIDENCE_DIR)")
	requireEvidence := flag.Bool("require-evidence", false, "fail if nested evidence persistence is disabled")
	flag.Parse()
	if *render != "" {
		file, err := os.Open(*render)
		if err != nil {
			return err
		}
		defer file.Close()
		return renderJSON(file, os.Stdout)
	}
	if *binary != "" {
		info, err := buildinfo.ReadFile(*binary)
		if err != nil {
			return err
		}
		for _, setting := range info.Settings {
			if setting.Key == "-tags" && strings.Contains(setting.Value, "jail_mutation") || setting.Key == "-ldflags" && strings.Contains(setting.Value, "jailmut") {
				return fmt.Errorf("mutation build setting: %s=%s", setting.Key, setting.Value)
			}
		}
		return nil
	}
	if *manifest != "" {
		cases, err := readCases()
		if err != nil {
			return err
		}
		file, err := os.Open(*manifest)
		if err != nil {
			return err
		}
		defer file.Close()
		status, statusErr := baselineStatus(*manifest)
		if statusErr != nil {
			return statusErr
		}
		_, err = harness.CheckBaseline(file, status, cases, os.Geteuid() == 0, os.Getenv("SSHGATE_JAIL_CI") == "1")
		return err
	}
	if *mergeShardsFlag != "" {
		return mergeShardReports(strings.Split(*mergeShardsFlag, ","), *proofLog, *reportPath)
	}
	registry, err := readRegistry()
	if err != nil {
		return err
	}
	if *union != "" {
		var reports []harness.Report
		for _, path := range strings.Split(*union, ",") {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var report harness.Report
			if err = json.Unmarshal(data, &report); err != nil {
				return err
			}
			reports = append(reports, report)
		}
		if err := checkUnionSourceSHAs(reports); err != nil {
			return err
		}
		if err := harness.CheckUnion(registry, reports); err != nil {
			return err
		}
		cases, err := readCases()
		if err != nil {
			return err
		}
		if err := harness.CheckCaseUnion(cases, registry, reports); err != nil {
			return err
		}
		fmt.Println("mutation phase-end union: OK")
		return nil
	}
	report := harness.Report{
		Root:      os.Geteuid() == 0,
		CI:        os.Getenv("SSHGATE_JAIL_CI") == "1",
		SourceSHA: currentSourceSHA(),
	}
	evRoot := strings.TrimSpace(*evidenceDir)
	if evRoot == "" {
		evRoot = strings.TrimSpace(os.Getenv("JAILMUT_EVIDENCE_DIR"))
	}
	if *requireEvidence && evRoot == "" {
		return errors.New("evidence persistence required (-evidence-dir or JAILMUT_EVIDENCE_DIR)")
	}
	var store *evidenceStore
	if evRoot != "" {
		store, err = newEvidenceStore(evRoot, report.Root, report.CI, *mutate)
		if err != nil {
			return err
		}
	}
	finalizeStore := func(runErr error) error {
		if store == nil {
			return runErr
		}
		finErr := store.finalize(runErr)
		if runErr != nil {
			if finErr != nil {
				return fmt.Errorf("%w (also evidence finalize failed: %v)", runErr, finErr)
			}
			return runErr
		}
		return finErr
	}
	if len(registry) == 0 {
		if *mutate != "" {
			return finalizeStore(fmt.Errorf("unknown MUTATE IDs %q: registry is empty", *mutate))
		}
		fmt.Println("test-jail-mutate: empty P1.1 registry; no protections or mutation sets ran")
	}
	sets, err := selectMutationSets(registry, *mutate)
	if err != nil {
		return finalizeStore(err)
	}
	if strings.TrimSpace(*shardFlag) != "" {
		shardIndex, shardTotal, serr := parseShardSpec(*shardFlag)
		if serr != nil {
			return finalizeStore(serr)
		}
		sets = selectShardSets(sets, shardIndex, shardTotal)
		report.ShardIndex = shardIndex
		report.ShardTotal = shardTotal
	}

	var toolsDir string
	if hasRealPackageSets(sets) {
		toolsDir, err = prebuildTestTools(sets)
		if err != nil {
			return finalizeStore(err)
		}
		defer os.RemoveAll(toolsDir)
	}

	binRoot, err := os.MkdirTemp("", "sshgate-jailmut-bins-")
	if err != nil {
		return finalizeStore(err)
	}
	if err := os.Chmod(binRoot, 0o755); err != nil {
		_ = os.RemoveAll(binRoot)
		return finalizeStore(err)
	}
	defer os.RemoveAll(binRoot)

	workers := *workersFlag
	if workers <= 0 {
		if len(sets) > 1 {
			workers = min(runtime.NumCPU(), 4)
		}
		if workers < 1 {
			workers = 1
		}
	}

	if err := runAllSets(store, sets, &report, os.Stdout, workers, binRoot, toolsDir); err != nil {
		return finalizeStore(err)
	}

	if *proofLog != "" {
		cases, err := readCases()
		if err != nil {
			return finalizeStore(err)
		}
		file, err := os.Open(*proofLog)
		if err != nil {
			return finalizeStore(err)
		}
		status, statusErr := baselineStatus(*proofLog)
		if statusErr != nil {
			file.Close()
			return finalizeStore(statusErr)
		}
		proofs, checkErr := harness.CheckBaseline(file, status, cases, report.Root, report.CI)
		closeErr := file.Close()
		if checkErr != nil {
			return finalizeStore(checkErr)
		}
		if closeErr != nil {
			return finalizeStore(closeErr)
		}
		report.Proofs = append(report.Proofs, proofs...)
	}
	sortReport(&report)
	if err := finalizeStore(nil); err != nil {
		return err
	}
	if *reportPath != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(*reportPath, append(data, '\n'), 0600)
	}
	return nil
}

func parseShardSpec(spec string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(spec), "/")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid shard %q: want K/N", spec)
	}
	k, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	n, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || n < 1 || k < 1 || k > n {
		return 0, 0, fmt.Errorf("invalid shard %q: want 1 <= K <= N", spec)
	}
	return k, n, nil
}

func setWeight(set harness.MutationSet) int {
	weight := 0
	for _, leg := range set.Legs {
		switch {
		case leg.Name == "L-LIFECYCLE":
			weight += 25
		case leg.Package == "./src/mcp/tools":
			weight += 10
		case leg.Package == "./src/gate/cmd/sshgate-gate":
			weight += 6
		case strings.HasPrefix(leg.Name, "U-") && !strings.HasPrefix(leg.Names["native"], "TestLane2WorkerJail"):
			weight += 1
		default:
			weight += 4
		}
	}
	if isHostGlobalSet(set) {
		weight += 8
	}
	if weight < 1 {
		weight = 1
	}
	return weight
}

// selectShardSets partitions sets deterministically across total shards using
// longest-processing-time-first bin packing so every shard covers a disjoint
// subset whose union equals sets verbatim.
func selectShardSets(sets []harness.MutationSet, shardIndex, shardTotal int) []harness.MutationSet {
	if shardTotal <= 1 {
		return sets
	}
	type indexedSet struct {
		idx    int
		weight int
		set    harness.MutationSet
	}
	items := make([]indexedSet, len(sets))
	for i, s := range sets {
		items[i] = indexedSet{idx: i, weight: setWeight(s), set: s}
	}
	slices.SortStableFunc(items, func(a, b indexedSet) int {
		if a.weight != b.weight {
			return b.weight - a.weight
		}
		return a.idx - b.idx
	})
	loads := make([]int, shardTotal)
	buckets := make([][]indexedSet, shardTotal)
	for _, item := range items {
		best := 0
		for s := 1; s < shardTotal; s++ {
			if loads[s] < loads[best] {
				best = s
			}
		}
		loads[best] += item.weight
		buckets[best] = append(buckets[best], item)
	}
	chosen := buckets[shardIndex-1]
	slices.SortFunc(chosen, func(a, b indexedSet) int { return a.idx - b.idx })
	out := make([]harness.MutationSet, len(chosen))
	for i, item := range chosen {
		out[i] = item.set
	}
	return out
}

func mergeShardReports(paths []string, proofLog, reportPath string) error {
	if len(paths) == 0 {
		return errors.New("merge-shards: at least one shard report is required")
	}
	var shards []harness.Report
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var r harness.Report
		if err := json.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("merge-shards: parse %s: %w", p, err)
		}
		shards = append(shards, r)
	}
	merged, err := combineShardReports(shards)
	if err != nil {
		return err
	}
	if cur := currentSourceSHA(); cur != "unknown" && merged.SourceSHA != cur {
		return fmt.Errorf("merge-shards: shard source_sha %s does not match checkout HEAD %s", merged.SourceSHA, cur)
	}
	if proofLog != "" {
		cases, err := readCases()
		if err != nil {
			return err
		}
		file, err := os.Open(proofLog)
		if err != nil {
			return err
		}
		status, statusErr := baselineStatus(proofLog)
		if statusErr != nil {
			file.Close()
			return statusErr
		}
		proofs, checkErr := harness.CheckBaseline(file, status, cases, merged.Root, merged.CI)
		closeErr := file.Close()
		if checkErr != nil {
			return checkErr
		}
		if closeErr != nil {
			return closeErr
		}
		merged.Proofs = append(merged.Proofs, proofs...)
	}
	sortReport(&merged)
	if reportPath != "" {
		data, err := json.MarshalIndent(merged, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(reportPath, append(data, '\n'), 0600); err != nil {
			return err
		}
	}
	fmt.Printf("mutation lane shard merge: OK (root=%t shards=%d outcomes=%d)\n", merged.Root, len(shards), len(merged.Outcomes))
	return nil
}

func combineShardReports(shards []harness.Report) (harness.Report, error) {
	if len(shards) == 0 {
		return harness.Report{}, errors.New("merge-shards: no shard reports provided")
	}
	first := shards[0]
	if first.ShardTotal < 1 || first.ShardTotal != len(shards) {
		return harness.Report{}, fmt.Errorf("merge-shards: got %d reports for shard_total=%d", len(shards), first.ShardTotal)
	}
	if strings.TrimSpace(first.SourceSHA) == "" || first.SourceSHA == "unknown" {
		return harness.Report{}, fmt.Errorf("merge-shards: missing valid source_sha on shard %d", first.ShardIndex)
	}
	seenShards := map[int]bool{}
	seenOutcomes := map[string]bool{}
	merged := harness.Report{
		Root:      first.Root,
		CI:        first.CI,
		SourceSHA: first.SourceSHA,
	}
	for _, s := range shards {
		if s.ShardTotal != first.ShardTotal {
			return harness.Report{}, fmt.Errorf("merge-shards: mismatched shard_total %d != %d", s.ShardTotal, first.ShardTotal)
		}
		if s.ShardIndex < 1 || s.ShardIndex > first.ShardTotal {
			return harness.Report{}, fmt.Errorf("merge-shards: invalid shard_index %d (total %d)", s.ShardIndex, first.ShardTotal)
		}
		if seenShards[s.ShardIndex] {
			return harness.Report{}, fmt.Errorf("merge-shards: duplicate shard_index %d", s.ShardIndex)
		}
		seenShards[s.ShardIndex] = true
		if s.Root != first.Root || s.CI != first.CI || s.SourceSHA != first.SourceSHA {
			return harness.Report{}, fmt.Errorf("merge-shards: shard %d metadata mismatch (root=%t/%t ci=%t/%t sha=%s/%s)",
				s.ShardIndex, s.Root, first.Root, s.CI, first.CI, s.SourceSHA, first.SourceSHA)
		}
		for _, o := range s.Outcomes {
			key := o.Set + "|" + o.ABI + "|" + o.Leg
			if seenOutcomes[key] {
				return harness.Report{}, fmt.Errorf("merge-shards: duplicate outcome %s %s %s", o.Set, o.ABI, o.Leg)
			}
			seenOutcomes[key] = true
			merged.Outcomes = append(merged.Outcomes, o)
		}
		merged.Proofs = append(merged.Proofs, s.Proofs...)
	}
	for idx := 1; idx <= first.ShardTotal; idx++ {
		if !seenShards[idx] {
			return harness.Report{}, fmt.Errorf("merge-shards: missing shard %d of %d", idx, first.ShardTotal)
		}
	}
	sortReport(&merged)
	return merged, nil
}

// checkUnionSourceSHAs enforces that when any union input report carries a
// SourceSHA, all input reports carry the same non-"unknown" SourceSHA so lanes
// from different commits cannot be combined.
func checkUnionSourceSHAs(reports []harness.Report) error {
	var want string
	for _, r := range reports {
		sha := strings.TrimSpace(r.SourceSHA)
		if sha == "unknown" {
			return errors.New("union: report has unknown source_sha")
		}
		if sha != "" && want == "" {
			want = sha
		}
	}
	if want == "" {
		return nil
	}
	for _, r := range reports {
		sha := strings.TrimSpace(r.SourceSHA)
		if sha != want {
			return fmt.Errorf("union: mismatched source_sha %q != %q", sha, want)
		}
	}
	return nil
}

func sortReport(r *harness.Report) {
	slices.SortFunc(r.Outcomes, func(a, b harness.Outcome) int {
		if c := strings.Compare(a.Set, b.Set); c != 0 {
			return c
		}
		if c := strings.Compare(a.ABI, b.ABI); c != 0 {
			return c
		}
		return strings.Compare(a.Leg, b.Leg)
	})
	slices.SortFunc(r.Proofs, func(a, b harness.ProofRecord) int {
		if c := strings.Compare(a.Leg, b.Leg); c != 0 {
			return c
		}
		if c := strings.Compare(a.ABI, b.ABI); c != 0 {
			return c
		}
		if c := strings.Compare(a.Outcome, b.Outcome); c != 0 {
			return c
		}
		if c := strings.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		return strings.Compare(strings.Join(a.Markers, ","), strings.Join(b.Markers, ","))
	})
}

// isHostGlobalSet reports whether any leg in set touches or observes host-global
// kernel/OS state (core_pattern, /proc/modules, host mountinfo, /etc/passwd,
// sync(2), loop devices, tracefs, printk) and must therefore run sequentially
// rather than concurrently with other sets on the same host.
func isHostGlobalSet(set harness.MutationSet) bool {
	for _, leg := range set.Legs {
		if isHostGlobalLeg(leg.Name) {
			return true
		}
	}
	return false
}

func isHostGlobalLeg(name string) bool {
	if strings.HasPrefix(name, "L-CRASH-") || strings.HasPrefix(name, "L-NSVERIFY") {
		return true
	}
	switch name {
	case "L-SOCKDIAG-AUTOLOAD",
		"L-SOCK-SWEEP",
		"L-SOCK-SWEEP-GRANT",
		"L-AUTOFS",
		"L-SCHED-USER",
		"L-RL-NPROC",
		"L-SC-SYNC",
		"L-SC-SYNC-ERRNO",
		"L-COVER-LOOP",
		"L-TRACEFS",
		"L-ROOT-PROC",
		"L-HOSTMOUNTS-UNCHANGED",
		"L-CLONE-USER",
		"L-CLONE-MNT",
		"G-NSDROP-MNT",
		"L-BINFMT-FIXED-CHAR":
		return true
	}
	return false
}

func hasRealPackageSets(sets []harness.MutationSet) bool {
	for _, set := range sets {
		for _, leg := range set.Legs {
			if strings.HasPrefix(leg.Package, "./src/") {
				return true
			}
		}
	}
	return false
}

func prebuildTestTools(sets []harness.MutationSet) (string, error) {
	needConfine := false
	needGate := false
	needMCP := false
	for _, set := range sets {
		for _, leg := range set.Legs {
			switch leg.Package {
			case "./src/gate/confine":
				if legNeedsE2E(leg) {
					needConfine = true
				}
			case "./src/gate/cmd/sshgate-gate":
				if legNeedsE2E(leg) {
					needGate = true
				}
			case "./src/mcp/tools":
				needMCP = true
				needGate = true
			}
		}
	}
	if !needConfine && !needGate && !needMCP {
		return "", nil
	}
	dir, err := os.MkdirTemp("", "sshgate-jailmut-tools-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	type buildJob struct {
		name string
		fn   func(dst string) error
	}
	goBuild := func(pkg string, cgo0, trimpath bool) func(string) error {
		return func(dst string) error {
			args := []string{"build", "-buildvcs=false"}
			if trimpath {
				args = append(args, "-trimpath")
			}
			args = append(args, "-o", dst, pkg)
			cmd := exec.Command("go", args...)
			if cgo0 {
				cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("prebuild %s: %w\n%s", pkg, err, out)
			}
			return os.Chmod(dst, 0o755)
		}
	}
	ccBuild := func(args ...string) func(string) error {
		return func(dst string) error {
			cc, err := exec.LookPath("cc")
			if err != nil {
				return nil // let test skip/fail if cc is genuinely missing
			}
			full := append([]string{"-O2", "-Wall", "-Werror", "-o", dst}, args...)
			cmd := exec.Command(cc, full...)
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("prebuild cc %v: %w\n%s", args, err, out)
			}
			return os.Chmod(dst, 0o755)
		}
	}
	var jobs []buildJob
	if needConfine || needGate {
		jobs = append(jobs,
			buildJob{"probe", goBuild("./src/gate/confine/testdata/probe", true, true)},
			buildJob{"fuseioctl", goBuild("./src/gate/confine/testdata/fuseioctl", true, false)},
		)
	}
	if needConfine {
		jobs = append(jobs,
			buildJob{"corecollector", goBuild("./src/gate/confine/testdata/corecollector", true, false)},
			buildJob{"signal-recipient", ccBuild("-std=c11", "-Wextra", "./src/gate/confine/testdata/signal-recipient/main.c")},
		)
	}
	if needGate {
		jobs = append(jobs,
			buildJob{"lane2-client", ccBuild("./src/gate/cmd/sshgate-gate/testdata/lane2client/main.c")},
			buildJob{"sg-plugin", ccBuild("./src/gate/cmd/sshgate-gate/testdata/lane2client/sg-plugin.c")},
			buildJob{"lane2-replacement", ccBuild("-DSG_REPLACEMENT", "./src/gate/cmd/sshgate-gate/testdata/lane2client/main.c")},
			buildJob{"sshgate-gate", goBuild("./src/gate/cmd/sshgate-gate", true, true)},
		)
	}
	if needMCP {
		jobs = append(jobs,
			buildJob{"oldgate", goBuild("./src/mcp/tools/testdata/oldgate", false, false)},
			buildJob{"netprobe", goBuild("./src/mcp/tools/testdata/netprobe", false, false)},
		)
	}
	var (
		wg       sync.WaitGroup
		firstErr error
		errMu    sync.Mutex
	)
	sem := make(chan struct{}, min(runtime.NumCPU(), 4))
	for _, job := range jobs {
		wg.Add(1)
		go func(j buildJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := j.fn(filepath.Join(dir, j.name)); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}(job)
	}
	wg.Wait()
	if firstErr != nil {
		_ = os.RemoveAll(dir)
		return "", firstErr
	}
	return dir, nil
}

func legNeedsE2E(leg harness.Leg) bool {
	if !strings.HasPrefix(leg.Name, "U-") {
		return true
	}
	// TestLane2WorkerJail lives in a `//go:build linux && jail_e2e` file.
	return strings.HasPrefix(leg.Names["native"], "TestLane2WorkerJail") || strings.HasPrefix(leg.Names["abi1"], "TestLane2WorkerJail")
}

func runAllSets(store *evidenceStore, sets []harness.MutationSet, report *harness.Report, output io.Writer, workers int, binRoot, toolsDir string) error {
	if workers <= 1 || len(sets) <= 1 {
		for _, set := range sets {
			if err := runSetCompiled(store, set, report, output, binRoot, toolsDir); err != nil {
				return err
			}
		}
		return nil
	}
	var parallelSets, serialSets []harness.MutationSet
	for _, set := range sets {
		if isHostGlobalSet(set) {
			serialSets = append(serialSets, set)
		} else {
			parallelSets = append(parallelSets, set)
		}
	}
	var (
		mu       sync.Mutex
		firstErr error
		wg       sync.WaitGroup
		jobs     = make(chan harness.MutationSet)
	)
	for range min(workers, len(parallelSets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for set := range jobs {
				mu.Lock()
				failed := firstErr != nil
				mu.Unlock()
				if failed {
					continue
				}
				localReport := harness.Report{Root: report.Root, CI: report.CI}
				var buf bytes.Buffer
				err := runSetCompiled(store, set, &localReport, &buf, binRoot, toolsDir)
				mu.Lock()
				_, _ = output.Write(buf.Bytes())
				if err != nil && firstErr == nil {
					firstErr = err
				} else if err == nil {
					report.Proofs = append(report.Proofs, localReport.Proofs...)
					report.Outcomes = append(report.Outcomes, localReport.Outcomes...)
				}
				mu.Unlock()
			}
		}()
	}
	for _, set := range parallelSets {
		mu.Lock()
		failed := firstErr != nil
		mu.Unlock()
		if failed {
			break
		}
		jobs <- set
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	for _, set := range serialSets {
		if err := runSetCompiled(store, set, report, output, binRoot, toolsDir); err != nil {
			return err
		}
	}
	return nil
}

func selectMutationSets(registry []harness.Protection, filter string) ([]harness.MutationSet, error) {
	requested := map[string]bool{}
	if filter != "" {
		for _, id := range strings.Split(filter, ",") {
			requested[id] = false
		}
		for _, protection := range registry {
			if _, ok := requested[protection.ID]; ok {
				requested[protection.ID] = true
			}
		}
		for id, known := range requested {
			if !known {
				return nil, fmt.Errorf("unknown MUTATE ID %q", id)
			}
		}
	}
	var sets []harness.MutationSet
	seen := map[string]bool{}
	for _, protection := range registry {
		for _, set := range protection.MutationSets {
			matches := filter == ""
			for _, id := range set.IDs {
				matches = matches || requested[id]
			}
			if matches && !seen[set.Name()] {
				sets = append(sets, set)
				seen[set.Name()] = true
			}
		}
	}
	return sets, nil
}

func runSet(set harness.MutationSet, report *harness.Report, output io.Writer) error {
	return runSetWithEvidence(nil, set, report, output)
}

func runSetWithEvidence(store *evidenceStore, set harness.MutationSet, report *harness.Report, output io.Writer) error {
	return runSetCompiled(store, set, report, output, "", "")
}

type compiledPkg struct {
	binPath   string
	pkgDir    string
	buildOut  []byte
	buildExit int
	buildErr  error
}

func compileTestBinary(binRoot string, set harness.MutationSet, pkg string, needE2E bool) compiledPkg {
	absPkgDir, err := filepath.Abs(pkg)
	if err != nil {
		return compiledPkg{buildErr: fmt.Errorf("resolve package %s: %w", pkg, err), buildExit: 1}
	}
	sum := sha256.Sum256([]byte(set.Name() + "|" + pkg + "|" + strconv.FormatBool(needE2E)))
	binPath := filepath.Join(binRoot, hex.EncodeToString(sum[:12])+".test")
	tags := "jail_mutation"
	if needE2E {
		tags = "jail_e2e,jail_mutation"
	}
	args := []string{
		"test", "-c",
		"-tags=" + tags,
		"-ldflags=-X github.com/karthikeyan5/sshgate/src/gate/confine/jailmut.IDs=" + set.Name(),
		"-o", binPath,
		pkg,
	}
	cmd := exec.Command("go", args...)
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		exitCode := 1
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		}
		return compiledPkg{pkgDir: absPkgDir, buildOut: out, buildExit: exitCode, buildErr: runErr}
	}
	if err := os.Chmod(binPath, 0o755); err != nil {
		_ = os.Remove(binPath)
		return compiledPkg{pkgDir: absPkgDir, buildExit: 1, buildErr: err}
	}
	return compiledPkg{binPath: binPath, pkgDir: absPkgDir}
}

func runSetCompiled(store *evidenceStore, set harness.MutationSet, report *harness.Report, output io.Writer, binRoot, toolsDir string) error {
	legs, omitted := harness.Select(set, report.Root, report.CI)
	for _, line := range omitted {
		fmt.Fprintln(output, line)
	}
	priv := "non-root"
	if report.Root {
		priv = "root"
	}

	compiled := map[string]compiledPkg{}
	var stageIGateBin string
	if binRoot != "" && len(legs) > 0 {
		pkgNeedsE2E := map[string]bool{}
		hasMCP := false
		for _, leg := range legs {
			if legNeedsE2E(leg) {
				pkgNeedsE2E[leg.Package] = true
			} else if _, seen := pkgNeedsE2E[leg.Package]; !seen {
				pkgNeedsE2E[leg.Package] = false
			}
			if leg.Package == "./src/mcp/tools" {
				hasMCP = true
			}
		}
		if hasMCP {
			pkgNeedsE2E["./src/gate/cmd/sshgate-gate"] = true
		}
		defer func() {
			for _, cp := range compiled {
				if cp.binPath != "" {
					_ = os.Remove(cp.binPath)
				}
			}
		}()
		for pkg, needE2E := range pkgNeedsE2E {
			compiled[pkg] = compileTestBinary(binRoot, set, pkg, needE2E)
		}
		if hasMCP {
			if cp, ok := compiled["./src/gate/cmd/sshgate-gate"]; ok && cp.buildErr == nil {
				stageIGateBin = cp.binPath
			}
		}
	}

	for _, abi := range []string{"native", "abi1"} {
		hasRed := false
		for _, leg := range legs {
			hasRed = hasRed || len(leg.ExpectedMarkers(abi)) > 0
		}
		if !hasRed {
			fmt.Fprintf(output, "NOT-RUN: %s %s (all expected red legs omitted)\n", set.Name(), abi)
		}
		for _, leg := range legs {
			var cp *compiledPkg
			if c, ok := compiled[leg.Package]; ok {
				cCopy := c
				cp = &cCopy
			}
			var extraEnv []string
			if toolsDir != "" {
				extraEnv = append(extraEnv, "SSHGATE_JAIL_TEST_TOOLS_DIR="+toolsDir)
			}
			if leg.Package == "./src/mcp/tools" && stageIGateBin != "" {
				extraEnv = append(extraEnv, "SSHGATE_JAIL_STAGEI_GATE_BIN="+stageIGateBin)
			}
			proof, err := runLegProofCompiled(store, set, leg, abi, priv, cp, extraEnv)
			if err != nil {
				return fmt.Errorf("%s %s %s: %w", set.Name(), abi, leg.Name, err)
			}
			report.Proofs = append(report.Proofs, proof)
			if outcome, ok := harness.ProofOutcome(set, leg, abi, proof); ok {
				report.Outcomes = append(report.Outcomes, outcome)
			}
		}
		if hasRed {
			fmt.Fprintf(output, "MUTATION-OK: %s %s root=%t\n", set.Name(), abi, report.Root)
		}
	}
	return nil
}

func readRegistry() ([]harness.Protection, error) {
	cmd := exec.Command("go", "test", "-count=1", "-timeout=30m", "-run", "^TestMutationRegistryJSON$", "-v", "./src/gate/confine")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("registry test: %w\n%s", err, output)
	}
	var registry []harness.Protection
	found := false
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "JAILMUT-REGISTRY ") {
			if found {
				return nil, fmt.Errorf("duplicate registry output")
			}
			found = true
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "JAILMUT-REGISTRY ")), &registry); err != nil {
				return nil, err
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("missing registry output")
	}
	return registry, harness.Validate(registry)
}

func exactPattern(name string) string {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = "^" + regexp.QuoteMeta(part) + "$"
	}
	return strings.Join(parts, "/")
}

func runLegProof(set harness.MutationSet, leg harness.Leg, abi string) (harness.ProofRecord, error) {
	priv := "non-root"
	if os.Geteuid() == 0 {
		priv = "root"
	}
	return runLegProofWithEvidence(nil, set, leg, abi, priv)
}

// execLegFunc executes one runtime mutation leg. Swappable in tests to inject
// failure/malformed/missing-status captures without modifying production flow.
var execLegFunc = defaultExecLeg

func defaultExecLeg(args []string) (stdoutBytes, stderrBytes, childRaw []byte, launcherExit, childExit int, childMissing bool, captureErr error) {
	return execCommandWithStatus("", nil, "go", args)
}

func execCommandWithStatus(workDir string, extraEnv []string, bin string, args []string) (stdoutBytes, stderrBytes, childRaw []byte, launcherExit, childExit int, childMissing bool, captureErr error) {
	// POSIX capture keeps go's status separate from stream/logging failures. The
	// parent reads JSON and stderr independently, never inferring red from exit 1.
	directory, err := os.MkdirTemp("", "sshgate-jailmut-")
	if err != nil {
		return nil, nil, nil, -1, -1, true, err
	}
	defer os.RemoveAll(directory)
	statusPath := directory + "/status"
	command := exec.Command("/bin/sh", append([]string{"-c", `"$@"; result=$?; printf '%s\n' "$result" > "$JAILMUT_STATUS"`, "jailmut", bin}, args...)...)
	if workDir != "" {
		command.Dir = workDir
	}
	command.Env = append(os.Environ(), "JAILMUT_STATUS="+statusPath)
	if len(extraEnv) > 0 {
		command.Env = append(command.Env, extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	runErr := command.Run()
	launcherExit = 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			launcherExit = ee.ExitCode()
		} else {
			launcherExit = -1
		}
	}
	data, readErr := os.ReadFile(statusPath)
	if readErr != nil {
		if runErr != nil {
			return stdout.Bytes(), stderr.Bytes(), nil, launcherExit, -1, true, fmt.Errorf("infrastructure: status capture: %w", runErr)
		}
		return stdout.Bytes(), stderr.Bytes(), nil, launcherExit, -1, true, readErr
	}
	childExit = -1
	if _, scanErr := fmt.Sscanf(string(data), "%d", &childExit); scanErr != nil {
		return stdout.Bytes(), stderr.Bytes(), data, launcherExit, -1, false, fmt.Errorf("infrastructure: invalid status: %w", scanErr)
	}
	if runErr != nil {
		return stdout.Bytes(), stderr.Bytes(), data, launcherExit, childExit, false, fmt.Errorf("infrastructure: status capture: %w", runErr)
	}
	return stdout.Bytes(), stderr.Bytes(), data, launcherExit, childExit, false, nil
}

func runLegProofWithEvidence(store *evidenceStore, set harness.MutationSet, leg harness.Leg, abi, priv string) (harness.ProofRecord, error) {
	return runLegProofCompiled(store, set, leg, abi, priv, nil, nil)
}

func runLegProofCompiled(store *evidenceStore, set harness.MutationSet, leg harness.Leg, abi, priv string, cp *compiledPkg, extraEnv []string) (harness.ProofRecord, error) {
	var (
		args                               []string
		stdoutBytes, stderrBytes, childRaw []byte
		launcherExit, childExit            int
		childMissing                       bool
		captureErr                         error
	)
	if cp != nil {
		args = []string{
			"tool", "test2json", "-p", leg.Package, "-t",
			cp.binPath,
			"-test.v=test2json", "-test.paniconexit0", "-test.count=1", "-test.timeout=30m",
			"-test.run=" + exactPattern(leg.Names[abi]),
		}
		if cp.buildErr != nil {
			stderrBytes = cp.buildOut
			childExit = cp.buildExit
			childRaw = []byte(fmt.Sprintf("%d\n", cp.buildExit))
			captureErr = fmt.Errorf("infrastructure: precompile %s: %w", leg.Package, cp.buildErr)
		} else {
			stdoutBytes, stderrBytes, childRaw, launcherExit, childExit, childMissing, captureErr = execCommandWithStatus(cp.pkgDir, extraEnv, "go", args)
		}
	} else {
		// -timeout=30m: go test's 10-minute default is too short on a loaded host.
		args = []string{"test", "-count=1", "-timeout=30m", "-tags=jail_e2e,jail_mutation", "-ldflags=-X github.com/karthikeyan5/sshgate/src/gate/confine/jailmut.IDs=" + set.Name(), "-run", exactPattern(leg.Names[abi]), "-json", leg.Package}
		stdoutBytes, stderrBytes, childRaw, launcherExit, childExit, childMissing, captureErr = execLegFunc(args)
	}

	var rec *legEvidenceRecord
	var absDir string
	if store != nil {
		capErrStr := ""
		if captureErr != nil {
			capErrStr = captureErr.Error()
		}
		var perr error
		rec, absDir, perr = store.persistRaw(rawLegCapture{
			Set:          set.Name(),
			ABI:          abi,
			Privilege:    priv,
			Leg:          leg.Name,
			Args:         args,
			Stdout:       stdoutBytes,
			Stderr:       stderrBytes,
			LauncherExit: launcherExit,
			ChildRaw:     childRaw,
			ChildExit:    childExit,
			ChildMissing: childMissing,
			CaptureError: capErrStr,
		})
		if perr != nil {
			return harness.ProofRecord{}, perr
		}
	}

	recordAndReturn := func(proof harness.ProofRecord, err error) (harness.ProofRecord, error) {
		if store != nil {
			if perr := store.persistJudgment(rec, absDir, err); perr != nil {
				if err != nil {
					return harness.ProofRecord{}, fmt.Errorf("%w (also evidence persistence failed: %v)", err, perr)
				}
				return harness.ProofRecord{}, perr
			}
		}
		return proof, err
	}

	if captureErr != nil {
		return recordAndReturn(harness.ProofRecord{}, captureErr)
	}
	if err := harness.Judge(bytes.NewReader(stdoutBytes), string(stderrBytes), childExit, []harness.Leg{leg}, abi); err != nil {
		return recordAndReturn(harness.ProofRecord{}, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(stdoutBytes))
	for {
		var event harness.Event
		if err := decoder.Decode(&event); err != nil {
			return recordAndReturn(harness.ProofRecord{}, fmt.Errorf("judged proof missing: %w", err))
		}
		if event.Test != leg.Names[abi] {
			continue
		}
		for _, line := range strings.Split(event.Output, "\n") {
			if index := strings.Index(line, "PROOF-"); index >= 0 {
				proof, perr := harness.ParseProof(line[index:])
				return recordAndReturn(proof, perr)
			}
		}
	}
}

func readCases() ([]harness.Case, error) {
	command := exec.Command("go", "test", "-count=1", "-timeout=30m", "-run", "^TestProofCasesJSON$", "-v", "./src/gate/confine")
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("proof cases: %w\n%s", err, output)
	}
	var cases []harness.Case
	found := false
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.HasPrefix(line, "JAIL-PROOF-CASES ") {
			continue
		}
		if found {
			return nil, fmt.Errorf("duplicate proof cases")
		}
		found = true
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "JAIL-PROOF-CASES ")), &cases); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, fmt.Errorf("missing proof case table")
	}
	return cases, harness.ValidateCases(cases)
}

func baselineStatus(path string) (int, error) {
	data, err := os.ReadFile(path + ".status")
	if err != nil {
		return -1, fmt.Errorf("baseline status: %w", err)
	}
	status, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return -1, fmt.Errorf("baseline status: %w", err)
	}
	return status, nil
}

func renderJSON(reader io.Reader, writer io.Writer) error {
	decoder := json.NewDecoder(reader)
	for {
		var event harness.Event
		if err := decoder.Decode(&event); err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("render test JSON: %w", err)
		}
		if _, err := io.WriteString(writer, event.Output); err != nil {
			return fmt.Errorf("render test output: %w", err)
		}
	}
}
