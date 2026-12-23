package signerkit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

var allRotateKeyActions = []RotateKeyAction{RotateKeyNew, RotateKeyUseNext, RotateKeyUseOld, RotateKeyDestroyOld, RotateKeyDestroyNext}

// keyDirectory is a key directory in one of the states of the plan's §3.2.
type keyDirectory struct {
	t    *testing.T
	path string
}

func (d keyDirectory) key() string             { return filepath.Join(d.path, "gate.key") }
func (d keyDirectory) pub() string             { return filepath.Join(d.path, "gate.pub") }
func (d keyDirectory) name(name string) string { return filepath.Join(d.path, name) }

// newKeyDirectory makes state S0 and runs the actions, which must all succeed.
func newKeyDirectory(t *testing.T, actions ...RotateKeyAction) keyDirectory {
	t.Helper()
	d := keyDirectory{t, t.TempDir()}
	if err := GenerateKeyPair(d.key(), d.pub()); err != nil {
		t.Fatal(err)
	}
	for _, action := range actions {
		d.rotate(action)
	}
	return d
}

func (d keyDirectory) run(action RotateKeyAction) (KeyFilesResult, error) {
	return RotateKeyFiles(d.key(), d.pub(), action)
}

func (d keyDirectory) rotate(action RotateKeyAction) KeyFilesResult {
	d.t.Helper()
	result, err := d.run(action)
	if err != nil {
		d.t.Fatalf("%s: %v", action, err)
	}
	return result
}

func (d keyDirectory) refused(action RotateKeyAction, want string) {
	d.t.Helper()
	before := d.files()
	if _, err := d.run(action); err == nil || !strings.Contains(err.Error(), want) {
		d.t.Fatalf("MUTATION-EFFECT rotate-not-refused\n%s: error %v, want one with %q", action, err, want)
	}
	if after := d.files(); !maps.Equal(before, after) {
		d.t.Fatalf("%s was refused but changed the files: %v, then %v", action, slices.Sorted(maps.Keys(before)), slices.Sorted(maps.Keys(after)))
	}
}

func (d keyDirectory) copy() keyDirectory {
	d.t.Helper()
	other := keyDirectory{d.t, d.t.TempDir()}
	for name, content := range d.files() {
		mode, data, _ := strings.Cut(content, " ")
		perm := os.FileMode(0o600)
		if mode == "-rw-r--r--" {
			perm = 0o644
		}
		other.put(name, []byte(data), perm)
	}
	return other
}

func (d keyDirectory) put(name string, data []byte, mode os.FileMode) {
	d.t.Helper()
	if err := os.WriteFile(d.name(name), data, mode); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Chmod(d.name(name), mode); err != nil {
		d.t.Fatal(err)
	}
}

// files maps each name to its mode and content.
func (d keyDirectory) files() map[string]string {
	d.t.Helper()
	entries, err := os.ReadDir(d.path)
	if err != nil {
		d.t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			d.t.Fatal(err)
		}
		data, err := os.ReadFile(d.name(entry.Name()))
		if err != nil {
			d.t.Fatal(err)
		}
		files[entry.Name()] = info.Mode().String() + " " + string(data)
	}
	return files
}

func (d keyDirectory) names() []string { return slices.Sorted(maps.Keys(d.files())) }

func (d keyDirectory) hasPublicFileOfActive() bool {
	d.t.Helper()
	public, err := readPublicFile(d.pub())
	return err == nil && public.Equal(d.read().Active)
}

// shape is the names, modes and sizes of the files.
func (d keyDirectory) shape() string {
	files := d.files()
	var shape strings.Builder
	for _, name := range d.names() {
		mode, data, _ := strings.Cut(files[name], " ")
		fmt.Fprintln(&shape, name, mode, len(data))
	}
	return shape.String()
}

func (d keyDirectory) read() KeyFiles {
	d.t.Helper()
	files, err := ReadKeyFiles(d.key())
	if err != nil {
		d.t.Fatalf("the signer would not start: %v", err)
	}
	return files
}

// holds reports whether a name other than a .tmp file leads to the private key.
func (d keyDirectory) holds(public ed25519.PublicKey) bool {
	for name, content := range d.files() {
		_, data, _ := strings.Cut(content, " ")
		if len(data) == ed25519.PrivateKeySize && !strings.HasSuffix(name, ".tmp") &&
			publicHalf(ed25519.NewKeyFromSeed([]byte(data[:32]))).Equal(public) {
			return true
		}
	}
	return false
}

func (d keyDirectory) noTemporaryFile() {
	d.t.Helper()
	for _, name := range d.names() {
		if strings.HasSuffix(name, ".tmp") {
			d.t.Fatalf("%s survives", name)
		}
	}
}

func setRotationHook(t *testing.T, hook func(operation, path string)) {
	t.Helper()
	original := rotationHook
	rotationHook = hook
	t.Cleanup(func() { rotationHook = original })
}

type killed struct{}

// killAt runs an action and stops it, as a crash does, before operation n. It
// reports false if the action ended before.
func (d keyDirectory) killAt(action RotateKeyAction, n int) (stopped bool, at string) {
	d.t.Helper()
	original := rotationHook
	defer func() {
		rotationHook = original
		if reason := recover(); reason != nil {
			if _, ok := reason.(killed); !ok {
				panic(reason)
			}
			stopped = true
		}
	}()
	rotationHook = func(operation, path string) {
		if n == 0 {
			at = operation + " " + filepath.Base(path)
			panic(killed{})
		}
		n--
	}
	d.rotate(action)
	return false, ""
}

func sameKeyFiles(a, b KeyFiles) bool {
	return a.Active.Equal(b.Active) && a.Other.Equal(b.Other) && a.OtherSlot == b.OtherSlot && a.OtherPrivate == b.OtherPrivate
}

func TestRotateKeyKillPoints(t *testing.T) {
	total := 0
	for _, state := range []struct {
		name    string
		actions []RotateKeyAction
	}{
		{"S1 with a stale public file", []RotateKeyAction{RotateKeyNew}},
		{"S2 with a stale public file", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
		{"S0", nil},
		{"S1", []RotateKeyAction{RotateKeyNew}},
		{"S2", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
		{"S3", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext, RotateKeyDestroyOld}},
		{"S3 of slot next", []RotateKeyAction{RotateKeyNew, RotateKeyDestroyNext}},
		{"S1 after use-old", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext, RotateKeyUseOld}},
	} {
		start := newKeyDirectory(t, state.actions...)
		if strings.Contains(state.name, "stale") {
			start.put("gate.pub", make([]byte, ed25519.PublicKeySize), 0o644)
		}
		before := start.read()
		for _, action := range allRotateKeyActions {
			finished := start.copy()
			if _, err := finished.run(action); err != nil {
				continue // refused in this state
			}
			after := finished.read()
			tried := map[string]bool{}
			for n := 0; ; n++ {
				d := start.copy()
				stopped, at := d.killAt(action, n)
				if !stopped {
					break
				}
				total++
				label := fmt.Sprintf("%s, %s stopped before %q", state.name, action, at)

				// The signer starts, with one of the two states or, inside
				// destroy-next, with only the public half left.
				now := d.read()
				between := after
				if action == RotateKeyDestroyNext {
					between = before
					between.OtherPrivate = false
				} else if action == RotateKeyNew && now.OtherSlot == slotNext {
					between.Other = now.Other // another random key than in finished
				}
				if !sameKeyFiles(now, before) && !sameKeyFiles(now, after) && !sameKeyFiles(now, between) {
					t.Fatalf("%s: neither the state before nor after: %+v", label, now)
				}
				if !d.holds(before.Active) {
					t.Fatalf("%s: the active private key is lost", label)
				}
				isDestroyed := action == RotateKeyDestroyOld && before.OtherSlot == slotOld || action == RotateKeyDestroyNext && before.OtherSlot == slotNext
				if before.OtherPrivate && !isDestroyed && !d.holds(before.Other) {
					t.Fatalf("%s: the other private key is lost", label)
				}
				if before.Other != nil && action != RotateKeyNew && now.Other == nil {
					t.Fatalf("%s: the other key is forgotten", label)
				}

				// A crash that leaves what an earlier one left goes on the same way.
				if shape := d.shape(); tried[shape] {
					continue
				} else {
					tried[shape] = true
				}

				// Whatever comes next, no temporary file stays and no active key is lost.
				for _, next := range allRotateKeyActions {
					other := start.copy()
					other.killAt(action, n)
					active := other.read().Active
					_, err := other.run(next)
					other.noTemporaryFile()
					if !other.holds(active) {
						t.Fatalf("MUTATION-EFFECT rotate-loses-the-signing-key\n%s, then %s (error %v): the active private key is lost", label, next, err)
					}
					// Also a refused action leaves no public file of another key.
					if !other.hasPublicFileOfActive() {
						t.Fatalf("%s, then %s (error %v): the public file is not the signing key's", label, next, err)
					}
				}

				d.rotate(action)
				end := d.read()
				if action == RotateKeyNew {
					if now.OtherSlot == slotNext && !end.Other.Equal(now.Other) {
						t.Fatalf("%s: the second run made another key", label)
					}
					if !slices.Equal(d.names(), finished.names()) || !end.OtherPrivate || !end.Active.Equal(after.Active) {
						t.Fatalf("%s: ended with %v", label, d.names())
					}
				} else if !maps.Equal(d.files(), finished.files()) {
					t.Fatalf("%s: ended with %v, want %v", label, d.names(), finished.names())
				}
				if isDestroyed && before.OtherPrivate && d.holds(before.Other) {
					t.Fatalf("%s: a name still leads to the destroyed key", label)
				}
			}
		}
	}
	if total < 200 {
		t.Fatalf("only %d kill points: the hook does not see every operation", total)
	}
}

// The order of the plan's table, without the leading removals.
func TestRotateKeyOperationOrder(t *testing.T) {
	stage := func(name string) []string {
		return []string{"create " + name + ".tmp", "write " + name + ".tmp", "chown " + name + ".tmp", "chmod " + name + ".tmp", "sync " + name + ".tmp"}
	}
	publish := func(name string) []string { return []string{"rename " + name + ".tmp", "sync ."} }
	write := func(name string) []string { return append(stage(name), publish(name)...) }
	const next, old = "gate.key.next", "gate.key.old"
	for _, test := range []struct {
		state  []RotateKeyAction
		action RotateKeyAction
		want   [][]string
	}{
		{nil, RotateKeyNew, [][]string{write(next), write(next + ".pub"), {"remove " + old + ".pub", "sync ."}}},
		{[]RotateKeyAction{RotateKeyNew}, RotateKeyNew, [][]string{write(next + ".pub"), {"remove " + old + ".pub", "sync ."}}},
		{[]RotateKeyAction{RotateKeyNew}, RotateKeyUseNext, [][]string{
			stage("gate.pub"), write(old + ".pub"), {"link " + old, "sync .", "rename " + next, "sync ."},
			publish("gate.pub"), {"remove " + next + ".pub", "sync ."}}},
		{[]RotateKeyAction{RotateKeyNew, RotateKeyUseNext}, RotateKeyUseOld, [][]string{
			stage("gate.pub"), write(next + ".pub"), {"link " + next, "sync .", "rename " + old, "sync ."},
			publish("gate.pub"), {"remove " + old + ".pub", "sync ."}}},
		{[]RotateKeyAction{RotateKeyNew, RotateKeyUseNext}, RotateKeyUseNext, nil},
		{[]RotateKeyAction{RotateKeyNew, RotateKeyUseNext}, RotateKeyDestroyOld, [][]string{{"remove " + old, "sync ."}}},
		{[]RotateKeyAction{RotateKeyNew}, RotateKeyDestroyNext, [][]string{write(old + ".pub"), {"remove " + next, "remove " + next + ".pub", "sync ."}}},
	} {
		d := newKeyDirectory(t, test.state...)
		var got []string
		setRotationHook(t, func(operation, path string) {
			name, err := filepath.Rel(d.path, path)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, operation+" "+name)
		})
		prologue := []string{"remove " + next + ".tmp", "remove " + next + ".pub.tmp", "remove " + old + ".tmp", "remove " + old + ".pub.tmp", "remove gate.pub.tmp", "sync ."}
		stale := d.copy()
		stale.put("gate.pub", []byte("stale"), 0o644)
		d.rotate(test.action)
		if want := slices.Concat(append([][]string{prologue}, test.want...)...); !slices.Equal(got, want) {
			t.Errorf("%s after %v:\n got %q\nwant %q", test.action, test.state, got, want)
		}

		// A stale public file is corrected first.
		got, d = nil, stale
		d.rotate(test.action)
		if want := slices.Concat(append([][]string{prologue, write("gate.pub")}, test.want...)...); !slices.Equal(got, want) {
			t.Errorf("%s after %v with a stale public file:\n got %q\nwant %q", test.action, test.state, got, want)
		}
	}
}

// What fails for the public file fails before the switch.
func TestRotateKeyUnwritablePublicDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: every directory is writable")
	}
	for _, test := range []struct {
		action RotateKeyAction
		state  []RotateKeyAction
	}{
		{RotateKeyUseNext, []RotateKeyAction{RotateKeyNew}},
		{RotateKeyUseOld, []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
	} {
		d := newKeyDirectory(t, test.state...)
		before, files := d.read(), d.files()
		elsewhere := t.TempDir()
		pub := filepath.Join(elsewhere, "gate.pub")
		if err := os.WriteFile(pub, before.Active, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(elsewhere, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(elsewhere, 0o755) })
		result, err := RotateKeyFiles(d.key(), pub, test.action)
		if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "this run did not switch the signing key") {
			t.Errorf("%s: error %v", test.action, err)
		}
		if !sameKeyFiles(result.KeyFiles, before) || !maps.Equal(d.files(), files) {
			t.Errorf("%s changed the key files: %+v, %v", test.action, result, d.names())
		}
		if err := os.Chmod(elsewhere, 0o755); err != nil {
			t.Fatal(err)
		}
		if result, err = RotateKeyFiles(d.key(), pub, test.action); err != nil || !result.Active.Equal(before.Other) {
			t.Errorf("%s after the cause is gone: %+v, %v", test.action, result, err)
		}
	}
}

func TestRotateKeyReportsASwitchThatHappened(t *testing.T) {
	for _, test := range []struct {
		action RotateKeyAction
		state  []RotateKeyAction
	}{
		{RotateKeyUseNext, []RotateKeyAction{RotateKeyNew}},
		{RotateKeyUseOld, []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
	} {
		d := newKeyDirectory(t, test.state...)
		before := d.read()
		blocked := false
		setRotationHook(t, func(operation, path string) {
			// Once K is the other key, no file can be renamed to K.pub.
			if operation == "sync" && !blocked && d.read().Active.Equal(before.Other) {
				blocked = true
				if err := os.Remove(d.pub()); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(d.pub(), 0o755); err != nil {
					t.Fatal(err)
				}
			}
		})
		for _, want := range []string{"the switch is done", "this run did not switch the signing key"} { // the first run, the second
			result, err := d.run(test.action)
			if !result.Active.Equal(before.Other) || !result.Other.Equal(before.Active) || !result.OtherPrivate {
				t.Fatalf("%s: the result is %+v", test.action, result)
			}
			for _, want := range []string{want, "after a restart " + base64.StdEncoding.EncodeToString(before.Other) + " signs", "run the same command again"} {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("MUTATION-EFFECT rotate-switch-not-reported %s, %.15q\nno %q in the error %v", test.action, want, want, err)
				}
			}
		}
		if err := os.Remove(d.pub()); err != nil {
			t.Fatal(err)
		}
		if result := d.rotate(test.action); !result.AlreadyDone || !d.hasPublicFileOfActive() {
			t.Errorf("%s after the cause is gone: %+v", test.action, result)
		}
	}
}

// TestRotateKeyRetryStillReportsTheState: the public directory becomes
// read-only in the switch, so the retry can't even remove gate.pub.tmp.
func TestRotateKeyRetryStillReportsTheState(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: every directory is writable")
	}
	d := newKeyDirectory(t, RotateKeyNew)
	before, elsewhere := d.read(), t.TempDir()
	pub := filepath.Join(elsewhere, "gate.pub")
	if err := os.WriteFile(pub, before.Active, 0o644); err != nil {
		t.Fatal(err)
	}
	mode := func(mode os.FileMode) {
		if err := os.Chmod(elsewhere, mode); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { mode(0o755) })
	setRotationHook(t, func(operation, path string) {
		if operation == "rename" && path == pub+".tmp" {
			mode(0o555)
		}
	})
	for _, state := range []string{"the switch is done", "this run did not switch the signing key"} {
		result, err := RotateKeyFiles(d.key(), pub, RotateKeyUseNext)
		if !result.Active.Equal(before.Other) || !result.Other.Equal(before.Active) || !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("%+v, %v", result, err)
		}
		for _, want := range []string{state, "after a restart " + keyText(before.Other) + " signs", "run the same command again"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("no %q in the error %v", want, err)
			}
		}
	}
	rotationHook = func(string, string) {}
	mode(0o755)
	if result, err := RotateKeyFiles(d.key(), pub, RotateKeyUseNext); err != nil || !result.AlreadyDone {
		t.Errorf("after the cause is gone: %+v, %v", result, err)
	}
	if public, err := readPublicFile(pub); err != nil || !public.Equal(before.Other) {
		t.Errorf("the public file: %v", err)
	}
}

// A crash between the switch and the new public file, and then any action.
func TestEveryRotateKeyActionCorrectsThePublicFile(t *testing.T) {
	crashes := 0
	for n := 0; ; n++ {
		probe := newKeyDirectory(t, RotateKeyNew)
		if stopped, _ := probe.killAt(RotateKeyUseNext, n); !stopped {
			break
		}
		if probe.hasPublicFileOfActive() {
			continue
		}
		crashes++
		for _, action := range allRotateKeyActions {
			d := newKeyDirectory(t, RotateKeyNew)
			_, at := d.killAt(RotateKeyUseNext, n)
			_, err := d.run(action)
			if !d.hasPublicFileOfActive() {
				t.Errorf("use-next stopped before %q, then %s (error %v): the public file is not the signing key's", at, action, err)
			}
		}
	}
	if crashes == 0 {
		t.Error("no crash leaves a stale public file: this test proves nothing")
	}
}

// A running --init has K but not yet K.pub, and removes K if K.pub appears.
func TestNewLeavesAnUnfinishedInitAlone(t *testing.T) {
	d := newKeyDirectory(t)
	if err := os.Remove(d.pub()); err != nil {
		t.Fatal(err)
	}
	d.rotate(RotateKeyNew)
	if slices.Contains(d.names(), "gate.pub") {
		t.Error("new wrote the public file of an unfinished --init")
	}
	d.rotate(RotateKeyNew)
	if !d.hasPublicFileOfActive() {
		t.Error("the missing public file was never written")
	}
}

func TestDestroyRefusesASecondName(t *testing.T) {
	// An --init killed between its link and its remove leaves this name of A.
	d := newKeyDirectory(t)
	first := d.read().Active
	leftover := d.name("gate.key.tmp-123456")
	if err := os.Link(d.key(), leftover); err != nil {
		t.Fatal(err)
	}
	d.rotate(RotateKeyNew)
	d.rotate(RotateKeyUseNext)
	d.refused(RotateKeyDestroyOld, leftover)
	if err := os.Remove(leftover); err != nil {
		t.Fatal(err)
	}
	if result := d.rotate(RotateKeyDestroyOld); result.AlreadyDone || d.holds(first) {
		t.Errorf("destroy-old left %v", d.names())
	}

	d = newKeyDirectory(t, RotateKeyNew)
	if err := os.Link(d.name("gate.key.next"), filepath.Join(t.TempDir(), "backup")); err != nil {
		t.Skipf("no second directory on this filesystem: %v", err)
	}
	d.refused(RotateKeyDestroyNext, "outside this directory")
}

func TestNewNeverOverwrites(t *testing.T) {
	d := newKeyDirectory(t, RotateKeyNew)
	first := d.files()
	d.rotate(RotateKeyNew)
	if !maps.Equal(first, d.files()) {
		t.Fatal("a second new changed the files")
	}

	d.put("gate.key.next.pub", []byte("damaged"), 0o644)
	d.rotate(RotateKeyNew)
	if !maps.Equal(first, d.files()) {
		t.Fatal("a second new did not repair the public file")
	}

	damaged := d.copy()
	damaged.put("gate.key.next", []byte("short"), 0o600)
	damaged.refused(RotateKeyNew, "--rotate-key=destroy-next")

	gone := d.copy()
	if err := os.Remove(gone.name("gate.key.next")); err != nil {
		t.Fatal(err)
	}
	gone.refused(RotateKeyNew, "--rotate-key=destroy-next")

	d.rotate(RotateKeyUseNext)
	d.refused(RotateKeyNew, "--rotate-key=destroy-old")

	// Two administrators at once get the same key.
	d = newKeyDirectory(t)
	var group sync.WaitGroup
	results := make([]KeyFilesResult, 8)
	for i := range results {
		group.Go(func() {
			var err error
			if results[i], err = d.run(RotateKeyNew); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	for _, result := range results {
		if !result.Other.Equal(d.read().Other) {
			t.Fatal("two runs of new made two keys")
		}
	}
}

func TestRotateKeyWaitsForTheDirectoryLock(t *testing.T) {
	d := newKeyDirectory(t)
	directory, err := os.Open(d.path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	started, done := make(chan struct{}), make(chan error, 1)
	var once sync.Once
	setRotationHook(t, func(string, string) { once.Do(func() { close(started) }) })
	go func() {
		_, err := d.run(RotateKeyNew)
		done <- err
	}()
	select {
	case <-started:
		t.Error("the action touched a file while another one held the directory")
	case <-time.After(100 * time.Millisecond):
	}
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUseNextChecksTheSeed(t *testing.T) {
	for _, test := range []struct {
		action RotateKeyAction
		file   string
		state  []RotateKeyAction
	}{
		{RotateKeyUseNext, "gate.key.next", []RotateKeyAction{RotateKeyNew}},
		{RotateKeyUseOld, "gate.key.old", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
	} {
		d := newKeyDirectory(t, test.state...)
		key, err := os.ReadFile(d.name(test.file))
		if err != nil {
			t.Fatal(err)
		}
		key[63] ^= 1
		d.put(test.file, key, 0o600)
		d.refused(test.action, "is damaged")
		if files := d.read(); files.OtherPrivate || files.Other == nil {
			t.Errorf("a damaged %s reads as %+v, want only its public half", test.file, files)
		}
	}

	d := newKeyDirectory(t, RotateKeyNew)
	key, err := os.ReadFile(d.key())
	if err != nil {
		t.Fatal(err)
	}
	key[63] ^= 1
	d.put("gate.key", key, 0o600)
	d.refused(RotateKeyUseNext, "is damaged")
	if _, err := ReadKeyFiles(d.key()); err == nil {
		t.Error("a damaged signing key is read without an error")
	}
}

func TestUseNextNeedsAKey(t *testing.T) {
	d := newKeyDirectory(t)
	d.refused(RotateKeyUseNext, "--rotate-key=new")
	d.refused(RotateKeyUseOld, "no old key")
	d.rotate(RotateKeyNew)
	d.rotate(RotateKeyUseNext)
	if err := os.WriteFile(d.pub(), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	result := d.rotate(RotateKeyUseNext)
	if public, err := readPublicFile(d.pub()); !result.AlreadyDone || err != nil || !public.Equal(result.Active) {
		t.Errorf("a repeated use-next: already done %v, public key error %v", result.AlreadyDone, err)
	}
	d.rotate(RotateKeyDestroyOld)
	d.refused(RotateKeyUseOld, "destroyed")
}

func TestDuplicateSiblingIsAbsent(t *testing.T) {
	d := newKeyDirectory(t, RotateKeyNew)
	want := d.read()
	key, err := os.ReadFile(d.key())
	if err != nil {
		t.Fatal(err)
	}

	// S1': the crash inside the switch, before the rename.
	if err := os.Link(d.key(), d.name("gate.key.old")); err != nil {
		t.Fatal(err)
	}
	d.put("gate.key.old.pub", want.Active, 0o644)
	if got := d.read(); !sameKeyFiles(got, want) {
		t.Errorf("S1' reads as %+v", got)
	}
	d.rotate(RotateKeyNew)
	if slices.Contains(d.names(), "gate.key.old") || slices.Contains(d.names(), "gate.key.old.pub") || !d.holds(want.Active) {
		t.Errorf("the duplicates were not removed: %v", d.names())
	}

	// A duplicate in slot next doesn't hide slot old.
	d = newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext)
	want = d.read()
	if key, err = os.ReadFile(d.key()); err != nil {
		t.Fatal(err)
	}
	d.put("gate.key.next", key, 0o600)
	d.put("gate.key.next.pub", want.Active, 0o644)
	if got := d.read(); !sameKeyFiles(got, want) {
		t.Errorf("MUTATION-EFFECT rotate-duplicate-read-as-second-key\nS2 with a duplicate in slot next reads as %+v", got)
	}

	// Slot next hides K.old.pub, also when only its public half is left.
	d = newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext, RotateKeyDestroyOld)
	retired := d.read()
	if retired.OtherSlot != slotOld || retired.OtherPrivate {
		t.Fatalf("S3 reads as %+v", retired)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.put("gate.key.next.pub", public, 0o644)
	if got := d.read(); !got.Other.Equal(public) || got.OtherSlot != slotNext || got.OtherPrivate {
		t.Errorf("MUTATION-EFFECT rotate-old-hides-next-public\nK.next.pub beside K.old.pub reads as %+v", got)
	}
	d.put("gate.key.next", private, 0o600)
	if got := d.read(); !got.Other.Equal(public) || got.OtherSlot != slotNext || !got.OtherPrivate {
		t.Errorf("MUTATION-EFFECT rotate-old-hides-next-private\nK.next beside K.old.pub reads as %+v", got)
	}
}

func TestTwoPrivateSiblingsRefused(t *testing.T) {
	d := newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext)
	_, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.put("gate.key.next", private, 0o600)
	for _, action := range allRotateKeyActions {
		d.refused(action, "both hold a private key")
	}
}

func TestDestroyNeverTouchesActive(t *testing.T) {
	for _, state := range [][]RotateKeyAction{
		nil, {RotateKeyNew}, {RotateKeyNew, RotateKeyUseNext}, {RotateKeyNew, RotateKeyUseNext, RotateKeyDestroyOld},
	} {
		for _, action := range []RotateKeyAction{RotateKeyDestroyOld, RotateKeyDestroyNext} {
			for _, duplicate := range []string{"", "gate.key.old", "gate.key.next"} {
				d := newKeyDirectory(t, state...)
				before := d.files()
				if duplicate != "" {
					_ = os.Remove(d.name(duplicate))
					if err := os.Link(d.key(), d.name(duplicate)); err != nil {
						t.Fatal(err)
					}
				}
				d.rotate(action)
				after := d.files()
				if after["gate.key"] != before["gate.key"] || after["gate.pub"] != before["gate.pub"] {
					t.Errorf("%s after %v with duplicate %q changed the active key", action, state, duplicate)
				}
			}
		}
	}
}

func TestDestroyKeepsPublicHalf(t *testing.T) {
	for _, test := range []struct {
		action RotateKeyAction
		file   string
		state  []RotateKeyAction
	}{
		{RotateKeyDestroyOld, "gate.key.old", []RotateKeyAction{RotateKeyNew, RotateKeyUseNext}},
		{RotateKeyDestroyNext, "gate.key.next", []RotateKeyAction{RotateKeyNew}},
	} {
		start := newKeyDirectory(t, test.state...)
		other := start.read().Other
		check := func(label string, d keyDirectory) {
			t.Helper()
			result := d.rotate(test.action)
			if result.AlreadyDone || !result.Other.Equal(other) || result.OtherSlot != slotOld || result.OtherPrivate {
				t.Errorf("MUTATION-EFFECT rotate-destroy-forgets-the-public-half %s, %s\nleft %+v", test.action, label, result)
			}
			if want := []string{"gate.key", "gate.key.old.pub", "gate.pub"}; !slices.Equal(d.names(), want) || d.holds(other) {
				t.Errorf("%s, %s: left the files %v", test.action, label, d.names())
			}
			if !d.rotate(test.action).AlreadyDone {
				t.Errorf("%s, %s: a second run destroyed something", test.action, label)
			}
		}
		check("complete", start.copy())

		noPublic := start.copy()
		if err := os.Remove(noPublic.name(test.file + ".pub")); err != nil {
			t.Fatal(err)
		}
		check("without its public file", noPublic)

		damaged := start.copy()
		damaged.put(test.file, []byte("short"), 0o600)
		check("with a damaged private file", damaged)

		unknown := start.copy()
		unknown.put(test.file, []byte("short"), 0o600)
		unknown.put(test.file+".pub", []byte("short"), 0o644)
		if result := unknown.rotate(test.action); result.Other != nil || slices.Contains(unknown.names(), test.file) {
			t.Errorf("%s without a readable key left %v", test.action, unknown.names())
		}
	}
}

func TestNewForgetsRetiredKey(t *testing.T) {
	d := newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext, RotateKeyDestroyOld)
	retired := d.read().Other
	result := d.rotate(RotateKeyNew)
	if result.Other.Equal(retired) || result.OtherSlot != slotNext || !result.OtherPrivate {
		t.Errorf("new after a destroyed key left %+v", result)
	}
	if want := []string{"gate.key", "gate.key.next", "gate.key.next.pub", "gate.pub"}; !slices.Equal(d.names(), want) {
		t.Errorf("new left the files %v", d.names())
	}
}

func TestOwnerSetBeforePublish(t *testing.T) {
	originalChown, originalOwner := rotationChown, rotationOwner
	t.Cleanup(func() { rotationChown, rotationOwner = originalChown, originalOwner })
	rotationOwner = func(fs.FileInfo) (int, int) { return 4711, 4712 }
	isOwned := map[string]bool{}
	rotationChown = func(file *os.File, uid, gid int) error {
		if uid != 4711 || gid != 4712 {
			t.Errorf("%s gets owner %d:%d, not that of the signing key", file.Name(), uid, gid)
		}
		isOwned[file.Name()] = true
		return nil
	}
	published := map[string]bool{}
	setRotationHook(t, func(operation, path string) {
		name, isTemporary := strings.CutSuffix(path, ".tmp")
		if operation != "rename" || !isTemporary {
			return
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0o600)
		if strings.HasSuffix(name, ".pub") {
			want = 0o644
		}
		if !isOwned[path] || info.Mode() != want {
			t.Errorf("MUTATION-EFFECT rotate-published-before-its-owner %s, after %d other names\nowner set %v and mode %v", filepath.Base(name), len(published), isOwned[path], info.Mode())
		}
		delete(isOwned, path)
		published[filepath.Base(name)] = true
	})
	d := newKeyDirectory(t, RotateKeyNew, RotateKeyUseNext, RotateKeyUseOld, RotateKeyDestroyNext)
	if want := []string{"gate.key.next", "gate.key.next.pub", "gate.key.old.pub", "gate.pub"}; !slices.Equal(slices.Sorted(maps.Keys(published)), want) {
		t.Errorf("published %v, want %v", slices.Sorted(maps.Keys(published)), want)
	}

	// Without the owner a file never gets its name.
	refusal := errors.New("not permitted")
	rotationChown = func(*os.File, int, int) error { return refusal }
	before := d.files()
	if _, err := d.run(RotateKeyNew); !errors.Is(err, refusal) {
		t.Errorf("new without an owner: %v", err)
	}
	if !maps.Equal(before, d.files()) {
		t.Errorf("new without an owner left %v", d.names())
	}
}

func TestForeignOwnerSiblingRefused(t *testing.T) {
	original := rotationOwner
	t.Cleanup(func() { rotationOwner = original })
	for _, file := range []string{"gate.key.next", "gate.key.next.pub"} {
		d := newKeyDirectory(t, RotateKeyNew)
		rotationOwner = func(info fs.FileInfo) (int, int) {
			if info.Name() == file {
				return 0, 0
			}
			return 4711, 4712
		}
		for _, action := range allRotateKeyActions {
			d.refused(action, d.name(file)+" has mode")
			d.refused(action, "owner 0:0, but "+d.key()+" has owner 4711:4712")
		}
		rotationOwner = original
	}
	for _, mode := range []os.FileMode{0o640, 0o604} {
		d := newKeyDirectory(t, RotateKeyNew)
		if err := os.Chmod(d.name("gate.key.next"), mode); err != nil {
			t.Fatal(err)
		}
		for _, action := range allRotateKeyActions {
			d.refused(action, d.name("gate.key.next")+" has mode")
		}
	}
}

func TestSymlinkSiblingRefused(t *testing.T) {
	for _, file := range []string{"gate.key.next", "gate.key.next.pub", "gate.key.old", "gate.key.old.pub"} {
		d := newKeyDirectory(t)
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		content := []byte(private)
		if strings.HasSuffix(file, ".pub") {
			content = public
		}
		target := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(target, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, d.name(file)); err != nil {
			t.Fatal(err)
		}
		for _, action := range allRotateKeyActions {
			d.refused(action, d.name(file)+" has mode L")
		}
		if got := d.read(); got.Other != nil {
			t.Errorf("a link at %s reads as %+v", file, got)
		}
		if kept, err := os.ReadFile(target); err != nil || !bytes.Equal(kept, content) {
			t.Errorf("the target of %s changed: %v", file, err)
		}
	}
}

func TestRotateKeyRefusesCollidingPublicPath(t *testing.T) {
	d := newKeyDirectory(t, RotateKeyNew)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(d.path, alias); err != nil {
		t.Fatal(err)
	}
	before := d.files()
	for _, directory := range []string{d.path, alias} {
		for _, name := range []string{"gate.key", "GATE.KEY", "gate.key.next", "gate.key.next.pub", "gate.key.old", "gate.key.old.pub", "gate.key.next.tmp"} {
			if _, err := RotateKeyFiles(d.key(), filepath.Join(directory, name), RotateKeyUseNext); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Errorf("public key path %s: %v", name, err)
			}
		}
	}
	if _, err := RotateKeyFiles(d.key(), "", RotateKeyUseNext); err == nil {
		t.Error("an empty public key path is accepted")
	}
	if !maps.Equal(before, d.files()) {
		t.Error("a refused path changed the files")
	}

	// gate.key.tmp would be removed as the temporary file of gate.key.
	if err := os.Rename(d.key(), d.name("master.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateKeyFiles(d.name("master.tmp"), d.name("master"), RotateKeyNew); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Errorf("a key at the temporary name of its public file: %v", err)
	}
}

func TestRotateKeyActionValues(t *testing.T) {
	for _, action := range allRotateKeyActions {
		var got RotateKeyAction
		if err := got.Set(action.String()); err != nil || got != action {
			t.Errorf("Set(%q) = %v, %q", action, err, got)
		}
	}
	for _, value := range []string{"", "NEW", "destroy", "next"} {
		var got RotateKeyAction
		if err := got.Set(value); err == nil || got != "" {
			t.Errorf("Set(%q) = %v, %q", value, err, got)
		}
	}
	d := newKeyDirectory(t)
	d.refused("destroy", "unknown")
}

func TestRotateKeyReport(t *testing.T) {
	d := newKeyDirectory(t)
	encode := base64.StdEncoding.EncodeToString
	const restart = "restart-the-signer"
	first := d.read().Active
	made := d.rotate(RotateKeyNew)
	second := made.Other
	switched := d.rotate(RotateKeyUseNext)
	again := d.rotate(RotateKeyUseNext)
	back := d.rotate(RotateKeyUseOld)
	destroyed := d.rotate(RotateKeyDestroyNext)
	nothing := d.rotate(RotateKeyDestroyNext)
	for _, test := range []struct {
		result  KeyFilesResult
		action  RotateKeyAction
		signs   ed25519.PublicKey
		want    []string
		without []string
	}{
		{made, RotateKeyNew, first, []string{encode(second) + " (in slot next)\n", "Compare these with the approval card."}, []string{restart, "Already"}},
		{switched, RotateKeyUseNext, second, []string{encode(first) + " (in slot old)\n", restart, "standing grants", "Back up the signer's key directory now."}, []string{"Already", "keyset init"}},
		{again, RotateKeyUseNext, second, []string{"Already switched.", restart, "Back up"}, nil},
		{back, RotateKeyUseOld, first, []string{encode(second) + " (in slot next)\n", restart, "standing grants", `run "sshgate keyset init"`}, []string{"Back up"}},
		{destroyed, RotateKeyDestroyNext, first, []string{encode(second) + " (in slot old, public half only"}, []string{restart, "Nothing"}},
		{nothing, RotateKeyDestroyNext, first, []string{"Nothing to destroy."}, []string{restart}},
		{KeyFilesResult{KeyFiles: KeyFiles{Active: first}}, RotateKeyDestroyOld, first, []string{"none"}, nil},
	} {
		text := test.result.Report(test.action, restart)
		for _, want := range append(test.want, "Signs after a restart: "+encode(test.signs)+"\n") {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in:\n%s", test.action, want, text)
			}
		}
		for _, bad := range test.without {
			if strings.Contains(text, bad) {
				t.Errorf("%s: %q in:\n%s", test.action, bad, text)
			}
		}
	}
}
