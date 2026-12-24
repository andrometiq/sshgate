package signerkit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Key files of a rotation, all beside the signing key K: K.next and K.next.pub
// hold the new key before the switch, K.old and K.old.pub the previous one after it.
const (
	slotNext = "next"
	slotOld  = "old"
)

// RotateKeyAction is the value of the signers' --rotate-key flag (a flag.Value).
type RotateKeyAction string

const (
	RotateKeyNew         RotateKeyAction = "new"
	RotateKeyUseNext     RotateKeyAction = "use-next"
	RotateKeyUseOld      RotateKeyAction = "use-old"
	RotateKeyDestroyOld  RotateKeyAction = "destroy-old"
	RotateKeyDestroyNext RotateKeyAction = "destroy-next"
)

func (a RotateKeyAction) String() string { return string(a) }

// Set refuses every value that is not one of the five actions, the empty one too.
func (a *RotateKeyAction) Set(value string) error {
	switch action := RotateKeyAction(value); action {
	case RotateKeyNew, RotateKeyUseNext, RotateKeyUseOld, RotateKeyDestroyOld, RotateKeyDestroyNext:
		*a = action
		return nil
	}
	return errors.New("want new, use-next, use-old, destroy-old or destroy-next")
}

// KeyFiles is the public view of the key directory.
type KeyFiles struct {
	Active       ed25519.PublicKey // the key in K: it signs after a restart
	Other        ed25519.PublicKey // the second key; nil if there is none
	OtherSlot    string            // "next" or "old"; empty if there is none
	OtherPrivate bool              // Other's private file is here and passes LoadKey
}

// KeyFilesResult is the state an action leaves behind.
type KeyFilesResult struct {
	KeyFiles
	AlreadyDone bool // the switch or the destruction had happened before
}

// Seams for the tests: rotationHook runs before every file operation of an
// action; the other two set and read the owner and group of a file.
var (
	rotationHook  = func(operation, path string) {}
	rotationChown = (*os.File).Chown
	rotationOwner = func(info fs.FileInfo) (uid, gid int) {
		stat := info.Sys().(*syscall.Stat_t)
		return int(stat.Uid), int(stat.Gid)
	}
)

// ReadKeyFiles reads K and its second key anew, without a lock. Two rules hold:
// a sibling file with the key in K counts as absent, and slot next hides
// K.old.pub. A bad sibling is no error: Other then comes from its public file,
// with OtherPrivate false. The error means that K itself is unusable.
//
// To sign with Other, call LoadKey(siblingPath(keyPath, OtherSlot)) and
// compare the key with Other: the files may have changed since.
func ReadKeyFiles(keyPath string) (KeyFiles, error) {
	key, err := LoadKey(keyPath)
	if err != nil {
		return KeyFiles{}, err
	}
	files := KeyFiles{Active: publicHalf(key)}
	for _, slot := range []string{slotNext, slotOld} {
		if other, private := readSlot(keyPath, slot, files.Active); other != nil {
			files.Other, files.OtherSlot, files.OtherPrivate = other, slot, private
			break
		}
	}
	return files, nil
}

func siblingPath(keyPath, slot string) string { return keyPath + "." + slot }

func publicHalf(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

func readPublicFile(path string) (ed25519.PublicKey, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("public key %s is not a regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %s is %d bytes; want %d", path, len(data), ed25519.PublicKeySize)
	}
	return data, nil
}

// readSlot returns the slot's key and whether its private file is usable. The
// public file counts when the private one is gone, damaged or a duplicate.
func readSlot(keyPath, slot string, active ed25519.PublicKey) (ed25519.PublicKey, bool) {
	path := siblingPath(keyPath, slot)
	if key, err := LoadKey(path); err == nil && !publicHalf(key).Equal(active) {
		return publicHalf(key), true
	}
	if public, err := readPublicFile(path + ".pub"); err == nil && !public.Equal(active) {
		return public, false
	}
	return nil, false
}

// RotateKeyFiles runs one action on the files of the signing key keyPath, whose
// public file is pubPath, and holds a lock on the directory meanwhile. After a
// crash at any point the same action goes on. A running signer keeps the key it
// loaded; a switch takes effect at its next start.
//
// If a file operation fails, the result still holds the key files as they now
// are, and the error says whether the switch is done and which key signs.
//
// destroy-old asks nothing here: a person's command goes through DestroyOldKey.
func RotateKeyFiles(keyPath, pubPath string, action RotateKeyAction) (KeyFilesResult, error) {
	return rotateKeyFiles(keyPath, pubPath, action, func() error { return nil })
}

// rotateKeyFiles runs check under the lock, before it touches any file. An error
// of check ends the action there.
func rotateKeyFiles(keyPath, pubPath string, action RotateKeyAction, check func() error) (KeyFilesResult, error) {
	if err := checkPublicPath(keyPath, pubPath); err != nil {
		return KeyFilesResult{}, err
	}
	directory, err := os.Open(filepath.Dir(keyPath))
	if err != nil {
		return KeyFilesResult{}, fmt.Errorf("open key directory: %w", err)
	}
	defer directory.Close() // releases the lock
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX); err != nil {
		return KeyFilesResult{}, fmt.Errorf("lock key directory: %w", err)
	}
	if err := check(); err != nil {
		return KeyFilesResult{}, err
	}
	r, err := openRotation(keyPath, pubPath)
	if err != nil {
		return KeyFilesResult{}, err
	}
	var alreadyDone bool
	switch {
	case r.err != nil:
	case action == RotateKeyNew:
		err = r.create()
	case action == RotateKeyUseNext:
		alreadyDone, err = r.use(slotNext, slotOld)
	case action == RotateKeyUseOld:
		alreadyDone, err = r.use(slotOld, slotNext)
	case action == RotateKeyDestroyOld:
		alreadyDone, err = r.destroy(slotOld)
	case action == RotateKeyDestroyNext:
		alreadyDone, err = r.destroy(slotNext)
	default:
		err = fmt.Errorf("unknown --rotate-key action %q", action)
	}
	if err != nil {
		return KeyFilesResult{}, err
	}
	files, err := ReadKeyFiles(keyPath)
	if r.err == nil || err != nil {
		return KeyFilesResult{files, alreadyDone}, errors.Join(r.err, err)
	}
	state := "this run did not switch the signing key"
	if r.isSwitched {
		state = "the switch is done"
	}
	return KeyFilesResult{files, false}, fmt.Errorf("%s, but a file operation failed: %w; after a restart %s signs; correct the cause and run the same command again",
		state, r.err, base64.StdEncoding.EncodeToString(files.Active))
}

// siblingPaths are the names an action may write or remove beside K and K.pub.
func siblingPaths(keyPath string) []string {
	next, old := siblingPath(keyPath, slotNext), siblingPath(keyPath, slotOld)
	return []string{next, next + ".pub", old, old + ".pub"}
}

// checkPublicPath refuses a public key path that would make an action overwrite
// or remove a private key.
func checkPublicPath(keyPath, pubPath string) error {
	if keyPath == "" || pubPath == "" {
		return errors.New("rotate key: the paths of the private and of the public signing key are both required")
	}
	keyDirectory, err := os.Stat(filepath.Dir(keyPath))
	if err != nil {
		return fmt.Errorf("key directory: %w", err)
	}
	pubDirectory, err := os.Stat(filepath.Dir(pubPath))
	if err != nil {
		return fmt.Errorf("public key directory: %w", err)
	}
	if !os.SameFile(keyDirectory, pubDirectory) {
		return nil
	}
	public := filepath.Base(pubPath)
	for _, path := range append(siblingPaths(keyPath), keyPath) {
		name := filepath.Base(path)
		if strings.EqualFold(public, name) || strings.EqualFold(public, name+".tmp") || strings.EqualFold(public+".tmp", name) {
			return fmt.Errorf("public key path %s collides with the private key's files", pubPath)
		}
	}
	return nil
}

// keyRotation is one running action. After the first failed file operation the
// others do nothing, and err holds the failure.
type keyRotation struct {
	keyPath, pubPath string
	uid, gid         int // owner and group of K
	active           ed25519.PublicKey
	present          map[string]bool // the siblings that exist
	isSwitched       bool            // the rename to K has happened
	err              error
}

// openRotation loads K, removes leftover .tmp files and duplicates of K,
// refuses siblings that no action can have made, and corrects K.pub.
func openRotation(keyPath, pubPath string) (*keyRotation, error) {
	r := &keyRotation{keyPath: keyPath, pubPath: pubPath, present: map[string]bool{}}
	for _, path := range append(siblingPaths(keyPath), pubPath) {
		r.remove(path + ".tmp")
	}
	key, err := LoadKey(keyPath)
	if err != nil {
		return nil, errors.Join(r.err, err)
	}
	if r.err != nil {
		return r, nil // RotateKeyFiles reports it with the state of the files
	}
	info, err := os.Lstat(keyPath)
	if err != nil {
		return nil, err
	}
	r.active = publicHalf(key)
	r.uid, r.gid = rotationOwner(info)
	for _, path := range siblingPaths(keyPath) {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		uid, gid := rotationOwner(info)
		isPrivate := !strings.HasSuffix(path, ".pub")
		if !info.Mode().IsRegular() || uid != r.uid || isPrivate && info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s has mode %v and owner %d:%d, but %s has owner %d:%d; --rotate-key never makes such a file, so correct or remove it by hand",
				path, info.Mode(), uid, gid, keyPath, r.uid, r.gid)
		}
		r.present[path] = true
	}
	for _, path := range siblingPaths(keyPath) {
		var public ed25519.PublicKey
		if strings.HasSuffix(path, ".pub") {
			public, _ = readPublicFile(path)
		} else if key, err := LoadKey(path); err == nil {
			public = publicHalf(key)
		}
		if public.Equal(r.active) {
			r.remove(path)
		}
	}
	r.sync(filepath.Dir(keyPath))
	next, old := siblingPath(keyPath, slotNext), siblingPath(keyPath, slotOld)
	if r.present[next] && r.present[old] {
		return nil, fmt.Errorf("%s and %s both hold a private key; --rotate-key never leaves both, so move the wrong one away by hand", next, old)
	}
	// A crash inside a switch leaves the previous key in K.pub. A missing one
	// without siblings may belong to a running --init, which removes K if
	// K.pub appears before it writes it.
	public, err := os.ReadFile(pubPath)
	isUnfinishedInit := errors.Is(err, fs.ErrNotExist) && len(r.present) == 0
	if !isUnfinishedInit && !bytes.Equal(public, r.active) {
		r.write(pubPath, r.active, 0o644)
	}
	return r, nil
}

// create makes the new key in slot next, or finishes an interrupted create.
func (r *keyRotation) create() error {
	next, old := siblingPath(r.keyPath, slotNext), siblingPath(r.keyPath, slotOld)
	const giveUp = `run --rotate-key=destroy-next, then "sshgate keyset prune" on every machine and login that uses this signer`
	var key ed25519.PrivateKey
	var err error
	switch {
	case r.present[old]:
		return fmt.Errorf(`the last rotation is not finished: %s exists; run "sshgate keyset prune" on every machine and login that uses this signer, then --rotate-key=destroy-old`, old)
	case r.present[next]:
		if key, err = LoadKey(next); err != nil {
			return fmt.Errorf("the new key is unusable: %w; %s", err, giveUp)
		}
	case r.present[next+".pub"]:
		return fmt.Errorf("the new key %s is gone, but its public half exists; %s", next, giveUp)
	default:
		if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return fmt.Errorf("generate signing key: %w", err)
		}
		r.write(next, key, 0o600)
	}
	r.write(next+".pub", publicHalf(key), 0o644)
	r.remove(old + ".pub")
	r.sync(filepath.Dir(r.keyPath))
	return nil
}

// use makes the key in slot from the signing key and moves the current one to
// slot to. The rename is the only commit point, and the new public file is
// complete before it, so that a full or read-only directory switches nothing.
func (r *keyRotation) use(from, to string) (alreadyDone bool, err error) {
	source, target, directory := siblingPath(r.keyPath, from), siblingPath(r.keyPath, to), filepath.Dir(r.keyPath)
	switch {
	case r.present[source]:
	case r.present[target]:
		return true, nil
	case from == slotNext:
		return false, fmt.Errorf("there is no new key in %s: run --rotate-key=new first", source)
	default:
		return false, fmt.Errorf("there is no old key in %s: it was destroyed, or there was no switch", source)
	}
	key, err := LoadKey(source)
	if err != nil {
		return false, fmt.Errorf("cannot switch: %w", err)
	}
	r.stage(r.pubPath, publicHalf(key), 0o644)
	r.write(target+".pub", r.active, 0o644)
	r.do("link", target, func() error { return os.Link(r.keyPath, target) })
	r.sync(directory)
	r.do("rename", source, func() error { return os.Rename(source, r.keyPath) })
	r.isSwitched = r.err == nil
	r.sync(directory)
	r.publish(r.pubPath)
	r.remove(source + ".pub")
	r.sync(directory)
	return false, nil
}

// destroy removes the private key of a slot and keeps its public half in
// K.old.pub, so that the signer can still take the key off a host.
func (r *keyRotation) destroy(slot string) (alreadyDone bool, err error) {
	path, kept := siblingPath(r.keyPath, slot), siblingPath(r.keyPath, slotOld)+".pub"
	if !r.present[path] && (slot == slotOld || !r.present[path+".pub"]) {
		return true, nil
	}
	if r.present[path] {
		if err := checkOnlyName(path); err != nil {
			return false, err
		}
	}
	if key, _ := readSlot(r.keyPath, slot, r.active); key != nil {
		if stored, err := readPublicFile(kept); err != nil || !stored.Equal(key) {
			r.write(kept, key, 0o644)
		}
	}
	r.remove(path)
	if slot == slotNext {
		r.remove(path + ".pub")
	}
	r.sync(filepath.Dir(r.keyPath))
	return false, nil
}

// checkOnlyName refuses a private key file with a second name, which would
// outlive its destruction. An --init killed between its link and its remove
// leaves one, K.tmp-*. It isn't removed here: an --init that is still running
// and misses that name removes K.
func checkOnlyName(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Sys().(*syscall.Stat_t).Nlink == 1 {
		return nil
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	names := []string{}
	for _, entry := range entries {
		if other, err := entry.Info(); err == nil && entry.Name() != filepath.Base(path) && os.SameFile(info, other) {
			names = append(names, filepath.Join(filepath.Dir(path), entry.Name()))
		}
	}
	if len(names) == 0 {
		names = append(names, "a hard link outside this directory")
	}
	return fmt.Errorf("nothing was destroyed: the key file %s has another name: %s; make sure that no --init is running, remove that name by hand and run the same command again", path, strings.Join(names, ", "))
}

func (r *keyRotation) do(operation, path string, run func() error) {
	if r.err == nil {
		rotationHook(operation, path)
		r.err = run()
	}
}

// write replaces path with a file that has its final content, owner and mode
// before it gets the name. A crash leaves at most path.tmp.
func (r *keyRotation) write(path string, data []byte, mode os.FileMode) {
	r.stage(path, data, mode)
	r.publish(path)
}

// stage makes the complete path.tmp.
func (r *keyRotation) stage(path string, data []byte, mode os.FileMode) {
	temporary := path + ".tmp"
	var file *os.File
	r.do("create", temporary, func() (err error) {
		file, err = os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		return err
	})
	if r.err != nil {
		return
	}
	defer file.Close()
	r.do("write", temporary, func() error { _, err := file.Write(data); return err })
	r.do("chown", temporary, func() error { return rotationChown(file, r.uid, r.gid) })
	r.do("chmod", temporary, func() error { return file.Chmod(mode) })
	r.do("sync", temporary, file.Sync)
	if r.err != nil {
		_ = os.Remove(temporary)
	}
}

// publish gives the staged file its name.
func (r *keyRotation) publish(path string) {
	r.do("rename", path+".tmp", func() error {
		err := os.Rename(path+".tmp", path)
		if err != nil {
			_ = os.Remove(path + ".tmp")
		}
		return err
	})
	r.sync(filepath.Dir(path))
}

func (r *keyRotation) remove(path string) {
	r.do("remove", path, func() error {
		if err := os.Remove(path); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	})
	delete(r.present, path)
}

func (r *keyRotation) sync(directory string) {
	r.do("sync", directory, func() error {
		file, err := os.Open(directory)
		if err != nil {
			return err
		}
		defer file.Close()
		return file.Sync()
	})
}
