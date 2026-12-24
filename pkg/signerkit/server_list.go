package signerkit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

const (
	serverListVersion  = 1
	maxServerListBytes = 4 << 20
)

// ServerList is the signer's own server list and its file. Only the running
// daemon writes it, under the approval engine's lock; every request reads it.
//
// A list that can't be read makes the signer refuse, never sign: without it
// nobody can tell which server a request is for. A nil ServerList is a signer
// that keeps none, so its rule is off.
type ServerList struct {
	path  string
	keys  *XferRegistry
	write func(path string, data []byte, mode os.FileMode) error // atomicWrite; tests make it fail

	reports sync.Mutex // the file of the reported key ids; taken before mu

	mu     sync.RWMutex
	broken error // the file can't be read, or nobody knows which one is on disk
	on     bool
	last   listChange
	listed []listedServer
	list   serverlist.List // on and listed, as the rules take them; never changed in place
}

// serverListFile is the file. On is a pointer because a file without it must
// not turn the rule off.
type serverListFile struct {
	Version int            `json:"version"`
	On      *bool          `json:"on"`
	Last    listChange     `json:"last"`
	Servers []listedServer `json:"servers"`
}

// listChange is the last change of the list. PlanHash is empty after a removal.
type listChange struct {
	PlanHash string    `json:"plan_hash"`
	By       string    `json:"by"`
	At       time.Time `json:"at"`
}

type listedServer struct {
	ap.ServerEntry
	EnrolledBy string    `json:"enrolled_by"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

var _ lifecycle.Servers = (*ServerList)(nil)

// LoadServerList reads the list at path. It never fails: a daemon with a bad
// list has to start, so that it can say why it signs nothing. keys is where an
// enrollment saves transfer keys, nil for a signer that keeps none.
func LoadServerList(path string, keys *XferRegistry) *ServerList {
	l := &ServerList{path: path, keys: keys, write: atomicWrite}
	l.Reload()
	return l
}

// Reload reads the file again. After a write whose fate is unknown, only the
// file says which list is in force.
func (l *ServerList) Reload() {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := readServerList(l.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		slog.Info("signer: no server list yet, so no server name is checked", "path", l.path)
		l.setLocked(false, listChange{}, nil)
	case err != nil:
		slog.Error("signer: the server list can't be read, so nothing is signed", "path", l.path, "err", err)
		l.broken = err
	default:
		l.setLocked(*f.On, f.Last, f.Servers)
	}
}

func (l *ServerList) setLocked(on bool, last listChange, listed []listedServer) {
	l.broken, l.on, l.last, l.listed = nil, on, last, listed
	l.list = serverlist.List{On: on, Entries: make([]ap.ServerEntry, len(listed))}
	for i, s := range listed {
		l.list.Entries[i] = s.ServerEntry
	}
}

func readServerList(path string) (serverListFile, error) {
	var f serverListFile
	err := readStateFile(path, &f)
	return f, err
}

// readStateFile reads a file that only this signer writes, and checks it with
// f.decode. A file that somebody else can read or change is an error.
func readStateFile(path string, f interface{ decode(data []byte) error }) error {
	before, err := os.Lstat(path)
	if err != nil {
		return err
	}
	// Opening a pipe would block, and a link could point to a file that others
	// can write.
	if !before.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, info) {
		return errors.New("the file was replaced while it was opened")
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("insecure mode %#o (group and other bits must be off)", mode)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxServerListBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxServerListBytes {
		return fmt.Errorf("larger than %d bytes", maxServerListBytes)
	}
	if err := f.decode(data); err != nil {
		return err
	}
	// The file may come from a write that failed right before this step. What a
	// restart concludes from it must stay true after a power cut.
	return syncDir(filepath.Dir(path))
}

// decodeState decodes a state file strictly: no unknown field, and nothing after
// the JSON.
func decodeState(data []byte, f any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(f); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("there is something after the JSON")
	}
	return nil
}

func (f *serverListFile) decode(data []byte) error {
	if err := decodeState(data, f); err != nil {
		return err
	}
	if f.Version != serverListVersion {
		return fmt.Errorf("version %d; this signer reads version %d", f.Version, serverListVersion)
	}
	if f.On == nil {
		return errors.New("on is missing")
	}
	if f.Last.By != "" && !ap.ValidOperatorID(f.Last.By) || f.Last.PlanHash != "" && !ap.ValidSHA256Hex(f.Last.PlanHash) {
		return errors.New("last is not a change that a signer writes")
	}
	list := serverlist.List{On: *f.On}
	for _, s := range f.Servers {
		if !ap.ValidOperatorID(s.EnrolledBy) || s.EnrolledAt.IsZero() {
			return fmt.Errorf("%s: enrolled_by or enrolled_at is missing or wrong", s.Name)
		}
		list.Entries = append(list.Entries, s.ServerEntry)
	}
	return list.Validate()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// List is the list in force. Its entries are shared: read only.
func (l *ServerList) List() (serverlist.List, error) {
	if l == nil {
		return serverlist.List{}, nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.listLocked()
}

// inForce is the list for a function that While runs. While has made sure that
// it is usable.
func (l *ServerList) inForce() serverlist.List {
	if l == nil {
		return serverlist.List{}
	}
	return l.list
}

func (l *ServerList) listLocked() (serverlist.List, error) {
	if l.broken != nil {
		return serverlist.List{}, ap.RefuseListUnusable()
	}
	return l.list, nil
}

// Unusable is why List fails, for whoever has to repair it. It can name files,
// so no client gets it.
func (l *ServerList) Unusable() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.broken
}

// Last is the plan of the enrollment that changed the list last, empty after a
// removal, and the operator of that change.
func (l *ServerList) Last() (planHash, by string) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.last.PlanHash, l.last.By
}

// Enrolled says who enrolled the server with that name, and when.
func (l *ServerList) Enrolled(name string) (by string, at time.Time) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, s := range l.listed {
		if strings.EqualFold(s.Name, name) {
			return s.EnrolledBy, s.EnrolledAt
		}
	}
	return "", time.Time{}
}

// Enroll applies an approved card, if the list and the transfer keys still make
// the same of it. The transfer keys go first: alone they sign nothing. An error
// means that the outcome is not certain, so nobody may write one down.
func (l *ServerList) Enroll(card ap.EnrollServers, planHash, by string, at time.Time) (ap.EnrollDone, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	list, err := l.listLocked()
	if err != nil {
		return ap.EnrollDone{}, err
	}
	var after serverlist.List
	stale := false
	work := func(keys serverlist.Keys) (map[serverlist.XferSlot]serverlist.XferKeys, error) {
		now, then, err := serverlist.Enroll(list, card, keys, nil, nil)
		if stale = err != nil || !serverlist.SameEffect(card, now); stale {
			return nil, nil
		}
		after = then
		return serverlist.SavedKeys(now), nil
	}
	if l.keys == nil {
		_, err = work(nil)
	} else {
		err = l.keys.change(func() (map[serverlist.XferSlot]serverlist.XferKeys, error) { return work(l.keys.keysLocked) })
	}
	switch {
	case stale:
		return ap.EnrollDone{Reason: ap.EnrollListChanged}, nil
	case err != nil:
		slog.Error("signer: an approved enrollment's transfer keys can't be saved", "err", err)
		return ap.EnrollDone{Reason: ap.EnrollWriteFailed}, nil
	}
	listed := make([]listedServer, len(after.Entries))
	for i, e := range after.Entries {
		listed[i] = listedServer{ServerEntry: e, EnrolledBy: by, EnrolledAt: at.UTC()}
		for _, old := range l.listed {
			if reflect.DeepEqual(old.ServerEntry, e) {
				listed[i] = old
			}
		}
	}
	// The file is written even if only transfer keys changed: its plan hash is
	// how a restart knows that this card was applied.
	if err := l.saveLocked(after.On, listChange{planHash, by, at.UTC()}, listed); err != nil {
		if l.broken != nil {
			return ap.EnrollDone{}, err
		}
		slog.Error("signer: an approved enrollment can't be saved", "err", err)
		return ap.EnrollDone{Reason: ap.EnrollWriteFailed}, nil
	}
	return ap.EnrollDone{Applied: true}, nil
}

// Remove takes a server off the list, if it is still the one that was shown.
// After a storage_uncertain error nobody knows whether it is gone; after any
// other error it is still there.
func (l *ServerList) Remove(shown ap.ServerEntry, by string, at time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.listLocked(); err != nil {
		return err
	}
	rest := make([]listedServer, 0, len(l.listed))
	for _, s := range l.listed {
		if !reflect.DeepEqual(s.ServerEntry, shown) {
			rest = append(rest, s)
		}
	}
	if len(rest) == len(l.listed) {
		return lifecycle.ErrServerChanged
	}
	return l.saveLocked(l.on, listChange{By: by, At: at.UTC()}, rest)
}

// saveLocked writes the file, and only then changes the list in force. If the
// write is uncertain, the list is broken until the next Reload.
func (l *ServerList) saveLocked(on bool, last listChange, listed []listedServer) error {
	data, err := json.MarshalIndent(serverListFile{Version: serverListVersion, On: &on, Last: last, Servers: listed}, "", "  ")
	if err != nil {
		return fmt.Errorf("server list: %w", err)
	}
	if err := l.write(l.path, data, 0o600); err != nil {
		var uncertain *uncertainWriteError
		if errors.As(err, &uncertain) {
			l.broken = err
			return &ap.CodeError{Code: ap.CodeStorageUncertain, Msg: "server list: " + err.Error()}
		}
		return fmt.Errorf("write server list: %w", err)
	}
	l.setLocked(on, last, listed)
	return nil
}

// Holds reports whether the list still says what it said about a request.
func (l *ServerList) Holds(was *ap.ServerCheck, targets []serverlist.Target) error {
	return l.While(was, targets, func() error { return nil })
}

// While runs sign if the list still says what it said about the request. The
// list can't change until sign returns, so sign must not wait for a person or
// for the list.
func (l *ServerList) While(was *ap.ServerCheck, targets []serverlist.Target, sign func() error) error {
	if l == nil {
		return sign()
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	list, err := l.listLocked()
	if err != nil {
		return err
	}
	if err := serverlist.Holds(list, was, targets); err != nil {
		return err
	}
	return sign()
}

// ApprovalServers is the server list for the approval engine, nil if this signer
// keeps none.
func (s *Service) ApprovalServers() lifecycle.Servers {
	if s.daemon.ServerList == nil {
		return nil // not a nil *ServerList in the interface, which would count as a list
	}
	return s.daemon.ServerList
}
