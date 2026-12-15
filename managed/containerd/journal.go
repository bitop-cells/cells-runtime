package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	journalName  = "journal.json"
	journalLock  = "journal.lock"
	journalLimit = 8 << 20
	// Decimal fields grow by at most 122 bytes. "preparing" is the longest phase.
	journalReserve = 256
)

type journalImage struct {
	Enrollment Enrollment        `json:"enrollment"`
	Records    map[string]Record `json:"records"`
	Checksum   string            `json:"sha256,omitempty"`
}

// Hash the canonical object with the checksum field omitted.
func (s journalImage) encode() ([]byte, error) {
	s.Checksum = ""
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	s.Checksum = fmt.Sprintf("%x", sha256.Sum256(b))
	return json.Marshal(s)
}

var journalNext = map[string]string{
	"preparing": "starting", "starting": "running", "running": "stopping",
	"stopping": "stopped", "stopped": "starting", "deleting": "released", "released": "",
}

func (s journalImage) validate() error {
	if s.Records == nil {
		return errInvalid
	}
	tokens, names := make(map[string]bool), make(map[string]bool)
	active := false
	for id, r := range s.Records {
		b := r.Binding
		_, known := journalNext[r.Phase]
		if !known || id != b.ID || !b.valid(s.Enrollment.Provider) ||
			(r.Phase == "preparing" && b.Generation != 1) || tokens[b.Allocation] || names[b.Name] {
			return errInvalid
		}
		tokens[b.Allocation], names[b.Name] = true, true
		if r.Phase != "released" {
			if active {
				return errBusy
			}
			active = true
		}
	}
	return nil
}

func journalTransition(old, next Record) bool {
	if old.Phase == "" {
		return next.Phase == "preparing" && next.Binding.Generation == 1
	}
	if old.Phase == "released" {
		return next == old
	}
	if old.Phase == "stopped" && next.Phase == "starting" {
		old.Binding.Generation++
	}
	interrupted := old.Phase == "starting" && next.Phase == "stopping" && old.Binding.Generation > 1
	return old.Binding == next.Binding && (interrupted || next.Phase == old.Phase ||
		next.Phase == "deleting" || next.Phase == journalNext[old.Phase])
}

// Journal holds the exclusive lock for the lifetime of one enrolled worker.
type Journal struct {
	mu   sync.Mutex
	root *os.Root
	dir  *os.File
	lock *os.File
	info os.FileInfo
	sum  [sha256.Size]byte
	data journalImage
}

func openJournal(dir string, enrollment Enrollment, initialize bool) (*Journal, error) {
	if !label.MatchString(enrollment.Host) || !label.MatchString(enrollment.Owner) ||
		!label.MatchString(enrollment.Runner) || enrollment.Owner == enrollment.Runner || !enrollment.Provider.valid() {
		return nil, errInvalid
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	j := &Journal{root: root, data: journalImage{Enrollment: enrollment}}
	if err := j.open(initialize); err != nil {
		j.Close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) open(initialize bool) error {
	var err error
	j.dir, err = j.root.Open(".")
	if err != nil {
		return err
	}
	if err := j.context(); err != nil {
		return err
	}
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if initialize {
		// The permanent lock also prevents reinitialization after loss of state.
		if _, err := j.dir.ReadDir(1); err != io.EOF {
			return errUnavailable
		}
		flags |= os.O_CREATE | os.O_EXCL
	} else if _, err := j.checkFile(journalLock, nil); err != nil {
		return err
	}
	j.lock, err = j.root.OpenFile(journalLock, flags, 0600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(j.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return errBusy
		}
		return err
	}
	if err := j.context(); err != nil {
		return err
	}
	if initialize {
		if err := j.dir.Sync(); err != nil {
			return err
		}
		j.data.Records = make(map[string]Record)
		return j.commit(j.data, false)
	}
	b, info, err := j.readFile()
	if err != nil {
		return err
	}
	var data journalImage
	if json.Unmarshal(b, &data) != nil || data.Enrollment != j.data.Enrollment || data.validate() != nil {
		return errUnavailable
	}
	canonical, err := data.encode()
	if err != nil || !bytes.Equal(b, canonical) {
		return errUnavailable
	}
	j.data, j.info, j.sum = data, info, sha256.Sum256(b)
	// An interrupted rename can leave either image in place. Finish sealing
	// the one that survived before allowing another transaction.
	current, pending := j.marks()
	if !current && !pending {
		return errUnavailable
	}
	if current && pending {
		return nil
	}
	if err := j.dir.Sync(); err != nil {
		return err
	}
	if current {
		return j.mark(sha256.Size, j.sum)
	}
	return j.mark(0, j.sum)
}

func (j *Journal) marks() (current, pending bool) {
	var b [2*sha256.Size + 1]byte
	n, err := j.lock.ReadAt(b[:], 0)
	if n != 2*sha256.Size || err != io.EOF {
		return false, false
	}
	return bytes.Equal(b[:sha256.Size], j.sum[:]), bytes.Equal(b[sha256.Size:n], j.sum[:])
}

func (j *Journal) mark(offset int64, sum [sha256.Size]byte) error {
	if _, err := j.lock.WriteAt(sum[:], offset); err != nil {
		return err
	}
	return j.lock.Sync()
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.root == nil {
		return nil
	}
	err := j.root.Close()
	j.root = nil
	for _, f := range []*os.File{j.dir, j.lock} {
		if f != nil {
			err = errors.Join(err, f.Close())
		}
	}
	return err
}

func (j *Journal) context() error {
	if j.root == nil {
		return os.ErrClosed
	}
	path, err := filepath.EvalSymlinks(j.root.Name())
	if err != nil || !filepath.IsAbs(path) || path != j.root.Name() {
		return errUnavailable
	}
	d, err := os.Lstat(path)
	if err != nil || d.Mode() != os.ModeDir|0700 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errUnavailable
	}
	held, err := j.dir.Stat()
	if err != nil || !os.SameFile(held, d) {
		return errUnavailable
	}
	if j.lock != nil {
		_, err = j.checkFile(journalLock, j.lock)
	}
	return err
}

func (j *Journal) checkFile(name string, f *os.File) (os.FileInfo, error) {
	info, err := j.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	st := info.Sys().(*syscall.Stat_t)
	if info.Mode() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return nil, errUnavailable
	}
	if f != nil {
		if held, err := f.Stat(); err != nil || !os.SameFile(held, info) {
			return nil, errUnavailable
		}
	}
	return info, nil
}

func (j *Journal) readFile() ([]byte, os.FileInfo, error) {
	if _, err := j.checkFile(journalName, nil); err != nil {
		return nil, nil, err
	}
	f, err := j.root.OpenFile(journalName, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := j.checkFile(journalName, f)
	if err != nil || info.Size() > journalLimit {
		return nil, nil, errUnavailable
	}
	b := make([]byte, info.Size()+1)
	n, err := f.ReadAt(b, 0)
	if err != io.EOF || int64(n) != info.Size() {
		return nil, nil, errUnavailable
	}
	return b[:n], info, nil
}

// Reject even a valid older image replayed over the last observed commit.
func (j *Journal) verify() error {
	if err := j.context(); err != nil {
		return err
	}
	if j.info == nil {
		if _, err := j.root.Lstat(journalName); !errors.Is(err, os.ErrNotExist) {
			return errUnavailable
		}
		return nil
	}
	b, info, err := j.readFile()
	current, pending := j.marks()
	if err != nil || !os.SameFile(j.info, info) || sha256.Sum256(b) != j.sum || !current || !pending {
		return errUnavailable
	}
	return nil
}

func (j *Journal) Read() (map[string]Record, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.verify(); err != nil {
		return nil, err
	}
	return maps.Clone(j.data.Records), nil
}

func (j *Journal) Save(r Record) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.root == nil {
		return os.ErrClosed
	}
	old, exists := j.data.Records[r.Binding.ID]
	if !journalTransition(old, r) {
		return errInvalid
	}
	if exists && r == old {
		return j.verify()
	}
	next := journalImage{Enrollment: j.data.Enrollment, Records: maps.Clone(j.data.Records)}
	next.Records[r.Binding.ID] = r
	if err := next.validate(); err != nil {
		return err
	}
	return j.commit(next, !exists)
}

func (j *Journal) commit(next journalImage, admitting bool) error {
	b, err := next.encode()
	if err != nil {
		return err
	}
	if len(b) > journalLimit || (admitting && len(b) > journalLimit-journalReserve) {
		return errUnavailable
	}
	if err := j.context(); err != nil {
		return err
	}
	name := ".journal-" + rand.Text()
	f, err := j.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	info, statErr := f.Stat()
	renamed := false
	defer func() {
		if !renamed && info != nil {
			if cur, err := j.root.Lstat(name); err == nil && os.SameFile(info, cur) {
				j.root.Remove(name)
			}
		}
	}()
	if err := errors.Join(err, statErr, f.Close()); err != nil {
		return err
	}
	if err := j.verify(); err != nil {
		return err
	}
	// Keep the previous digest in slot zero until the rename is durable.
	// Once both slots agree, an older checksummed image cannot be replayed.
	sum := sha256.Sum256(b)
	if err := j.mark(sha256.Size, sum); err != nil {
		return err
	}
	staged, err := j.checkFile(name, nil)
	if err != nil || !os.SameFile(info, staged) || staged.Size() != int64(len(b)) {
		return errUnavailable
	}
	if err := j.root.Rename(name, journalName); err != nil {
		return err
	}
	renamed = true
	if err := j.dir.Sync(); err != nil {
		return err
	}
	if err := j.mark(0, sum); err != nil {
		return err
	}
	j.data, j.info, j.sum = next, info, sum
	return nil
}
