package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func journalEnrollment() Enrollment {
	return Enrollment{Host: "host", Runner: "runner", Owner: "owner", Provider: Provider{
		Version: wireVersion, Arch: "arm64", Image: "sha256:" + strings.Repeat("a", 64),
		Engine: strings.Repeat("b", 64), Limits: limits,
	}}
}

func journalRecord(n int) Record {
	return Record{Phase: "preparing", Binding: Binding{
		Provider: journalEnrollment().Provider, Allocation: fmt.Sprintf("%032x", n),
		ID: fmt.Sprintf("c-%032x", n), Name: fmt.Sprintf("sandbox-%012x", n),
		Generation: 1, Expires: 2000000000, Lease: 60,
	}}
}

func journalOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func journalDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	journalOK(t, err)
	journalOK(t, os.Chmod(dir, 0700))
	return dir
}

func mustJournal(t *testing.T, dir string, init bool) *Journal {
	t.Helper()
	j, err := openJournal(dir, journalEnrollment(), init)
	journalOK(t, err)
	t.Cleanup(func() { journalOK(t, j.Close()) })
	return j
}

func rejectJournal(t *testing.T, dir string, e Enrollment, init bool) {
	t.Helper()
	if j, err := openJournal(dir, e, init); err == nil {
		j.Close()
		t.Fatal("unexpectedly opened journal")
	}
}

func TestJournalLifecycle(t *testing.T) {
	dir := journalDir(t)
	j := mustJournal(t, dir, true)
	reject := func(r Record) {
		t.Helper()
		if j.Save(r) == nil {
			t.Fatalf("accepted invalid change to %s generation %d", r.Phase, r.Binding.Generation)
		}
	}
	r := journalRecord(1)
	r.Phase = "running"
	reject(r)
	r.Phase, r.Binding.Generation = "preparing", 2
	reject(r)
	r.Binding.Generation = 1
	journalOK(t, j.Save(r))
	r.Disk.Inode = 99
	journalOK(t, j.Save(r))
	r.Phase = "running"
	reject(r)
	for _, phase := range []string{"starting", "running", "stopping", "stopped"} {
		r.Phase = phase
		journalOK(t, j.Save(r))
		r.PID++
		journalOK(t, j.Save(r))
		reject(journalRecord(2))
	}
	r.Phase = "starting"
	reject(r)
	r.Binding.Generation = 3
	reject(r)
	r.Binding.Generation = 2
	r.Binding.Expires++
	reject(r)
	r.Binding.Expires--
	journalOK(t, j.Save(r))
	r.Phase = "released"
	reject(r)
	r.Phase = "deleting"
	journalOK(t, j.Save(r))
	r.Phase = "released"
	journalOK(t, j.Save(r))
	journalOK(t, j.Close())

	j = mustJournal(t, dir, false)
	journalOK(t, j.Save(r))
	changed := r
	changed.Created++
	reject(changed)
	reject(journalRecord(1))
	second := journalRecord(2)
	changed = second
	changed.Binding.Allocation = r.Binding.Allocation
	reject(changed)
	changed = second
	changed.Binding.Name = r.Binding.Name
	reject(changed)
	journalOK(t, j.Save(second))
	want := map[string]Record{r.Binding.ID: r, second.Binding.ID: second}
	for range 2 {
		got, err := j.Read()
		journalOK(t, err)
		if !maps.Equal(got, want) {
			t.Fatalf("lost history: %v", got)
		}
		clear(got)
	}
}

func TestJournalInitialization(t *testing.T) {
	dir, e := journalDir(t), journalEnrollment()
	rejectJournal(t, dir, e, false)
	rejectJournal(t, dir+"/.", e, true)
	for _, edit := range []func(*Enrollment){
		func(e *Enrollment) { e.Host = "" },
		func(e *Enrollment) { e.Runner = "R" },
		func(e *Enrollment) { e.Owner = "../owner" },
		func(e *Enrollment) { e.Owner = e.Runner },
		func(e *Enrollment) { e.Provider.Engine = "" },
	} {
		bad := e
		edit(&bad)
		rejectJournal(t, dir, bad, true)
	}
	journalOK(t, mustJournal(t, dir, true).Close())
	rejectJournal(t, dir, e, true)
	for _, edit := range []func(*Enrollment){
		func(e *Enrollment) { e.Host = "other" },
		func(e *Enrollment) { e.Runner = "other" },
		func(e *Enrollment) { e.Owner = "other" },
		func(e *Enrollment) { e.Provider.Arch = "amd64" },
	} {
		other := e
		edit(&other)
		rejectJournal(t, dir, other, false)
	}
	journalOK(t, os.Remove(filepath.Join(dir, journalName)))
	rejectJournal(t, dir, e, false)
	rejectJournal(t, dir, e, true)
}

func TestJournalMalformed(t *testing.T) {
	dir, e := journalDir(t), journalEnrollment()
	journalOK(t, mustJournal(t, dir, true).Close())
	path := filepath.Join(dir, journalName)
	raw, err := os.ReadFile(path)
	journalOK(t, err)
	reject := func(b []byte) {
		t.Helper()
		journalOK(t, os.WriteFile(path, b, 0600))
		sum := sha256.Sum256(b)
		journalOK(t, os.WriteFile(filepath.Join(dir, journalLock), bytes.Repeat(sum[:], 2), 0600))
		rejectJournal(t, dir, e, false)
	}
	reject(raw[:len(raw)/2])
	reject(append(bytes.Clone(raw), '\n'))
	reject(bytes.Replace(raw, []byte(`"records":{}`), []byte(`"records":{},"records":{}`), 1))
	reject(bytes.Replace(raw, []byte(`"records":{}`), []byte(`"records":{},"unknown":0`), 1))
	reject(bytes.Replace(raw, []byte(`"sha256":"`), []byte(`"sha256":"0`), 1))
	a, b := journalRecord(1), journalRecord(2)
	invalid := a
	invalid.Binding.Lease = 1
	unknown := a
	unknown.Phase = "unknown"
	reused := b
	reused.Phase, reused.Binding.Allocation = "released", a.Binding.Allocation
	for _, records := range []map[string]Record{
		nil, {b.Binding.ID: a}, {a.Binding.ID: invalid}, {a.Binding.ID: unknown},
		{a.Binding.ID: a, b.Binding.ID: b}, {a.Binding.ID: a, b.Binding.ID: reused},
	} {
		data, err := (journalImage{Enrollment: e, Records: records}).encode()
		journalOK(t, err)
		reject(data)
	}
	journalOK(t, os.Truncate(path, journalLimit+1))
	rejectJournal(t, dir, e, false)
}

func TestJournalHeadroom(t *testing.T) {
	r := journalRecord(1)
	s := journalImage{Enrollment: journalEnrollment(), Records: map[string]Record{r.Binding.ID: r}}
	initial, err := s.encode()
	journalOK(t, err)
	r.Binding.Generation = 1<<63 - 1
	r.Disk = Disk{Device: ^uint64(0), Inode: ^uint64(0), Filesystem: ^uint64(0)}
	r.Created, r.PID, r.StartTicks = -1<<63, ^uint32(0), ^uint64(0)
	for phase := range journalNext {
		r.Phase = phase
		s.Records[r.Binding.ID] = r
		full, err := s.encode()
		journalOK(t, err)
		if len(full)-len(initial) > journalReserve {
			t.Fatalf("insufficient reserved space for %s", phase)
		}
	}
}

func TestJournalInterruptionAndReplay(t *testing.T) {
	dir, r := journalDir(t), journalRecord(1)
	j := mustJournal(t, dir, true)
	path := filepath.Join(dir, journalName)
	before, err := os.Stat(path)
	journalOK(t, err)
	stale, err := os.ReadFile(path)
	journalOK(t, err)
	journalOK(t, j.Save(r))
	after, err := os.Stat(path)
	journalOK(t, err)
	if os.SameFile(before, after) || after.Mode() != 0600 {
		t.Fatal("expected private replacement")
	}
	journalOK(t, j.Close())
	journalOK(t, os.WriteFile(filepath.Join(dir, ".journal-orphan"), []byte("{"), 0600))
	// Interrupt once before and once after the rename. Only one digest
	// matches the file in each case.
	old := sha256.Sum256(stale)
	for _, offset := range []int64{sha256.Size, 0} {
		j = mustJournal(t, dir, false)
		_, err := j.lock.WriteAt(old[:], offset)
		journalOK(t, err)
		journalOK(t, j.Close())
		j = mustJournal(t, dir, false)
		got, err := j.Read()
		journalOK(t, err)
		if current, pending := j.marks(); got[r.Binding.ID] != r || !current || !pending {
			t.Fatal("failed to recover the committed state")
		}
		journalOK(t, j.Close())
	}
	j = mustJournal(t, dir, false)
	journalOK(t, os.WriteFile(path, stale, 0600))
	r.Phase = "starting"
	if _, err := j.Read(); err == nil || j.Save(r) == nil {
		t.Fatal("accepted rollback")
	}
	journalOK(t, j.Close())
	rejectJournal(t, dir, journalEnrollment(), false)
}

func TestJournalContext(t *testing.T) {
	for _, name := range []string{journalName, journalLock} {
		for _, change := range []string{"mode", "symlink", "hardlink", "replace"} {
			t.Run(name+"/"+change, func(t *testing.T) {
				dir := journalDir(t)
				j := mustJournal(t, dir, true)
				path := filepath.Join(dir, name)
				switch change {
				case "mode":
					journalOK(t, os.Chmod(path, 0644))
				case "symlink":
					journalOK(t, os.Rename(path, path+".old"))
					journalOK(t, os.Symlink(name+".old", path))
				case "hardlink":
					journalOK(t, os.Link(path, path+".link"))
				case "replace":
					data, err := os.ReadFile(path)
					journalOK(t, err)
					journalOK(t, os.Rename(path, path+".old"))
					journalOK(t, os.WriteFile(path, data, 0600))
				}
				if _, err := j.Read(); err == nil || j.Save(journalRecord(1)) == nil {
					t.Fatal("accepted a changed journal context")
				}
				journalOK(t, j.Close())
				if change != "replace" {
					rejectJournal(t, dir, journalEnrollment(), false)
				}
			})
		}
	}
	dir := journalDir(t)
	j := mustJournal(t, dir, true)
	journalOK(t, os.Chmod(dir, 0750))
	if j.Save(journalRecord(1)) == nil {
		t.Fatal("accepted a non-private directory")
	}
	journalOK(t, os.Chmod(dir, 0700))
	journalOK(t, os.Rename(dir, dir+".old"))
	journalOK(t, os.Symlink(dir+".old", dir))
	if _, err := j.Read(); err == nil || j.Save(journalRecord(1)) == nil {
		t.Fatal("accepted a directory alias")
	}
	journalOK(t, j.Close())
	rejectJournal(t, dir, journalEnrollment(), false)
	journalOK(t, os.Remove(dir))
	journalOK(t, os.Rename(dir+".old", dir))
}

func TestJournalSingleOwner(t *testing.T) {
	dir := journalDir(t)
	j := mustJournal(t, dir, true)
	rejectJournal(t, dir, journalEnrollment(), false)
	results := make(chan error, 2)
	for n := range 2 {
		go func() { results <- j.Save(journalRecord(n + 1)) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	if a != nil || !errors.Is(b, errBusy) {
		t.Fatalf("expected exactly one admission, got %v and %v", a, b)
	}
	journalOK(t, j.Close())
	if _, err := j.Read(); !errors.Is(err, os.ErrClosed) || !errors.Is(j.Save(journalRecord(3)), os.ErrClosed) {
		t.Fatal("closed journal still usable")
	}
	got, err := mustJournal(t, dir, false).Read()
	journalOK(t, err)
	if len(got) != 1 {
		t.Fatal("wrong number of committed records")
	}
}
