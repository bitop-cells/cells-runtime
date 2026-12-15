//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStorageContinuity(t *testing.T) {
	m := fixture(t)
	b := m.allocation()
	m.expect("run", b, "running")
	nonce := fresh()
	var original string
	proof := func(action string) {
		t.Helper()
		got := m.shell(b, "/usr/local/bin/scratch-proof "+action+" "+nonce)
		var dev, size uint64
		n, err := fmt.Sscanf(got, "OK %d %d\n", &dev, &size)
		if n != 2 || err != nil || dev == 0 || size > uint64(scratchBytes) || size < 900<<20 || (original != "" && original != got) {
			t.Fatalf("failed %s scratch check: %q", action, got)
		}
		original = got
		t.Log(action, strings.TrimSpace(got))
	}
	proof("fill")
	m.kill()
	orig := m.record(b, "running")
	m.spawn("")
	proof("read")
	m.expect("stop", b, "stopped")
	m.kill()
	m.spawn("starting")
	m.send(true, "start", wire(b))
	b.Generation++
	m.record(b, "starting")
	m.spawn("")
	m.expect("status", b, "stopped")
	m.kill()
	if r := m.record(b, "stopped"); r.Disk != orig.Disk || r.Created != orig.Created || r.charge() != 1024 {
		t.Fatal("interrupted restart lost allocation")
	}
	m.spawn("booted")
	m.send(true, "start", wire(b))
	old := b
	b.Generation++
	m.record(b, "starting")
	m.spawn("")
	// Only a read can recover an immediate successor.
	got := m.send(false, "status", wire(old))
	var reply struct {
		OK receipt `json:"ok"`
	}
	must(t, json.Unmarshal(got, &reply))
	if reply.OK.Binding != b || reply.OK.State != "running" {
		t.Fatal("unrecoverable start")
	}
	m.deny("stop", old)
	old.Generation--
	m.deny("status", old)
	proof("read")
	proof("reuse")
	m.kill()
	m.spawn("stopping")
	m.send(true, "stop", wire(b))
	m.record(b, "stopping")
	m.spawn("")
	m.expect("status", b, "stopped")
	m.expect("start", b, "running")
	b.Generation++
	proof("final")
	m.expect("delete", b, "released")
	m.available(true)
}

func TestInterruptedLifecycle(t *testing.T) {
	m := fixture(t)
	for _, point := range []string{"preparing", "unnamed", "pinned", "linked", "formatting", "mounted", "created", "starting"} {
		t.Log("interrupt", point)
		b := m.allocation()
		m.kill()
		m.spawn(point)
		m.send(true, "run", wire(b))
		phase := "preparing"
		if point == "starting" {
			phase = point
		}
		m.record(b, phase)
		m.spawn("")
		m.expect("status", b, "released")
		m.deny("run", b)
		m.available(true)
	}

	b := m.allocation()
	m.expect("run", b, "running")
	m.kill()
	r := m.record(b, "running")
	m.spawn("deleting")
	m.send(true, "delete", wire(b))
	for _, point := range []string{"task-removed", "container-removed", "disk-removed", "absent", "released"} {
		t.Log("interrupt", point)
		s := m.record(b, "deleting")
		if s.Disk != r.Disk || s.Created != r.Created || s.charge() != limits.Reserved {
			t.Fatal("premature release")
		}
		m.spawn(point)
		m.joined()
	}
	m.record(b, "released")
	m.spawn("")
	m.expect("status", b, "released")
	m.expect("delete", b, "released")
	m.deny("run", b)
	m.available(true)
}

func TestAttachmentFences(t *testing.T) {
	m := fixture(t)
	b := m.allocation()
	m.expect("run", b, "running")
	m.kill()
	r := m.record(b, "running")
	// Hold an extra device reference, then unlink the original backing
	// file. The kernel keeps its inode until the last reference goes away.
	fd, err := unix.Open(fmt.Sprintf("/dev/loop%d", unix.Minor(r.Disk.Filesystem)), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	must(t, err)
	defer func() {
		if fd >= 0 {
			unix.Close(fd)
		}
	}()
	must(t, os.Remove(r.diskPath()))
	m.spawn("")
	m.deny("exec", b, "false")
	m.deny("delete", b)
	m.kill()
	m.record(b, "deleting")
	must(t, unix.Close(fd))
	fd = -1
	m.spawn("")
	m.expect("status", b, "released")
	m.available(true)
}

func TestExpiryOffline(t *testing.T) {
	m := fixture(t)
	b := m.allocation()
	b.Lease = 15
	b.Expires = time.Now().Unix() + b.Lease
	m.expect("run", b, "running")
	m.kill()
	r := m.record(b, "running")
	deadline := time.Unix(b.Expires+3, 0)
	for {
		if _, err := ticks(r.PID); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("overdue task survived supervisor loss")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if time.Now().Unix() < b.Expires {
		t.Fatal("task exited before lease")
	}
	m.record(b, "running")
	m.spawn("")
	m.expect("status", b, "released")
	m.available(true)
}
