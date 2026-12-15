//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/namespaces"
	"golang.org/x/sys/unix"
)

// These tests own the entire diskless lab and deliberately kill processes.
// The test executable is absent from the installed worker and the guest.
func labOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("CELLS_TEST_CONTAINERD") != "1" {
		t.Skip("dedicated containerd lab only")
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	netdev, ne := os.ReadDir("/sys/class/net")
	_, dev := os.Stat("/dev/vda")
	if err != nil || ne != nil || len(netdev) != 1 || netdev[0].Name() != "lo" || !errors.Is(dev, os.ErrNotExist) ||
		!strings.Contains(" "+strings.TrimSpace(string(cmdline))+" ", " cells.fixture=1 ") || os.Getuid() != 0 {
		t.Fatal("refusing non-fixture host")
	}
	unix.Umask(0077)
}

func TestFaultWorker(t *testing.T) {
	point := os.Getenv("CELLS_TEST_CRASH_POINT")
	if point == "" {
		t.Skip("child helper")
	}
	labOnly(t)
	ctx := namespaces.WithNamespace(context.Background(), namespace)
	w, err := newWorker(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	defer w.close(ctx)
	w.checkpoint = func(stage string) {
		if stage == point {
			_ = unix.Kill(os.Getpid(), unix.SIGKILL)
		}
	}
	if err := w.serve(ctx); err != nil {
		t.Fatal(err)
	}
}

type machine struct {
	*testing.T
	config Enrollment
	child  *exec.Cmd
	exit   chan error
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) *machine {
	t.Helper()
	labOnly(t)
	m := &machine{T: t}
	config, err := os.ReadFile("/etc/cells-worker.json")
	must(t, err)
	must(t, json.Unmarshal(config, &m.config))
	t.Cleanup(func() {
		if m.child != nil {
			m.kill()
		}
	})
	m.spawn("")
	m.available(true)
	return m
}

func fresh() string {
	var token [16]byte
	_, _ = rand.Read(token[:])
	return hex.EncodeToString(token[:])
}

func (m *machine) allocation() Binding {
	return Binding{m.config.Provider, fresh(), "c-" + fresh(), "sandbox-" + fresh()[:12], 1, time.Now().Unix() + 180, 180}
}

func (m *machine) spawn(point string) {
	m.Helper()
	if m.child != nil {
		m.Fatal("overlapping workers")
	}
	if point == "" {
		m.child = exec.Command("/assets/cells-containerd", "serve")
	} else {
		m.child = exec.Command(os.Args[0], "-test.run=^TestFaultWorker$")
		m.child.Env = append(os.Environ(), "CELLS_TEST_CRASH_POINT="+point)
	}
	m.child.Stderr = os.Stderr
	m.child.Stdout = os.Stderr
	must(m.T, m.child.Start())
	m.exit = make(chan error, 1)
	child, exit := m.child, m.exit
	go func() { exit <- child.Wait() }()
}

func (m *machine) joined() {
	m.Helper()
	if m.child == nil {
		m.Fatal("no supervisor")
	}
	select {
	case err := <-m.exit:
		c := m.child
		m.child = nil
		if err == nil || c.ProcessState.Sys().(syscall.WaitStatus).Signal() != unix.SIGKILL {
			m.Fatalf("expected killed worker: %v", err)
		}
	case <-time.After(8 * time.Second):
		m.Fatal("worker did not exit")
	}
}

func (m *machine) kill() {
	m.Helper()
	must(m.T, m.child.Process.Kill())
	m.joined()
}

func (m *machine) record(b Binding, phase string) Record {
	m.Helper()
	j, err := openJournal(workRoot, m.config, false)
	must(m.T, err)
	defer j.Close()
	records, err := j.Read()
	must(m.T, err)
	r, ok := records[b.ID]
	if !ok || r.Binding != b || r.Phase != phase || (r.charge() == 0) != (phase == "released") {
		m.Fatalf("want %s, got %+v", phase, r)
	}
	return r
}

// Only connecting is retried. Each request is sent at most once.
func (m *machine) send(lost bool, args ...string) []byte {
	m.Helper()
	until := time.Now().Add(10 * time.Second)
	var c *net.UnixConn
	for {
		var err error
		c, err = net.DialUnix("unix", nil, &net.UnixAddr{Name: agentSocket, Net: "unix"})
		if err == nil {
			break
		}
		select {
		case result := <-m.exit:
			m.child = nil
			m.Fatalf("worker failed before request: %v", result)
		default:
		}
		if time.Now().After(until) {
			m.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer c.Close()
	must(m.T, c.SetDeadline(time.Now().Add(34*time.Second)))
	must(m.T, json.NewEncoder(c).Encode(append([]string{wireVersion}, args...)))
	must(m.T, c.CloseWrite())
	raw, err := io.ReadAll(io.LimitReader(c, maxReply+1))
	if lost {
		if len(raw) != 0 {
			m.Fatal("unexpected receipt after interruption")
		}
		m.joined()
		return nil
	}
	must(m.T, err)
	if !json.Valid(raw) || len(raw) > maxReply {
		m.Fatal("invalid worker reply")
	}
	return raw
}

func (m *machine) available(want bool) {
	m.Helper()
	got := m.send(false, "describe")
	expected := canonical(map[string]any{"ok": map[string]any{"available": want, "provider": m.config.Provider}})
	if !bytes.Equal(got, expected) {
		m.Fatalf("availability %t: %s", want, got)
	}
}

func wire(b Binding) string { return string(canonical(b)) }

func (m *machine) deny(verb string, b Binding, tail ...string) {
	m.Helper()
	got := m.send(false, append([]string{verb, wire(b)}, tail...)...)
	if string(got) != `{"error":"container operation unconfirmed"}` {
		m.Fatalf("unexpected %s admission: %s", verb, got)
	}
}

func (m *machine) expect(verb string, b Binding, phase string, tail ...string) map[string]any {
	m.Helper()
	got := m.send(false, append([]string{verb, wire(b)}, tail...)...)
	var response struct {
		OK receipt `json:"ok"`
	}
	must(m.T, json.Unmarshal(got, &response))
	if verb == "start" {
		b.Generation++
	}
	if response.OK.Binding != b || response.OK.State != phase ||
		(phase != "released" && !bytes.Equal(got, canonical(map[string]any{"ok": response.OK}))) {
		m.Fatalf("bad %s reply: %s", verb, got)
	}
	if phase == "released" {
		want := receipt{b, phase, map[string]any{"binding": b, "disk_removed": true, "mounts_removed": true,
			"network_removed": true, "processes_removed": true, "unit_removed": true}}
		if !bytes.Equal(got, canonical(map[string]any{"ok": want})) {
			m.Fatal("missing removal evidence")
		}
	} else if len(tail) > 0 {
		result, ok := response.OK.Result.(map[string]any)
		if !ok || result["id"] != b.ID {
			m.Fatalf("unexpected %s result: %s", verb, got)
		}
		return result
	} else if response.OK.Result != nil {
		m.Fatal("unexpected result")
	}
	return nil
}

func (m *machine) shell(b Binding, cmd string) string {
	m.Helper()
	result := m.expect("exec", b, "running", cmd)
	if result["exit_code"] != float64(0) {
		m.Fatal(result)
	}
	return result["output"].(string)
}

func TestOfflineMachine(t *testing.T) {
	m := fixture(t)
	b := m.allocation()
	m.expect("run", b, "running")
	m.available(false)
	m.deny("run", b)
	m.deny("run", m.allocation())
	changed := b
	changed.Allocation = fresh()
	m.deny("delete", changed)
	changed = b
	changed.Provider.Engine = hash([]byte("foreign"))
	m.deny("status", changed)
	changed = b
	changed.Expires++
	m.deny("stop", changed)
	if text := m.shell(b, "id -u; pwd; ls /sys/class/net; test ! -S /run/cells/containerd.sock"); text != "65534\n/work\nlo\n" {
		t.Fatal(text)
	}
	data := []byte("private file\n")
	put := []string{"test.txt", "0", fmt.Sprint(len(data)), hash(data), base64.StdEncoding.EncodeToString(data)}
	if reply := m.expect("put", b, "running", put...); reply["complete"] != true || reply["offset"] != float64(len(data)) {
		t.Fatal(reply)
	}
	m.deny("put", b, put...)
	m.terminal(b)
	m.kill()
	first := m.record(b, "running")
	m.spawn("")
	m.expect("status", b, "running")
	m.kill()
	if m.record(b, "running") != first {
		t.Fatal("process identity changed")
	}
	m.spawn("")
	m.expect("stop", b, "stopped")
	m.kill()
	stopped := m.record(b, "stopped")
	if stopped.Disk != first.Disk || stopped.charge() != 1024 {
		t.Fatal("wrong stopped reservation")
	}
	m.spawn("")
	m.available(false)
	m.expect("status", b, "stopped")
	m.deny("exec", b, "false")
	m.expect("start", b, "running")
	stale := b
	b.Generation++
	m.expect("status", b, "running")
	m.deny("stop", stale)
	m.deny("exec", stale, "false")
	m.deny("delete", stale)
	m.deny("start", stale)
	if reply := m.expect("get", b, "running", "test.txt", "0"); reply["data"] != put[4] || reply["sha256"] != put[3] {
		t.Fatal(reply)
	}
	m.expect("delete", b, "released")
	m.available(true)
	m.kill()
	m.record(b, "released")
	m.spawn("")
	m.expect("status", b, "released")
	m.deny("run", b)
	m.available(true)
}

func (m *machine) terminal(b Binding) {
	m.Helper()
	key := fresh()
	tty := func(action string, args ...string) map[string]any {
		m.Helper()
		return m.expect("tty", b, "running", append([]string{"agent-" + action, key}, args...)...)
	}
	tty("open", "25", "80")
	input := base64.StdEncoding.EncodeToString([]byte("printf 'probe-%s\\n' ready\n"))
	tty("input", "1", input)
	m.deny("tty", b, "agent-input", key, "1", input)
	tty("resize", "2", "24", "80")
	cursor := "0"
	seen := ""
	until := time.Now().Add(4 * time.Second)
	for !strings.Contains(seen, "probe-ready") {
		if time.Now().After(until) {
			m.Fatalf("no PTY output: %q", seen)
		}
		f := tty("read", cursor)
		buf, err := base64.StdEncoding.DecodeString(f["data"].(string))
		must(m.T, err)
		seen += string(buf)
		cursor = fmt.Sprint(f["next_cursor"])
	}
	tty("close", "3")
}
