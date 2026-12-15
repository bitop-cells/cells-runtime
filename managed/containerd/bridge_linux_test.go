//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	ct "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"golang.org/x/sys/unix"
)

func TestBridge(t *testing.T) {
	if os.Getenv("CELLS_TEST_BRIDGE") != "1" {
		t.Skip("dedicated bridge fixture only")
	}
	labOnly(t)
	port, err := os.OpenFile("/dev/hvc1", os.O_RDWR|unix.O_NOCTTY, 0)
	must(t, err)
	defer port.Close()
	termios, err := unix.IoctlGetTermios(int(port.Fd()), unix.TCGETS)
	must(t, err)
	termios.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	termios.Oflag &^= unix.OPOST
	termios.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	termios.Cflag = (termios.Cflag &^ (unix.CSIZE | unix.PARENB)) | unix.CS8
	termios.Cc[unix.VMIN] = 1
	termios.Cc[unix.VTIME] = 0
	must(t, unix.IoctlSetTermios(int(port.Fd()), unix.TCSETS, termios))
	m := fixture(t)

	reply := func(raw []byte) {
		t.Helper()
		must(t, binary.Write(port, binary.BigEndian, uint32(len(raw))))
		_, err := port.Write(raw)
		must(t, err)
	}
	reply(canonical(map[string]any{"ready": m.config.Provider}))
	for {
		args := readBridgeRequest(t, port)
		switch {
		case slices.Equal(args, []string{"restart"}):
			m.kill()
			m.spawn("")
			// A recovered allocation can still occupy the worker.
			got := m.send(false, "describe")
			want := func(available bool) []byte {
				return canonical(map[string]any{"ok": map[string]any{"available": available, "provider": m.config.Provider}})
			}
			if !bytes.Equal(got, want(true)) && !bytes.Equal(got, want(false)) {
				t.Fatal("worker describe failed after restart")
			}
			reply([]byte(`{"restarted":true}`))
		case slices.Equal(args, []string{"finish"}):
			m.available(true)
			m.kill() // Release the exclusive journal lock before inspecting it.
			checkBridgeCleanup(m)
			reply([]byte(`{"finished":true}`))
			return
		default:
			if len(args) < 2 || args[0] != wireVersion {
				t.Fatal("invalid bridge request")
			}
			reply(m.send(false, args[1:]...))
		}
	}
}

func readBridgeRequest(t *testing.T, port io.Reader) []string {
	t.Helper()
	var n uint32
	must(t, binary.Read(port, binary.BigEndian, &n))
	if n == 0 || n > maxRequest {
		t.Fatalf("invalid bridge frame length %d", n)
	}
	raw := make([]byte, n)
	_, err := io.ReadFull(port, raw)
	must(t, err)
	// Decoding directly into []string would silently turn null into "".
	var values []*string
	if !utf8.Valid(raw) || json.Unmarshal(raw, &values) != nil || len(values) == 0 || len(values) > 16 {
		t.Fatal("invalid bridge argument array")
	}
	args := make([]string, len(values))
	for i, value := range values {
		if value == nil {
			t.Fatal("null bridge argument")
		}
		args[i] = *value
	}
	return args
}

func checkBridgeCleanup(m *machine) {
	m.Helper()
	j, err := openJournal(workRoot, m.config, false)
	must(m.T, err)
	defer j.Close()
	records, err := j.Read()
	must(m.T, err)
	for id, r := range records {
		if r.charge() != 0 {
			m.Fatalf("live journal charge for %s", id)
		}
		if _, err := os.Lstat("/sys/fs/cgroup" + r.group()); !errors.Is(err, os.ErrNotExist) {
			m.Fatalf("cannot confirm removal of cgroup %s: %v", r.group(), err)
		}
		must(m.T, r.detached())
	}

	entries, err := os.ReadDir(diskRoot)
	must(m.T, err)
	if len(entries) != 0 {
		m.Fatal("scratch storage remains")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	must(m.T, err)
	for line := range strings.Lines(string(mounts)) {
		fields := strings.Fields(line)
		if len(fields) < 5 || strings.HasPrefix(fields[4], diskRoot+"/") {
			m.Fatal("cannot confirm removal of scratch mounts")
		}
	}

	ctx, cancel := context.WithTimeout(namespaces.WithNamespace(m.Context(), namespace), 5*time.Second)
	defer cancel()
	client, err := ct.New(socket, ct.WithDefaultNamespace(namespace), ct.WithTimeout(3*time.Second))
	must(m.T, err)
	defer client.Close()
	must(m.T, (engine{client, m.config.Provider}).check(ctx))
	containers, err := client.Containers(ctx)
	must(m.T, err)
	tasks, err := client.TaskService().List(ctx, &tasksapi.ListTasksRequest{})
	must(m.T, err)
	if len(containers) != 0 || len(tasks.Tasks) != 0 {
		m.Fatalf("containerd still has %d containers and %d tasks", len(containers), len(tasks.Tasks))
	}
}
