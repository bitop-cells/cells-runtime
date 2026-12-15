//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"
	"unicode/utf8"

	ct "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"golang.org/x/sys/unix"
)

const agentSocket = "/run/cells/agent.sock"

type receipt struct {
	Binding Binding `json:"binding"`
	State   string  `json:"state"`
	Result  any     `json:"result"`
}

func confirmed(r Record, result any) receipt {
	if r.Phase == "released" {
		result = map[string]any{"binding": r.Binding, "processes_removed": true, "mounts_removed": true,
			"disk_removed": true, "unit_removed": true, "network_removed": true}
	}
	return receipt{r.Binding, r.Phase, result}
}

func decodeBinding(raw string, p Provider) (Binding, error) {
	var b Binding
	// The controller sends the shared typed structure, never a client-supplied map.
	if len(raw) > 4096 || json.Unmarshal([]byte(raw), &b) != nil || !b.valid(p) || string(canonical(b)) != raw {
		return Binding{}, errInvalid
	}
	return b, nil
}

func (w *worker) command(ctx context.Context, args []string) (any, error) {
	if len(args) < 2 || args[0] != wireVersion {
		return nil, errInvalid
	}
	verb := args[1]
	if verb == "describe" && len(args) == 2 {
		ready, err := w.ready(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"provider": w.provider, "available": ready}, nil
	}
	if len(args) < 3 || len(args) > 16 {
		return nil, errInvalid
	}
	b, err := decodeBinding(args[2], w.provider)
	if err != nil {
		return nil, err
	}
	if err = w.check(ctx); err != nil {
		return nil, err
	}
	tail := args[3:]
	if len(tail) == 0 && verb == "run" {
		r := Record{Binding: b}
		if err = w.launch(ctx, &r); err != nil {
			return nil, err
		}
		return confirmed(r, nil), nil
	}
	records, err := w.journal.Read()
	if err != nil {
		return nil, err
	}
	r, ok := records[b.ID]
	if !ok {
		return nil, errInvalid
	}
	// A response lost after a start may leave the controller one generation
	// behind. Only the metadata lookup can recover the successor.
	if verb == "status" && len(tail) == 0 {
		if b != r.Binding {
			b.Generation++
			if b != r.Binding {
				return nil, errInvalid
			}
		}
		if r.Phase == "released" {
			if err = w.absent(ctx, r); err != nil {
				return nil, err
			}
		} else {
			if _, err = w.observe(ctx, r); err != nil {
				return nil, err
			}
			if !w.live(b) {
				return nil, errInvalid
			}
		}
		return confirmed(r, nil), nil
	}
	if b != r.Binding {
		return nil, errInvalid
	}
	if verb == "delete" && len(tail) == 0 {
		if err = w.remove(ctx, &r); err != nil {
			return nil, err
		}
		return confirmed(r, nil), nil
	}
	if !w.live(b) {
		return nil, errInvalid
	}
	switch {
	case verb == "start" && len(tail) == 0 && r.Phase == "stopped":
		err = w.boot(ctx, &r)
	case verb == "stop" && len(tail) == 0 && r.Phase == "running":
		err = w.stop(ctx, &r)
	case r.Phase == "running" && ((verb == "exec" && len(tail) == 1) || (verb == "put" && len(tail) == 5) ||
		(verb == "get" && len(tail) == 2) || (verb == "tty" && len(tail) >= 2 && len(tail) <= 5)):
		task, err := w.observe(ctx, r)
		if err != nil {
			return nil, err
		}
		if !w.live(b) {
			return nil, errInvalid
		}
		ctx, cancel := context.WithDeadline(ctx, w.deadline)
		defer cancel()
		var result map[string]any
		if verb == "exec" {
			result, err = w.exec(ctx, r, task, tail[0])
		} else {
			result, err = w.guest(ctx, r, task, append([]string{verb}, tail...))
		}
		if err != nil {
			return nil, err
		}
		if !w.live(b) {
			return nil, errInvalid
		}
		if err = r.verifyProcess(ctx, task); err != nil {
			return nil, err
		}
		return confirmed(r, result), nil
	default:
		return nil, errInvalid
	}
	if err != nil {
		return nil, err
	}
	if !w.live(r.Binding) {
		return nil, errInvalid
	}
	return confirmed(r, nil), nil
}

func (w *worker) request(ctx context.Context, source io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(source, maxRequest+1))
	if err != nil || len(raw) > maxRequest || !utf8.Valid(raw) {
		return nil, errInvalid
	}
	var args []string
	if err := json.Unmarshal(raw, &args); err != nil || len(args) > 16 {
		return nil, errInvalid
	}
	result, err := w.command(ctx, args)
	if err != nil {
		return nil, err
	}
	data := canonical(map[string]any{"ok": result})
	if len(data) > maxReply {
		return nil, errInvalid
	}
	return data, nil
}

func (w *worker) handle(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	data, err := w.request(ctx, conn)
	if err != nil {
		data = []byte(`{"error":"container operation unconfirmed"}`)
	}
	if setErr := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); setErr != nil {
		return setErr
	}
	if _, sendErr := io.Copy(conn, bytes.NewReader(data)); sendErr != nil {
		return sendErr
	}
	return err
}

// The directory, enrollment, store, runtime socket and immutable root are
// provisioned outside the protocol. There is no API to change any of them.
func newWorker(ctx context.Context, init bool) (*worker, error) {
	for _, root := range []string{"/run/cells", diskRoot, workRoot} {
		var st unix.Stat_t
		if unix.Lstat(root, &st) != nil || st.Uid != 0 || st.Mode != unix.S_IFDIR|0700 {
			return nil, errInvalid
		}
	}
	b, err := os.ReadFile("/etc/cells-worker.json")
	if err != nil {
		return nil, err
	}
	var config Enrollment
	if json.Unmarshal(b, &config) != nil || !bytes.Equal(canonical(config), b) {
		return nil, errInvalid
	}
	client, err := ct.New(socket, ct.WithDefaultNamespace(namespace), ct.WithTimeout(3*time.Second))
	if err != nil {
		return nil, err
	}
	e := engine{client, config.Provider}
	if err = e.check(ctx); err != nil {
		client.Close()
		return nil, err
	}
	j, err := openJournal(workRoot, config, init)
	if err != nil {
		client.Close()
		return nil, err
	}
	return &worker{engine: e, journal: j}, nil
}

func (w *worker) close(ctx context.Context) {
	w.disconnect(ctx)
	w.journal.Close()
	w.client.Close()
}

func (w *worker) maintain(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return w.reconcile(ctx)
}

func (w *worker) serve(ctx context.Context) error {
	// A failed startup observation must still allow proof-bound cleanup.
	_ = w.maintain(ctx)
	var old unix.Stat_t
	if err := unix.Lstat(agentSocket, &old); err == nil {
		if old.Uid != 0 || old.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return errInvalid
		}
		if err = unix.Unlink(agentSocket); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: agentSocket, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	next := time.Now().Add(time.Second)
	for {
		if !time.Now().Before(next) {
			_ = w.maintain(ctx)
			next = time.Now().Add(time.Second)
		}
		if err = listener.SetDeadline(next); err != nil {
			return err
		}
		conn, err := listener.AcceptUnix()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		_ = w.handle(ctx, conn)
	}
}

func run() error {
	if len(os.Args) != 2 || os.Getuid() != 0 {
		return errInvalid
	}
	unix.Umask(0077)
	ctx := namespaces.WithNamespace(context.Background(), namespace)
	switch os.Args[1] {
	case "provider":
		client, err := ct.New(socket, ct.WithDefaultNamespace(namespace), ct.WithTimeout(3*time.Second))
		if err != nil {
			return err
		}
		defer client.Close()
		probe, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		p, err := discover(probe, client)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(p)
	case "init", "serve":
		init := os.Args[1] == "init"
		open, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		w, err := newWorker(open, init)
		if err != nil {
			return err
		}
		defer w.close(ctx)
		if init {
			ready, err := w.ready(open)
			if err != nil || !ready {
				return errBusy
			}
			return nil
		}
		return w.serve(ctx)
	}
	return errInvalid
}

func main() {
	if run() != nil {
		os.Exit(1)
	}
}
