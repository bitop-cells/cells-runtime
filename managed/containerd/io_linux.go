//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	ct "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

const (
	maxRequest = 98304
	maxReply   = 1 << 20
	maxOutput  = 65536
)

type output struct {
	mu       sync.Mutex
	data     []byte
	overflow bool
}

func (o *output) Write(b []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	use := min(maxOutput-len(o.data), len(b))
	o.data = append(o.data, b[:use]...)
	o.overflow = o.overflow || use < len(b)
	return len(b), nil
}

func (o *output) result() (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.overflow {
		return "", errInvalid
	}
	return strings.ToValidUTF8(string(o.data), "\uFFFD"), nil
}

func startExec(ctx context.Context, task ct.Task, spec *specs.Process, args []string, streams cio.Creator) (ct.Process, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	command := *spec
	command.Args = args
	process, err := task.Exec(ctx, hex.EncodeToString(id[:]), &command, streams)
	if err != nil {
		return nil, err
	}
	return process, nil
}

// Keep commands, file bytes and terminal output off the journal. The worker
// executes only in the pinned task and never on its own shell.
func (e engine) exec(ctx context.Context, r Record, task ct.Task, code string) (map[string]any, error) {
	if !utf8.ValidString(code) || len(code) == 0 || len(code) > 1024 || strings.ContainsRune(code, 0) {
		return nil, errInvalid
	}
	spec, err := r.spec(ctx, e.client)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	out := &output{}
	cmd := []string{"/usr/bin/timeout", "-k", "1s", "10s", "/bin/bash", "--noprofile", "--norc", "-c", "exec 2>&1\n" + code}
	p, err := startExec(ctx, task, spec.Process, cmd, cio.NewCreator(cio.WithStreams(nil, out, io.Discard)))
	if err != nil {
		return nil, err
	}
	wait, err := p.Wait(ctx)
	if err != nil {
		return nil, err
	}
	if err = p.Start(ctx); err != nil {
		return nil, err
	}
	select {
	case status, ok := <-wait:
		if !ok || status.Error() != nil {
			return nil, errUnavailable
		}
		result, err := p.Delete(ctx)
		if err != nil || result.ExitCode() != status.ExitCode() {
			return nil, errUnavailable
		}
		text, err := out.result()
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": r.Binding.ID, "exit_code": status.ExitCode(), "output": text}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type channel struct {
	binding Binding
	proc    ct.Process
	pipe    net.Conn
	peer    net.Conn
}

func (ch *channel) close(ctx context.Context) {
	if ch == nil {
		return
	}
	ch.pipe.Close()
	ch.peer.Close()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// An exited helper is gone even when the task has already disappeared.
	if ch.proc != nil {
		_, _ = ch.proc.Delete(ctx, ct.WithProcessKill)
	}
}

func (e engine) openChannel(ctx context.Context, r Record, task ct.Task) (*channel, error) {
	spec, err := r.spec(ctx, e.client)
	if err != nil {
		return nil, err
	}
	pipe, peer := net.Pipe()
	ch := &channel{binding: r.Binding, pipe: pipe, peer: peer}
	ok := false
	defer func() {
		if !ok {
			ch.close(ctx)
		}
	}()
	ch.proc, err = startExec(ctx, task, spec.Process, []string{guestHelper, "container-io-v1"},
		cio.NewCreator(cio.WithStreams(peer, peer, io.Discard)))
	if err != nil {
		return nil, err
	}
	if err = ch.proc.Start(ctx); err != nil {
		return nil, err
	}
	data, err := ch.exchange(ctx, nil)
	if err != nil || string(data) != "{\"ready\":\"container-io-v1\"}" {
		return nil, errUnavailable
	}
	ok = true
	return ch, nil
}

func (ch *channel) exchange(ctx context.Context, args []string) ([]byte, error) {
	deadline := time.Now().Add(4 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if err := ch.pipe.SetDeadline(deadline); err != nil {
		return nil, err
	}
	var header [4]byte
	if args != nil {
		data := canonical(args)
		if len(data) > maxRequest {
			return nil, errInvalid
		}
		binary.BigEndian.PutUint32(header[:], uint32(len(data)))
		if _, err := ch.pipe.Write(header[:]); err != nil {
			return nil, err
		}
		if _, err := ch.pipe.Write(data); err != nil {
			return nil, err
		}
	}
	if _, err := io.ReadFull(ch.pipe, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > maxReply {
		return nil, errInvalid
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(ch.pipe, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (w *worker) guest(ctx context.Context, r Record, task ct.Task, args []string) (map[string]any, error) {
	if w.channel != nil && w.channel.binding != r.Binding {
		return nil, errInvalid
	}
	if w.channel == nil {
		ch, err := w.engine.openChannel(ctx, r, task)
		if err != nil {
			return nil, err
		}
		w.channel = ch
	}
	data, err := w.channel.exchange(ctx, args)
	if err != nil {
		w.disconnect(ctx)
		return nil, err
	}
	var reply map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&reply); err != nil || reply == nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		return nil, errInvalid
	}
	if _, exists := reply["error"]; exists {
		return nil, errInvalid
	}
	reply["id"] = r.Binding.ID
	return reply, nil
}
