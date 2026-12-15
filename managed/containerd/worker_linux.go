//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	ct "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/cio"
)

// A single listener owns the store and serializes admission with expiry.
// Checkpoints are available only to tests constructing a worker in process.
type worker struct {
	engine
	journal    *Journal
	channel    *channel
	checkpoint func(string)
	token      string
	deadline   time.Time
}

func (w *worker) step(point string) {
	if w.checkpoint != nil {
		w.checkpoint(point)
	}
}

func (w *worker) phase(r *Record, name string) error {
	r.Phase = name
	if err := w.journal.Save(*r); err != nil {
		return err
	}
	w.step(name)
	return nil
}

func (w *worker) disconnect(ctx context.Context) {
	w.channel.close(ctx)
	w.channel = nil
}

func (w *worker) active() (Record, bool, error) {
	records, err := w.journal.Read()
	if err != nil {
		return Record{}, false, err
	}
	for _, r := range records {
		if r.charge() > 0 {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

func (w *worker) live(b Binding) bool {
	now := time.Now()
	rem := time.Unix(b.Expires, 0).Sub(now)
	if rem <= 0 || rem > time.Duration(b.Lease+5)*time.Second {
		return false
	}
	if b.Allocation != w.token {
		w.token = b.Allocation
		w.deadline = now.Add(rem)
	}
	return now.Before(w.deadline)
}

func (w *worker) ready(ctx context.Context) (bool, error) {
	if err := w.check(ctx); err != nil {
		return false, err
	}
	if _, ok, err := w.active(); ok || err != nil {
		return false, err
	}
	if _, err := w.find(ctx, nil); err != nil {
		return false, err
	}
	if err := noTask(ctx, w.client, Record{}); err != nil {
		return false, err
	}
	entries, err := os.ReadDir(diskRoot)
	if err != nil || len(entries) != 0 {
		return false, errUnavailable
	}
	return true, nil
}

func (w *worker) launch(ctx context.Context, r *Record) error {
	b := r.Binding
	if !b.valid(w.provider) || b.Generation != 1 {
		return errInvalid
	}
	ready, err := w.ready(ctx)
	if err != nil {
		return err
	}
	if !ready {
		return errBusy
	}
	if !w.live(b) {
		return errInvalid
	}
	if err = w.phase(r, "preparing"); err != nil {
		return err
	}
	if err = r.createDisk(ctx, w.journal.Save, w.step); err != nil {
		return fmt.Errorf("create scratch: %w", err)
	}
	w.step("mounted")
	if !w.live(b) {
		return errInvalid
	}
	box, err := w.create(ctx, *r)
	if err != nil {
		return err
	}
	info, err := box.Info(ctx)
	if err != nil {
		return err
	}
	r.Created = info.CreatedAt.UnixNano()
	if r.Created <= 0 {
		return errInvalid
	}
	if err = w.journal.Save(*r); err != nil {
		return err
	}
	w.step("created")
	return w.boot(ctx, r)
}

func (w *worker) boot(ctx context.Context, r *Record) error {
	box, err := w.find(ctx, r)
	if err != nil {
		return err
	}
	if box == nil || r.Created <= 0 {
		return errInvalid
	}
	if err = r.verifyDisk(); err != nil {
		return err
	}
	if err = noTask(ctx, w.client, *r); err != nil {
		return err
	}
	if !w.live(r.Binding) {
		return errInvalid
	}
	if r.Phase == "stopped" {
		r.Binding.Generation++
	}
	r.PID, r.StartTicks = 0, 0
	if err = w.phase(r, "starting"); err != nil {
		return err
	}
	task, err := box.NewTask(ctx, cio.NullIO)
	if err != nil {
		return err
	}
	r.PID = task.Pid()
	r.StartTicks, err = ticks(r.PID)
	if err != nil {
		return err
	}
	if err = w.journal.Save(*r); err != nil {
		return err
	}
	if !w.live(r.Binding) {
		return errInvalid
	}
	if err = task.Start(ctx); err != nil {
		return err
	}
	w.step("booted")
	return w.confirm(ctx, r, task)
}

func (w *worker) confirm(ctx context.Context, r *Record, task ct.Task) error {
	if err := r.verifyProcess(ctx, task); err != nil {
		return err
	}
	ch, err := w.openChannel(ctx, *r, task)
	if err != nil {
		return err
	}
	w.channel = ch
	if !w.live(r.Binding) {
		w.disconnect(ctx)
		return errInvalid
	}
	if err = r.verifyProcess(ctx, task); err != nil {
		w.disconnect(ctx)
		return err
	}
	return w.phase(r, "running")
}

func (w *worker) observe(ctx context.Context, r Record) (ct.Task, error) {
	box, err := w.find(ctx, &r)
	if err != nil {
		return nil, err
	}
	if box == nil || r.Created <= 0 {
		return nil, errInvalid
	}
	if r.Phase == "stopped" {
		if err = r.verifyDisk(); err != nil {
			return nil, err
		}
		return nil, noTask(ctx, w.client, r)
	}
	if r.Phase != "running" {
		return nil, errInvalid
	}
	task, err := taskOf(ctx, box)
	if err != nil {
		return nil, err
	}
	return task, r.verifyProcess(ctx, task)
}

func (w *worker) endTask(ctx context.Context, r Record, box ct.Container) error {
	if box != nil {
		task, err := taskOf(ctx, box)
		if err != nil {
			return err
		}
		if task != nil {
			status, err := task.Status(ctx)
			if err != nil {
				return err
			}
			switch status.Status {
			case ct.Running, ct.Created:
				// An unstarted task may have been created immediately before
				// a crash. Never adopt a running incarnation without its epoch.
				if r.PID != 0 {
					start, err := ticks(r.PID)
					if err != nil || r.PID != task.Pid() || start != r.StartTicks {
						return errInvalid
					}
				} else if status.Status != ct.Created {
					return errInvalid
				}
			case ct.Stopped:
				if r.PID != 0 && task.Pid() != 0 && task.Pid() != r.PID {
					return errInvalid
				}
			default:
				return errInvalid
			}
			w.disconnect(ctx)
			if _, err = task.Delete(ctx, ct.WithProcessKill); err != nil {
				return err
			}
			w.step("task-removed")
		}
	}
	w.disconnect(ctx)
	return noTask(ctx, w.client, r)
}

func (w *worker) stop(ctx context.Context, r *Record) error {
	if r.Phase != "stopping" {
		if _, err := w.observe(ctx, *r); err != nil {
			return err
		}
		if err := w.phase(r, "stopping"); err != nil {
			return err
		}
	}
	box, err := w.find(ctx, r)
	if err != nil {
		return err
	}
	if box == nil {
		return errInvalid
	}
	if err = w.endTask(ctx, *r, box); err != nil {
		return err
	}
	if err = r.verifyDisk(); err != nil {
		return err
	}
	return w.phase(r, "stopped")
}

func (w *worker) absent(ctx context.Context, r Record) error {
	if err := w.check(ctx); err != nil {
		return err
	}
	if _, err := w.find(ctx, nil); err != nil {
		return err
	}
	if err := noTask(ctx, w.client, r); err != nil {
		return err
	}
	for _, path := range []string{r.mountPath(), r.diskPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errInvalid
		}
	}
	return r.detached()
}

func (w *worker) remove(ctx context.Context, r *Record) error {
	if r.Phase == "released" {
		return w.absent(ctx, *r)
	}
	if r.Phase != "deleting" {
		if err := w.phase(r, "deleting"); err != nil {
			return err
		}
	}
	box, err := w.find(ctx, r)
	if err != nil {
		return err
	}
	if err = w.endTask(ctx, *r, box); err != nil {
		return err
	}
	if box != nil {
		if err = box.Delete(ctx); err != nil {
			return err
		}
		w.step("container-removed")
	}
	if err = r.removeDisk(); err != nil {
		return err
	}
	w.step("disk-removed")
	if err = w.absent(ctx, *r); err != nil {
		return err
	}
	w.step("absent")
	return w.phase(r, "released")
}

func (w *worker) reconcile(ctx context.Context) error {
	r, ok, err := w.active()
	if !ok || err != nil {
		return err
	}
	if err = w.check(ctx); err != nil {
		return err
	}
	if !w.live(r.Binding) || r.Phase == "deleting" || r.Phase == "preparing" {
		return w.remove(ctx, &r)
	}
	switch r.Phase {
	case "starting":
		box, err := w.find(ctx, &r)
		if err != nil {
			return err
		}
		if box == nil {
			return errInvalid
		}
		task, err := taskOf(ctx, box)
		if err != nil {
			return err
		}
		if task != nil {
			status, err := task.Status(ctx)
			if err != nil {
				return err
			}
			if status.Status == ct.Running {
				return w.confirm(ctx, &r, task)
			}
		}
		// Preserve the existing disk on an interrupted restart. Never reuse
		// the consumed generation, including when task creation had not begun.
		if r.Binding.Generation > 1 {
			if err := w.phase(&r, "stopping"); err != nil {
				return err
			}
			return w.stop(ctx, &r)
		}
		if err = w.endTask(ctx, r, box); err != nil {
			return err
		}
		return w.remove(ctx, &r)
	case "stopping":
		return w.stop(ctx, &r)
	default:
		_, err = w.observe(ctx, r)
		return err
	}
}
