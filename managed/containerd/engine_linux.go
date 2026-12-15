//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	tasksapi "github.com/containerd/containerd/api/services/tasks/v1"
	ct "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/containerd/errdefs"
	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
)

const runtimeID = "io.containerd.runc.v2"

type engine struct {
	client   *ct.Client
	provider Provider
}

func hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// The boot verifier checks the signed root archive, handler and runtime binaries
// before mounting the private root read-only. A daemon reset changes its UUID.
func discover(ctx context.Context, client *ct.Client) (Provider, error) {
	var st unix.Statfs_t
	var s unix.Stat_t
	if unix.Lstat(socket, &s) != nil || s.Mode&unix.S_IFMT != unix.S_IFSOCK || s.Uid != 0 || s.Mode&0007 != 0 ||
		unix.Statfs(imageRoot, &st) != nil || st.Flags&unix.ST_RDONLY == 0 {
		return Provider{}, errUnavailable
	}
	image, err := os.ReadFile("/etc/cells-image.sha256")
	if err != nil {
		return Provider{}, err
	}
	key := strings.TrimSpace(string(image))
	server, err := client.Server(ctx)
	if err != nil {
		return Provider{}, err
	}
	version, err := client.Version(ctx)
	if err != nil {
		return Provider{}, err
	}
	if len(server.UUID) != 36 || version.Version != "v2.3.8" || version.Revision != "016b29729935b9c36a2c20a88ec3a648f8550e2f" {
		return Provider{}, errInvalid
	}
	p := Provider{wireVersion, runtime.GOARCH, "sha256:" + key,
		hash(canonical([]string{server.UUID, version.Version, version.Revision, namespace})), limits}
	if !p.valid() {
		return Provider{}, errInvalid
	}
	return p, nil
}

func (e engine) check(ctx context.Context) error {
	p, err := discover(ctx, e.client)
	if err != nil {
		return err
	}
	if p != e.provider {
		return errInvalid
	}
	return nil
}

func (r Record) id() string    { return "cell-" + r.Binding.Allocation }
func (r Record) group() string { return "/cells/" + r.id() }

func (r Record) labels() map[string]string {
	b := r.Binding
	// The container is immutable across task recreation. Task epochs are
	// verified separately against the journal at every operation.
	b.Generation = 1
	return map[string]string{"cells.binding": hash(canonical(b)), "cells.version": wireVersion}
}

func (r Record) spec(ctx context.Context, c *ct.Client) (*specs.Spec, error) {
	s, err := oci.GenerateSpec(ctx, c, &containers.Container{ID: r.id()})
	if err != nil {
		return nil, err
	}
	s.Root = &specs.Root{Path: imageRoot, Readonly: true}
	s.Process.User = specs.User{UID: 65534, GID: 65534}
	s.Process.Capabilities = &specs.LinuxCapabilities{}
	s.Process.Cwd = "/work"
	s.Process.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/work", "LANG=C.UTF-8"}
	s.Process.Args = []string{guestHelper, "container-init-v1", strconv.FormatInt(r.Binding.Expires, 10)}
	s.Process.NoNewPrivileges = true
	s.Process.Rlimits = append(s.Process.Rlimits, specs.POSIXRlimit{Type: "RLIMIT_CORE"})
	s.Hostname = "cell"
	s.Linux.Namespaces = append(s.Linux.Namespaces, specs.LinuxNamespace{Type: specs.CgroupNamespace})
	s.Linux.CgroupsPath = r.group()
	memory := int64(limits.Memory) << 20
	s.Linux.Resources.CPU = &specs.LinuxCPU{Quota: new(int64(100000)), Period: new(uint64(100000))}
	s.Linux.Resources.Memory = &specs.LinuxMemory{Limit: &memory, Swap: &memory}
	s.Linux.Resources.Pids = &specs.LinuxPids{Limit: new(int64(limits.Processes))}
	var mounts []specs.Mount
	for _, m := range s.Mounts {
		switch m.Destination {
		case "/proc", "/dev", "/dev/pts", "/dev/shm", "/dev/mqueue", "/sys":
			mounts = append(mounts, m)
		case "/run", "/sys/fs/cgroup":
		default:
			return nil, errInvalid
		}
	}
	s.Mounts = append(mounts,
		specs.Mount{Destination: "/sys/fs/cgroup", Type: "cgroup", Source: "cgroup", Options: []string{"ro", "nosuid", "noexec", "nodev", "relatime"}},
		specs.Mount{Destination: "/work", Type: "bind", Source: r.dataPath(), Options: []string{"bind", "rw", "nosuid", "nodev", "noexec"}})
	s.Linux.Seccomp = seccomp.DefaultProfile(s)
	return s, nil
}

func (e engine) create(ctx context.Context, r Record) (ct.Container, error) {
	spec, err := r.spec(ctx, e.client)
	if err != nil {
		return nil, err
	}
	return e.client.NewContainer(ctx, r.id(), ct.WithSpec(spec), ct.WithContainerLabels(r.labels()), ct.WithRuntime(runtimeID, nil))
}

// Distinguish a successful empty list from any failed read. Do not adopt
// objects moved into the namespace, or even a same-ID replacement.
func (e engine) find(ctx context.Context, r *Record) (ct.Container, error) {
	list, err := e.client.Containers(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, nil
	}
	if r == nil || len(list) != 1 || list[0].ID() != r.id() {
		return nil, errBusy
	}
	box := list[0]
	info, err := box.Info(ctx)
	if err != nil {
		return nil, err
	}
	// The protobuf client can wrap a typed nil in the options interface.
	opts := info.Runtime.Options
	if info.Runtime.Name != runtimeID || (opts != nil && (opts.GetTypeUrl() != "" || len(opts.GetValue()) != 0)) ||
		info.SnapshotKey != "" || info.SandboxID != "" ||
		info.Image != "" || !reflect.DeepEqual(info.Labels, r.labels()) ||
		info.CreatedAt.IsZero() || info.CreatedAt.UnixNano() <= 0 ||
		r.Created != info.CreatedAt.UnixNano() {
		return nil, errInvalid
	}
	spec, err := r.spec(ctx, e.client)
	if err != nil {
		return nil, err
	}
	if info.Spec == nil || !bytes.Equal(info.Spec.GetValue(), canonical(spec)) {
		return nil, errInvalid
	}
	return box, nil
}

func taskOf(ctx context.Context, box ct.Container) (ct.Task, error) {
	task, err := box.Task(ctx, nil)
	if errdefs.IsNotFound(err) {
		return nil, nil
	}
	return task, err
}

func noTask(ctx context.Context, client *ct.Client, r Record) error {
	tasks, err := client.TaskService().List(ctx, &tasksapi.ListTasksRequest{})
	if err != nil {
		return err
	}
	if len(tasks.Tasks) != 0 {
		return errBusy
	}
	// The shim can finish destroying an empty cgroup after Task.Delete.
	for i := 0; i < 20; i++ {
		if _, err := os.Lstat("/sys/fs/cgroup" + r.group()); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return errBusy
}

func ticks(pid uint32) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, errInvalid
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 {
		return 0, errInvalid
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

// Also recheck limits outside the container. Its internal PID 1 checks
// isolation and mount flags before it begins reaping children.
func (r Record) verifyProcess(ctx context.Context, task ct.Task) error {
	if task == nil || r.PID == 0 || task.Pid() != r.PID || r.StartTicks == 0 {
		return errInvalid
	}
	status, err := task.Status(ctx)
	if err != nil {
		return err
	}
	if status.Status != ct.Running {
		return errInvalid
	}
	base := fmt.Sprintf("/proc/%d/", r.PID)
	group := "/sys/fs/cgroup" + r.group() + "/"
	for file, want := range map[string]string{
		base + "cgroup": "0::" + r.group(), group + "memory.max": "536870912",
		group + "memory.swap.max": "0", group + "pids.max": "64", group + "cpu.max": "100000 100000",
	} {
		b, err := os.ReadFile(file)
		if err != nil || strings.TrimSpace(string(b)) != want {
			return errInvalid
		}
	}
	st, err := ticks(r.PID)
	if err != nil || st != r.StartTicks {
		return errInvalid
	}
	return r.verifyDisk()
}
