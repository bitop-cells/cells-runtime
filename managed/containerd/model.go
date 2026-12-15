// Package main is the containerd-only worker for a dedicated, isolated Linux host.
// The normal microVM supervisor has no runtime selection or fallback to this process.
package main

import (
	"errors"
	"regexp"
)

const (
	wireVersion        = "containerd-v1"
	namespace          = "bitop-cells"
	socket             = "/run/cells/containerd.sock"
	workRoot           = "/var/lib/cells-worker"
	imageRoot          = "/opt/cells/rootfs"
	guestHelper        = "/usr/local/bin/cells-guest"
	scratchBytes int64 = 1 << 30
	maxExact           = (1 << 53) - 1
)

var (
	errInvalid     = errors.New("unverified container assignment")
	errBusy        = errors.New("allocation held")
	errUnavailable = errors.New("worker evidence unavailable")
	hex32          = regexp.MustCompile("^[0-9a-f]{32}$")
	hex64          = regexp.MustCompile("^[0-9a-f]{64}$")
	cellID         = regexp.MustCompile("^c-[0-9a-f]{32}$")
	cellName       = regexp.MustCompile("^sandbox-[0-9a-f]{12}$")
	label          = regexp.MustCompile("^[a-z][a-z0-9-]{0,30}$")
)

type Limits struct {
	CPU       int `json:"cpu_millis"`
	Memory    int `json:"memory_mib"`
	Scratch   int `json:"scratch_mib"`
	Processes int `json:"max_processes"`
	Reserved  int `json:"reserved_mib"`
}

var limits = Limits{1000, 512, 1024, 64, 1824}

type Provider struct {
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Image   string `json:"image_digest"`
	Engine  string `json:"engine"`
	Limits  Limits `json:"limits"`
}

type Binding struct {
	Provider   Provider `json:"provider"`
	Allocation string   `json:"allocation"`
	ID         string   `json:"cell_id"`
	Name       string   `json:"name"`
	Generation int64    `json:"generation"`
	Expires    int64    `json:"expires_at"`
	Lease      int64    `json:"max_run_seconds"`
}

func (p Provider) valid() bool {
	return p.Version == wireVersion && (p.Arch == "arm64" || p.Arch == "amd64") &&
		len(p.Image) == 71 && p.Image[:7] == "sha256:" && hex64.MatchString(p.Image[7:]) &&
		hex64.MatchString(p.Engine) && p.Limits == limits
}

func (b Binding) valid(p Provider) bool {
	return b.Provider == p && p.valid() && hex32.MatchString(b.Allocation) &&
		cellID.MatchString(b.ID) && cellName.MatchString(b.Name) && b.Generation > 0 &&
		b.Generation <= maxExact && b.Expires > 0 && b.Expires <= maxExact && b.Lease >= 15 && b.Lease <= 3600
}

// Enrollment comes from the operator. It is checked on every worker start.
type Enrollment struct {
	Host     string   `json:"host"`
	Owner    string   `json:"owner"`
	Runner   string   `json:"runner"`
	Provider Provider `json:"provider"`
}

type Disk struct {
	Device     uint64 `json:"device"`
	Inode      uint64 `json:"inode"`
	Filesystem uint64 `json:"filesystem"`
}

type Record struct {
	Binding    Binding `json:"binding"`
	Phase      string  `json:"phase"`
	Disk       Disk    `json:"disk"`
	Created    int64   `json:"created"`
	PID        uint32  `json:"pid"`
	StartTicks uint64  `json:"start_ticks"`
}

func (r Record) charge() int {
	switch r.Phase {
	case "released":
		return 0
	case "stopped":
		return 1024
	default:
		return limits.Reserved
	}
}
