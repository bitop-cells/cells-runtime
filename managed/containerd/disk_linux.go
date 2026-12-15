//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The supervisor owns the block image, loop device and ext4 mount. A task
// sees only the data directory. No block device is supplied to the task.
const diskRoot = "/disks"

func (r Record) diskPath() string  { return filepath.Join(diskRoot, r.Binding.Allocation+".img") }
func (r Record) mountPath() string { return filepath.Join(diskRoot, r.Binding.Allocation) }
func (r Record) dataPath() string  { return r.mountPath() + "/data" }

func diskStat(path string, complete bool) (Disk, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return Disk{}, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 || st.Size > scratchBytes ||
		(complete && (st.Size != scratchBytes || st.Blocks*512 < scratchBytes)) {
		return Disk{}, errInvalid
	}
	return Disk{Device: st.Dev, Inode: st.Ino}, nil
}

func (r Record) hasDisk() error {
	disk, err := diskStat(r.diskPath(), r.Phase != "deleting")
	if err != nil {
		return err
	}
	if disk.Inode != r.Disk.Inode || disk.Device != r.Disk.Device {
		return errInvalid
	}
	return nil
}

func (r *Record) createDisk(ctx context.Context, save func(Record) error, checkpoint func(string)) error {
	// A dedicated private filesystem bounds aggregate use. Keep all writes
	// allocated up front so a later launch cannot spend this reservation.
	if err := unix.Mkdir(r.mountPath(), 0700); err != nil {
		return err
	}
	// Publish only an inode the ledger already knows. A crash before linkat
	// leaves no visible file, and a colliding name is never overwritten.
	fd, err := unix.Open(diskRoot, unix.O_TMPFILE|unix.O_CLOEXEC|unix.O_RDWR, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "private scratch")
	defer file.Close()
	checkpoint("unnamed")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	r.Disk = Disk{Device: st.Dev, Inode: st.Ino}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	if err := save(*r); err != nil {
		return err
	}
	checkpoint("pinned")
	if err := unix.Linkat(fd, "", unix.AT_FDCWD, r.diskPath(), unix.AT_EMPTY_PATH); err != nil {
		return err
	}
	if err := syncDiskDir(); err != nil {
		return err
	}
	checkpoint("linked")
	if err := unix.Fallocate(fd, 0, 0, scratchBytes); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	if err := r.hasDisk(); err != nil {
		return err
	}
	lib, loader := "aarch64-linux-gnu", "ld-linux-aarch64.so.1"
	if runtime.GOARCH == "amd64" {
		lib, loader = "x86_64-linux-gnu", "ld-linux-x86-64.so.2"
	}
	lib = imageRoot + "/usr/lib/" + lib
	// The sealed Ubuntu image supplies the pinned formatter. Format an
	// exclusive regular file, never a device path from a request.
	format, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(format, lib+"/"+loader, "--library-path", lib, imageRoot+"/usr/sbin/mke2fs",
		"-q", "-F", "-t", "ext4", "-b", "4096", "-m", "0", "-E",
		"nodiscard,lazy_itable_init=0,lazy_journal_init=0", r.diskPath())
	cmd.Env = []string{"MKE2FS_CONFIG=" + imageRoot + "/etc/mke2fs.conf", "LC_ALL=C"}
	// The formatter inherits the lock on the original file description. If
	// its parent dies, recovery cannot release storage before the child exits.
	cmd.ExtraFiles = []*os.File{file}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return err
	}
	checkpoint("formatting")
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("format disk: %w", err)
	}
	// mke2fs can punch holes for zeroed regions even with nodiscard.
	// Re-reserve any gaps before accepting the filesystem.
	if err := unix.Fallocate(fd, 0, 0, scratchBytes); err != nil {
		return err
	}
	if err := r.hasDisk(); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	control, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(control)
	n, err := unix.IoctlRetInt(control, unix.LOOP_CTL_GET_FREE)
	if err != nil {
		return err
	}
	path := "/dev/loop" + strconv.Itoa(n)
	loop, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(loop)
	config := unix.LoopConfig{Fd: uint32(fd), Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_AUTOCLEAR}}
	if err := unix.IoctlLoopConfigure(loop, &config); err != nil {
		return fmt.Errorf("configure loop: %w", err)
	}
	r.Disk.Filesystem = unix.Mkdev(7, uint32(n))
	if err := save(*r); err != nil {
		return err
	}
	if err := unix.Mount(path, r.mountPath(), "ext4", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, "nodiscard,noinit_itable"); err != nil {
		return err
	}
	if err := unix.Mkdir(r.dataPath(), 0700); err != nil {
		return err
	}
	if err := unix.Chown(r.dataPath(), 65534, 65534); err != nil {
		return err
	}
	return r.verifyDisk()
}

func (r Record) verifyLoop(dev uint64) error {
	if unix.Major(dev) != 7 {
		return errInvalid
	}
	node := "/dev/loop" + strconv.FormatUint(uint64(unix.Minor(dev)), 10)
	fd, err := unix.Open(node, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	loop, err := unix.IoctlLoopGetStatus64(fd)
	if err != nil {
		return err
	}
	if loop.Device != r.Disk.Device || loop.Inode != r.Disk.Inode || loop.Offset != 0 || loop.Sizelimit != 0 ||
		loop.Number != unix.Minor(dev) || loop.Flags != unix.LO_FLAGS_AUTOCLEAR {
		return errInvalid
	}
	return nil
}

func (r Record) verifyDisk() error {
	if err := r.hasDisk(); err != nil {
		return err
	}
	var m, dir unix.Stat_t
	if err := unix.Lstat(r.mountPath(), &m); err != nil {
		return err
	}
	if m.Mode&unix.S_IFMT != unix.S_IFDIR || m.Dev != r.Disk.Filesystem || m.Uid != 0 {
		return errInvalid
	}
	if err := r.verifyLoop(m.Dev); err != nil {
		return err
	}
	if err := unix.Lstat(r.dataPath(), &dir); err != nil {
		return err
	}
	if dir.Mode != unix.S_IFDIR|0700 || dir.Uid != 65534 || dir.Gid != 65534 || dir.Dev != m.Dev {
		return errInvalid
	}
	var st unix.Statfs_t
	if err := unix.Statfs(r.mountPath(), &st); err != nil {
		return err
	}
	const required = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
	if st.Type != unix.EXT4_SUPER_MAGIC || st.Bsize != 4096 || st.Blocks > uint64(scratchBytes/4096) ||
		st.Blocks < 850*256 || st.Flags&(required|unix.ST_RDONLY) != required {
		return errInvalid
	}
	return nil
}

func syncDiskDir() error {
	f, err := os.Open(diskRoot)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// AUTOCLEAR defers release until the last reference is closed. Failed
// observations or a surviving attachment must retain the reservation.
func (r Record) detached() error {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "loop") {
			continue
		}
		path, err := os.ReadFile("/sys/block/" + e.Name() + "/loop/backing_file")
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if strings.TrimSuffix(strings.TrimSpace(string(path)), " (deleted)") == r.diskPath() {
			return errBusy
		}
		fd, err := unix.Open("/dev/"+e.Name(), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		loop, err := unix.IoctlLoopGetStatus64(fd)
		unix.Close(fd)
		if err != nil {
			return err
		}
		if loop.Device == r.Disk.Device && loop.Inode == r.Disk.Inode {
			return errBusy
		}
	}
	return nil
}

func (r Record) removeDisk() error {
	if err := r.hasDisk(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var info unix.Stat_t
	err := unix.Lstat(r.mountPath(), &info)
	if err == nil {
		if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != 0 {
			return errInvalid
		}
		if unix.Major(info.Dev) == 7 {
			if info.Dev != r.Disk.Filesystem {
				return errInvalid
			}
			if err := r.verifyLoop(info.Dev); err != nil {
				return err
			}
			if err := unix.Unmount(r.mountPath(), 0); err != nil {
				return err
			}
		}
		if err := unix.Rmdir(r.mountPath()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := r.detached(); err != nil {
		return err
	}
	if err := r.hasDisk(); err == nil {
		fd, err := unix.Open(r.diskPath(), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Fstat(fd, &st) != nil ||
			st.Dev != r.Disk.Device || st.Ino != r.Disk.Inode {
			return errBusy
		}
		if err := unix.Unlink(r.diskPath()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDiskDir(); err != nil {
		return err
	}
	for _, path := range []string{r.mountPath(), r.diskPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return errInvalid
		}
	}
	return r.detached()
}
