//go:build darwin || freebsd

// Package peercred checks local file ownership and Unix socket peer UIDs.
package peercred

import (
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Owned reports whether info is owned by the current process UID.
func Owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid := os.Getuid()
	return ok && uid >= 0 && uint64(stat.Uid) == uint64(uid)
}

// Allowed reports whether conn is a Unix socket connected by the same UID.
func Allowed(conn net.Conn) bool {
	uds, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uds.SyscallConn()
	if err != nil {
		return false
	}
	uid := os.Getuid()
	if uid < 0 {
		return false
	}
	expectedUID := uint64(uid)
	allowed := false
	if err = raw.Control(func(fd uintptr) {
		peer, peerErr := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		allowed = peerErr == nil && uint64(peer.Uid) == expectedUID
	}); err != nil {
		return false
	}
	return allowed
}
