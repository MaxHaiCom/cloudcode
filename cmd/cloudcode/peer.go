package main

import (
	"context"
	"golang.org/x/sys/unix"
	"net"
	"time"
)

// On Darwin, even a one-way shutdown can report POLLHUP. After input EOF,
// a nonblocking zero-byte send tests the return path without injecting data.
// Bound a stalled half-closed relay as well. Session cancellation is immediate.
func adapterLifetime(parent context.Context, c *net.UnixConn) (context.Context, context.CancelFunc) {
	ctx, stop := context.WithCancel(parent)
	raw, err := c.SyscallConn()
	if err != nil {
		stop()
		return ctx, stop
	}
	input, done := peerLifetime(ctx, c)
	go func() {
		defer stop()
		defer done()
		select {
		case <-ctx.Done():
			return
		case <-input.Done():
		}
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		timeout := time.NewTimer(30 * time.Second)
		defer timeout.Stop()
		for {
			var probe error
			e := raw.Control(func(fd uintptr) { probe = unix.Send(int(fd), nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL) })
			if e != nil || probe != nil && probe != unix.EAGAIN && probe != unix.EINTR && probe != unix.ENOBUFS {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-timeout.C:
				return
			case <-tick.C:
			}
		}
	}()
	return ctx, stop
}

// The JSON-RPC loop cannot read EOF while a local check is running.
// Poll the same descriptor without consuming the next client message.
func peerLifetime(parent context.Context, c *net.UnixConn) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	raw, e := c.SyscallConn()
	if e != nil {
		cancel()
		return ctx, cancel
	}
	go func() {
		defer cancel()
		clock := time.NewTicker(120 * time.Millisecond)
		defer clock.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-clock.C:
			}
			dead := false
			err := raw.Control(func(fd uintptr) {
				p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
				_, e := unix.Poll(p, 0)
				if e == unix.EINTR {
					return
				}
				if e != nil || p[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
					dead = true
					return
				}
				if p[0].Revents&unix.POLLIN != 0 {
					var b [1]byte
					n, _, e := unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
					dead = e == nil && n == 0 || e != nil && e != unix.EAGAIN && e != unix.EINTR
				}
			})
			if dead || err != nil {
				return
			}
		}
	}()
	return ctx, cancel
}
