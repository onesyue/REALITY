// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE-Go file.

// Server side implementation of REALITY protocol, a fork of package tls in latest Go.
// For client side, please follow https://github.com/XTLS/Xray-core/blob/main/transport/internet/reality/reality.go.

// Package tls partially implements TLS 1.2, as specified in RFC 5246,
// and TLS 1.3, as specified in RFC 8446.
//
// # FIPS 140-3 mode
//
// When the program is in [FIPS 140-3 mode], this package behaves as if only
// SP 800-140C and SP 800-140D approved protocol versions, cipher suites,
// signature algorithms, certificate public key types and sizes, and key
// exchange and derivation algorithms were implemented. Others are silently
// ignored and not negotiated, or rejected. This set may depend on the
// algorithms supported by the FIPS 140-3 Go Cryptographic Module selected with
// GOFIPS140, and may change across Go versions.
//
// [FIPS 140-3 mode]: https://go.dev/doc/security/fips140
package reality

// Consumer overlay on the pinned REALITY fork; see Node's cancellation runbook.
// Keep juju token accounting, but never sleep through Close or read deadlines.
import (
	"context"
	"net"
	"os"
	"sync"
	"time"

	"github.com/juju/ratelimit"
)

const maxFallbackRead = 32 * 1024

type RatelimitedConn struct {
	net.Conn
	After      int64
	Bucket     *ratelimit.Bucket
	ctx        context.Context
	readMu     sync.Mutex
	mu         sync.Mutex
	deadline   time.Time
	changed    chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	closeErr   error
	pending    []byte
	pendingErr error
	readyAt    time.Time
}

func NewRatelimitedConn(conn net.Conn, limit *LimitFallback) net.Conn {
	return NewRatelimitedConnContext(context.Background(), conn, limit)
}

// NewRatelimitedConnContext cancels token waits. Its owner remains responsible
// for interrupting underlying socket I/O; Server installs that scoped callback.
func NewRatelimitedConnContext(ctx context.Context, conn net.Conn, limit *LimitFallback) net.Conn {
	if limit.BytesPerSec == 0 {
		return conn
	}
	burst := limit.BurstBytesPerSec
	if burst < limit.BytesPerSec {
		burst = limit.BytesPerSec
	}
	return &RatelimitedConn{Conn: conn, After: int64(limit.AfterBytes), Bucket: ratelimit.NewBucketWithRate(float64(limit.BytesPerSec), int64(burst)), ctx: ctx, changed: make(chan struct{}), closed: make(chan struct{})}
}

func (c *RatelimitedConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.closeErr = c.Conn.Close()
		c.readMu.Lock()
		c.pending = nil
		c.pendingErr = nil
		c.readMu.Unlock()
	})
	return c.closeErr
}

func (c *RatelimitedConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}

func (c *RatelimitedConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.Conn.SetDeadline(t); err != nil {
		return err
	}
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}

func (c *RatelimitedConn) wait(ready time.Time) error {
	for {
		select {
		case <-c.closed:
			return net.ErrClosed
		case <-c.ctx.Done():
			return c.ctx.Err()
		default:
		}
		c.mu.Lock()
		deadline, changed := c.deadline, c.changed
		c.mu.Unlock()
		now := time.Now()
		if !deadline.IsZero() && !now.Before(deadline) {
			return os.ErrDeadlineExceeded
		}
		if !now.Before(ready) {
			return nil
		}
		wake := ready
		if !deadline.IsZero() && deadline.Before(wake) {
			wake = deadline
		}
		timer := time.NewTimer(time.Until(wake))
		select {
		case <-c.closed:
			timer.Stop()
			return net.ErrClosed
		case <-c.ctx.Done():
			timer.Stop()
			return c.ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (c *RatelimitedConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(b) == 0 {
		return 0, nil
	}
	if len(c.pending) > 0 {
		if err := c.wait(c.readyAt); err != nil {
			if err != os.ErrDeadlineExceeded {
				c.pending = nil
				c.pendingErr = nil
			}
			return 0, err
		}
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		if len(c.pending) > 0 {
			return n, nil
		}
		c.pending = nil
		err := c.pendingErr
		c.pendingErr = nil
		return n, err
	}
	if err := c.wait(time.Now()); err != nil {
		return 0, err
	}
	// Bound only the opt-in reader's possible deadline replay buffer. The absent
	// limit path returns the original conn and is byte/ownership unchanged.
	if len(b) > maxFallbackRead {
		b = b[:maxFallbackRead]
	}
	n, readErr := c.Conn.Read(b)
	if n == 0 {
		return n, readErr
	}
	if c.After > 0 {
		c.After -= int64(n)
		return n, readErr
	}
	delay := c.Bucket.Take(int64(n))
	c.readyAt = time.Now().Add(delay)
	if err := c.wait(c.readyAt); err != nil {
		if err == os.ErrDeadlineExceeded {
			// Preserve bytes across deadline renewal without returning unpaid bytes or
			// charging tokens twice. Close/cancellation discards this bounded buffer.
			c.pending = append([]byte(nil), b[:n]...)
			c.pendingErr = readErr
		}
		return 0, err
	}
	return n, readErr
}
