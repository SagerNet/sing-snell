package reuse

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type Conn struct {
	net.Conn
	watch *watch
}

type watch struct {
	access sync.Mutex
	done   chan struct{}
	state  *atomic.Uint32
	ctx    context.Context
	cancel context.CancelFunc
	data   [1]byte
	n      int
	err    error
}

func (w *watch) read(conn net.Conn) {
	w.n, w.err = conn.Read(w.data[:])
	w.access.Lock()
	closeIdle := w.state != nil && w.state.CompareAndSwap(uint32(StateReady), uint32(StateClosed))
	close(w.done)
	w.access.Unlock()
	if closeIdle {
		conn.Close()
	}
	if w.err == nil || w.ctx == nil || w.ctx.Err() != nil {
		return
	}
	if !errors.Is(w.err, io.EOF) {
		w.cancel()
		return
	}
	if stop := N.NotifyClose(conn, w.cancel); stop != nil {
		context.AfterFunc(w.ctx, stop)
	}
}

func (c *Conn) Ready(state *atomic.Uint32, from State) bool {
	if idle := c.watch; idle != nil {
		idle.access.Lock()
		defer idle.access.Unlock()
		select {
		case <-idle.done:
			return false
		default:
		}
		idle.state = state
		return state.CompareAndSwap(uint32(from), uint32(StateReady))
	}
	idle := &watch{done: make(chan struct{}), state: state}
	c.watch = idle
	if !state.CompareAndSwap(uint32(from), uint32(StateReady)) {
		c.watch = nil
		return false
	}
	go idle.read(c.Conn)
	return true
}

func (c *Conn) Read(p []byte) (int, error) {
	idle := c.watch
	if idle == nil {
		return c.Conn.Read(p)
	}
	c.watch = nil
	<-idle.done
	if idle.n == 0 && E.IsTimeout(idle.err) {
		return c.Conn.Read(p)
	}
	return copy(p, idle.data[:idle.n]), idle.err
}

func (c *Conn) Upstream() any {
	return c.Conn
}

func (c *Conn) WriterReplaceable() bool {
	return true
}

var (
	_ common.WithUpstream  = (*Conn)(nil)
	_ N.WriterWithUpstream = (*Conn)(nil)
)
