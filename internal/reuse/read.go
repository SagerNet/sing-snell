package reuse

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

type ReadState struct {
	readAccess sync.Mutex
	closed     atomic.Bool
	EOF        bool
	failed     bool

	access  sync.Mutex
	watch   *watch
	handoff func(err error)
}

func (s *ReadState) Begin() error {
	s.readAccess.Lock()
	if s.closed.Load() {
		s.release()
		return net.ErrClosed
	}
	if s.EOF {
		s.release()
		return io.EOF
	}
	return nil
}

func (s *ReadState) End(err error) {
	if err != nil {
		s.EOF = errors.Is(err, io.EOF)
		s.failed = !s.EOF
	}
	s.release()
}

func (s *ReadState) release() {
	err := s.result()
	s.access.Lock()
	handoff := s.handoff
	s.handoff = nil
	s.readAccess.Unlock()
	s.access.Unlock()
	if handoff != nil {
		handoff(err)
	}
}

func (s *ReadState) result() error {
	if s.EOF {
		return io.EOF
	}
	if s.failed {
		return net.ErrClosed
	}
	return nil
}

func (s *ReadState) NotifyClose(transport *Conn, reader RecordReader, callback func()) {
	s.access.Lock()
	if s.closed.Load() {
		s.access.Unlock()
		callback()
		return
	}
	if s.watch == nil {
		ctx, cancel := context.WithCancel(context.Background())
		s.watch = &watch{done: make(chan struct{}), ctx: ctx, cancel: cancel}
		s.readAccess.Lock()
		if s.EOF {
			transport.watch = s.watch
			go s.watch.read(transport.Conn)
			s.readAccess.Unlock()
		} else {
			go s.drain(transport, reader)
		}
	}
	context.AfterFunc(s.watch.ctx, callback)
	s.access.Unlock()
}

func (s *ReadState) drain(transport *Conn, reader RecordReader) {
	for {
		record, err := reader.NextRecord()
		if err != nil {
			if errors.Is(err, io.EOF) {
				transport.watch = s.watch
				go s.watch.read(transport.Conn)
			} else {
				s.watch.cancel()
			}
			s.End(err)
			return
		}
		record.Release()
		if s.closed.Load() {
			s.End(nil)
			return
		}
	}
}

// Finish rejects further reads. An active read is left running, use Handoff or Wait
// before reading from the session again.
func (s *ReadState) Finish() (ended bool, reusable bool) {
	s.access.Lock()
	s.closed.Store(true)
	if s.watch != nil {
		s.watch.cancel()
	}
	s.access.Unlock()
	if !s.readAccess.TryLock() {
		return false, true
	}
	defer s.readAccess.Unlock()
	return s.EOF, !s.failed
}

// Handoff passes the session to drain. If a read is active, drain runs before it returns.
func (s *ReadState) Handoff(drain func(err error)) {
	s.access.Lock()
	if !s.readAccess.TryLock() {
		s.handoff = drain
		s.access.Unlock()
		return
	}
	err := s.result()
	s.readAccess.Unlock()
	s.access.Unlock()
	if err != nil {
		drain(err)
	} else {
		go drain(nil)
	}
}

func (s *ReadState) Wait() error {
	s.readAccess.Lock()
	defer s.readAccess.Unlock()
	return s.result()
}
