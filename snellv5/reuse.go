package snellv5

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"

	snell "github.com/sagernet/sing-snell"
	"github.com/sagernet/sing-snell/internal/reuse"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	remoteEOFCode    = reuse.RemoteEOFCode
	remoteEOFMessage = reuse.RemoteEOFMessage
)

type serverReuseSession[U comparable] struct {
	*reuse.Conn
	service      *Service
	multiService *MultiService[U]
	reader       reuse.RecordReader
	writer       reuse.RecordWriter
}

func (s *serverReuseSession[U]) Serve(ctx context.Context, source M.Socksaddr, onClose N.CloseHandlerFunc, record *buf.Buffer, request snell.Request) (err error) {
	callOnClose := true
	if onClose != nil {
		defer func() {
			if callOnClose {
				onClose(err)
			}
		}()
	}
	for {
		requestCtx := ctx
		switch request.Command {
		case snell.CommandConnect, snell.CommandConnectV2:
			if s.multiService != nil {
				requestCtx, err = s.multiService.authenticate(ctx, request)
				if err != nil {
					record.Release()
					s.Conn.Close()
					return err
				}
			}
		case snell.CommandUDP:
			if s.multiService != nil {
				requestCtx, err = s.multiService.authenticate(ctx, request)
				if err != nil {
					record.Release()
					s.Conn.Close()
					return err
				}
			}
			record.Release()
			packetConn := &serverPacketConn{Conn: s.Conn, service: s.service, reader: s.reader, writer: s.writer}
			err = s.service.newPacketConnection(requestCtx, packetConn, source, onClose)
			if err != nil {
				s.Conn.Close()
				return err
			}
			s.writer = packetConn.writer
			callOnClose = false
			return nil
		case snell.CommandPing:
			record.Release()
			pong := [1]byte{snell.ReplyPong}
			if s.writer == nil {
				err = s.service.writePong(s.Conn)
			} else {
				_, err = s.writer.Write(pong[:])
			}
			if err != nil {
				s.Conn.Close()
				return err
			}
			s.Conn.Close()
			return nil
		default:
			record.Release()
			s.Conn.Close()
			return E.Extend(snell.ErrUnsupportedCommand, request.Command)
		}
		serverConn := &serverReuseConn[U]{Conn: s.Conn, session: s, completion: make(chan struct{})}
		if record.IsEmpty() {
			record.Release()
		} else {
			s.reader.SetCache(record)
		}
		s.service.handler.NewConnectionEx(requestCtx, serverConn, source, request.Destination, serverConn.completeLogicalConnection)
		select {
		case <-serverConn.completion:
		case <-requestCtx.Done():
			s.Conn.Close()
			return requestCtx.Err()
		}
		err = serverConn.Close()
		if err != nil {
			s.Conn.Close()
			return err
		}
		if serverConn.aborted.Load() {
			return nil
		}
		err = serverConn.readState.Wait()
		if !errors.Is(err, io.EOF) {
			// snell-server v5.0.1: after writing the EOF packet, FUN_0013f630 keeps
			// consuming client records (forwarding them into the still writable
			// outgoing socket) until the zero chunk reaches FUN_0013f500 ->
			// FUN_0013ddb0 -> FUN_0013dca0, which resets the tunnel stage so the
			// next record is parsed as a request. The handler has already released
			// the upstream, so discard instead, capped like the client waiting state.
			var discarded int
			for err == nil {
				var drainRecord *buf.Buffer
				drainRecord, err = s.reader.NextRecord()
				if err != nil {
					break
				}
				discarded += drainRecord.Len()
				drainRecord.Release()
				if discarded >= reuse.WaitingDiscardLimit {
					s.Conn.Close()
					return E.New("snell: read too much data after request end")
				}
			}
			if !errors.Is(err, io.EOF) {
				s.Conn.Close()
				return E.Cause(err, "drain request")
			}
		}
		record, err = s.reader.ReadRecord()
		if err != nil {
			s.Conn.Close()
			if errors.Is(err, io.EOF) {
				return nil
			}
			return E.Cause(err, "read request")
		}
		request, err = s.service.readRequest(record)
		if err != nil {
			record.Release()
			s.Conn.Close()
			return E.Cause(err, "decode request")
		}
	}
}

type serverReuseConn[U comparable] struct {
	net.Conn
	session *serverReuseSession[U]

	access        sync.Mutex
	closeWriteErr error
	closeOnce     sync.Once
	closeErr      error
	readState     reuse.ReadState
	aborted       atomic.Bool
	replyWritten  bool
	writeClosed   bool
	completeOnce  sync.Once
	completion    chan struct{}
}

func (c *serverReuseConn[U]) writeFirstResponse(payload []byte) error {
	salt := make([]byte, snell.SaltLen)
	_, err := io.ReadFull(rand.Reader, salt)
	if err != nil {
		return err
	}
	key := snell.DeriveKey(c.session.service.psk, salt)
	aead, err := snell.NewAEAD(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, snell.NonceLen)
	reply := buf.NewSize(1 + len(payload))
	common.Must(reply.WriteByte(snell.ReplyTunnel))
	common.Must1(reply.Write(payload))
	writer, err := newWriter(c.session.Conn, aead, nonce)
	if err != nil {
		reply.Release()
		return err
	}
	err = writer.WriteFirst(salt, reply.Bytes())
	reply.Release()
	if err != nil {
		return E.Cause(err, "write reply")
	}
	c.session.writer = writer
	c.replyWritten = true
	return nil
}

func (c *serverReuseConn[U]) writeResponse(payload []byte) error {
	if c.session.writer == nil {
		return c.writeFirstResponse(payload)
	}
	reply := buf.NewSize(1 + len(payload))
	common.Must(reply.WriteByte(snell.ReplyTunnel))
	common.Must1(reply.Write(payload))
	defer reply.Release()
	_, err := c.session.writer.Write(reply.Bytes())
	if err != nil {
		return E.Cause(err, "write reply")
	}
	c.replyWritten = true
	return nil
}

func (c *serverReuseConn[U]) writeResponseBuffer(buffer *buf.Buffer) error {
	if c.session.writer != nil {
		buffer.ExtendHeader(1)[0] = snell.ReplyTunnel
		err := c.session.writer.WriteBuffer(buffer)
		if err != nil {
			return E.Cause(err, "write reply")
		}
		c.replyWritten = true
		return nil
	}
	buffer.ExtendHeader(1)[0] = snell.ReplyTunnel
	salt := make([]byte, snell.SaltLen)
	_, err := io.ReadFull(rand.Reader, salt)
	if err != nil {
		buffer.Release()
		return err
	}
	key := snell.DeriveKey(c.session.service.psk, salt)
	aead, err := snell.NewAEAD(key)
	if err != nil {
		buffer.Release()
		return err
	}
	nonce := make([]byte, snell.NonceLen)
	writer, err := newWriter(c.session.Conn, aead, nonce)
	if err != nil {
		buffer.Release()
		return err
	}
	err = writer.WriteFirst(salt, buffer.Bytes())
	buffer.Release()
	if err != nil {
		return E.Cause(err, "write reply")
	}
	c.session.writer = writer
	c.replyWritten = true
	return nil
}

func (c *serverReuseConn[U]) writeErrorResponse(code byte, messageText string) error {
	message := []byte(messageText)
	reply := buf.NewSize(3 + len(message))
	common.Must(reply.WriteByte(snell.ReplyError))
	common.Must(reply.WriteByte(code))
	common.Must(reply.WriteByte(byte(len(message))))
	common.Must1(reply.Write(message))
	defer reply.Release()
	if c.session.writer == nil {
		salt := make([]byte, snell.SaltLen)
		_, err := io.ReadFull(rand.Reader, salt)
		if err != nil {
			return err
		}
		key := snell.DeriveKey(c.session.service.psk, salt)
		aead, err := snell.NewAEAD(key)
		if err != nil {
			return err
		}
		nonce := make([]byte, snell.NonceLen)
		writer, err := newWriter(c.session.Conn, aead, nonce)
		if err != nil {
			return err
		}
		err = writer.WriteFirst(salt, reply.Bytes())
		if err != nil {
			return E.Cause(err, "write error reply")
		}
		c.session.writer = writer
		return nil
	}
	_, err := c.session.writer.Write(reply.Bytes())
	if err != nil {
		return E.Cause(err, "write error reply")
	}
	return nil
}

func (c *serverReuseConn[U]) Read(p []byte) (int, error) {
	if err := c.readState.Begin(); err != nil {
		return 0, err
	}
	n, err := c.session.reader.Read(p)
	c.readState.End(err)
	return n, err
}

func (c *serverReuseConn[U]) ReadBuffer(buffer *buf.Buffer) error {
	if err := c.readState.Begin(); err != nil {
		return err
	}
	err := c.session.reader.ReadBuffer(buffer)
	c.readState.End(err)
	return err
}

func (c *serverReuseConn[U]) NotifyClose(callback func()) {
	c.readState.NotifyClose(c.session.Conn, c.session.reader, callback)
}

func (c *serverReuseConn[U]) Write(p []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	if c.replyWritten {
		return c.session.writer.Write(p)
	}
	err := c.writeResponse(p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *serverReuseConn[U]) WriteBuffer(buffer *buf.Buffer) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.writeClosed {
		buffer.Release()
		return net.ErrClosed
	}
	if c.replyWritten {
		return c.session.writer.WriteBuffer(buffer)
	}
	return c.writeResponseBuffer(buffer)
}

func (c *serverReuseConn[U]) CreateVectorisedWriter() (N.VectorisedWriter, bool) {
	upstreamWriter, created := bufio.CreateVectorisedWriter(c.session.Conn)
	if !created {
		return nil, false
	}
	return &serverReuseVectorisedWriter[U]{conn: c, upstream: upstreamWriter}, true
}

type serverReuseVectorisedWriter[U comparable] struct {
	conn     *serverReuseConn[U]
	upstream N.VectorisedWriter
}

func (w *serverReuseVectorisedWriter[U]) WriteVectorised(buffers []*buf.Buffer) error {
	conn := w.conn
	conn.access.Lock()
	defer conn.access.Unlock()
	if conn.writeClosed {
		buf.ReleaseMulti(buffers)
		return net.ErrClosed
	}
	if conn.replyWritten {
		return conn.session.writer.CreateVectorisedWriterFor(w.upstream).WriteVectorised(buffers)
	}
	for index, buffer := range buffers {
		if buffer.IsEmpty() {
			buffer.Release()
			continue
		}
		err := conn.writeResponseBuffer(buffer)
		if err != nil {
			buf.ReleaseMulti(buffers[index+1:])
			return err
		}
		if index+1 < len(buffers) {
			return conn.session.writer.CreateVectorisedWriterFor(w.upstream).WriteVectorised(buffers[index+1:])
		}
		return nil
	}
	return nil
}

func (c *serverReuseConn[U]) CloseWrite() error {
	c.access.Lock()
	defer c.access.Unlock()
	return c.closeWriteLocked()
}

func (c *serverReuseConn[U]) closeWriteLocked() error {
	if c.writeClosed {
		return c.closeWriteErr
	}
	// snell-server v5.0.1: FUN_0013f020 reports upstream EOF before any
	// payload as ReplyError 0x65 "Remote EOF", then aborts the reusable tunnel.
	if !c.replyWritten {
		return c.abortWithErrorLocked(remoteEOFCode, remoteEOFMessage)
	}
	c.writeClosed = true
	c.closeWriteErr = c.session.writer.WriteZeroChunk()
	return c.closeWriteErr
}

func (c *serverReuseConn[U]) abortWithErrorLocked(code byte, message string) error {
	c.writeClosed = true
	c.closeWriteErr = c.writeErrorResponse(code, message)
	if c.closeWriteErr == nil {
		c.aborted.Store(true)
		c.closeWriteErr = c.session.Conn.Close()
	}
	return c.closeWriteErr
}

func (c *serverReuseConn[U]) HandshakeFailure(err error) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.writeClosed || c.replyWritten {
		return nil
	}
	return c.abortWithErrorLocked(reuse.ErrorReply(err))
}

func (c *serverReuseConn[U]) Close() error {
	c.closeOnce.Do(func() {
		// The handler may close this side while its peer copy is still reading.
		// onClose owns completion and runs only after both copy directions exit.
		_, reusable := c.readState.Finish()
		if !reusable || !c.access.TryLock() {
			c.aborted.Store(true)
			c.closeErr = c.session.Conn.Close()
			return
		}
		c.closeErr = c.closeWriteLocked()
		c.access.Unlock()
	})
	return c.closeErr
}

func (c *serverReuseConn[U]) completeLogicalConnection(error) {
	c.completeOnce.Do(func() {
		close(c.completion)
	})
}

func (c *serverReuseConn[U]) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	return c.session.reader.InitializeReadWaiter(options)
}

func (c *serverReuseConn[U]) WaitReadBuffer() (*buf.Buffer, error) {
	if err := c.readState.Begin(); err != nil {
		return nil, err
	}
	buffer, err := c.session.reader.WaitReadBuffer()
	c.readState.End(err)
	return buffer, err
}

func (c *serverReuseConn[U]) FrontHeadroom() int {
	if c.replyWritten {
		return snell.HeaderCipherLen
	}
	if c.session.writer != nil {
		return 1 + snell.HeaderCipherLen
	}
	return 1 + snell.SaltLen + snell.HeaderCipherLen + maxInitialPaddingLen
}

func (c *serverReuseConn[U]) RearHeadroom() int {
	return snell.AEADTagLen
}

func (c *serverReuseConn[U]) WriterMTU() int {
	return maxPayload
}

func (c *serverReuseConn[U]) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *serverReuseConn[U]) Upstream() any {
	return c.session.Conn
}

var (
	_ N.ExtendedConn           = (*serverReuseConn[struct{}])(nil)
	_ N.ReadWaiter             = (*serverReuseConn[struct{}])(nil)
	_ N.VectorisedWriteCreator = (*serverReuseConn[struct{}])(nil)
	_ N.VectorisedWriter       = (*serverReuseVectorisedWriter[struct{}])(nil)
	_ N.WriteCloser            = (*serverReuseConn[struct{}])(nil)
	_ N.HandshakeFailure       = (*serverReuseConn[struct{}])(nil)
)
