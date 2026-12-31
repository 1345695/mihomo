package vmess

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/pool"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/metacubex/randv2"
)

const (
	opContinuation = 0
	opText         = 1
	opBinary       = 2
	opClose        = 8
	opPing         = 9
	opPong         = 10

	finBit  = 1 << 7
	maskBit = 1 << 7

	readBufferSize  = 16 << 10 // one TLS record, and what the caller reads into
	writeBufferSize = 32 << 10
	tlsRecordSize   = 16 << 10

	// A client keeps each upstream frame within one TLS record: a masked frame
	// with a 16-bit length header takes 8 bytes (FIN/opcode, length, mask key),
	// leaving 16376 bytes for its payload. A server may send frames of up to
	// 64 KiB, as Chrome cuts longer messages into frames.
	clientFrameSize = tlsRecordSize - 8
	serverFrameSize = 64 << 10
)

type handshaker interface {
	HandshakeContext(context.Context) error
}

// websocketConn is a stream of bytes in the binary and text messages of a WebSocket connection.
type websocketConn struct {
	net.Conn
	reader   *bufio.Reader
	client   bool
	maxFrame int // header and payload of one write, aligned to the transport

	left uint64 // of the current frame
	mask uint32

	writing   sync.Mutex
	closed    bool // for writing
	answering atomic.Bool
}

var _ N.ExtendedConn = (*websocketConn)(nil)

func newWebsocketConn(conn net.Conn, reader *bufio.Reader, client bool) *websocketConn {
	maxFrame := writeBufferSize
	if _, ok := conn.(handshaker); ok {
		// A TLS connection splits a write into records of at most 16 KiB.
		maxFrame = tlsRecordSize
	}
	if reader == nil {
		reader = bufio.NewReaderSize(conn, readBufferSize)
	}
	return &websocketConn{Conn: conn, reader: reader, client: client, maxFrame: maxFrame}
}

// Read implements net.Conn.Read().
func (wsc *websocketConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if wsc.left > 0 {
			return wsc.readPayload(b)
		}
		if err := wsc.nextFrame(); err != nil {
			return 0, err
		}
	}
}

// ReadBuffer implements N.ExtendedReader.ReadBuffer().
func (wsc *websocketConn) ReadBuffer(buffer *buf.Buffer) error {
	_, err := buffer.ReadOnceFrom(wsc)
	return err
}

func (wsc *websocketConn) readPayload(b []byte) (int, error) {
	want := int(min(uint64(len(b)), wsc.left))
	n := 0
	for n < want {
		m, err := wsc.reader.Read(b[n:want])
		if m > 0 {
			if wsc.mask != 0 {
				wsc.mask = N.MaskWebSocket(wsc.mask, b[n:n+m])
			}
			wsc.left -= uint64(m)
			n += m
		}
		if err != nil {
			return n, unexpectedEOF(err)
		}
	}
	return n, nil
}

// unexpectedEOF is for a connection that ended without a close frame.
func unexpectedEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// nextFrame reads the header of the next data frame, it answers the control frames before it.
func (wsc *websocketConn) nextFrame() error {
	for {
		h, err := wsc.reader.Peek(2)
		if err != nil {
			if len(h) == 0 && errors.Is(err, io.EOF) {
				return io.EOF
			}
			return unexpectedEOF(err)
		}
		n, size, masked := 2, uint64(h[1]&^maskBit), h[1]&maskBit != 0
		switch size {
		case 126:
			n = 4
		case 127:
			n = 10
		}
		if masked {
			n += 4
		}
		if h, err = wsc.reader.Peek(n); err != nil {
			return unexpectedEOF(err)
		}
		switch size {
		case 126:
			size = uint64(binary.BigEndian.Uint16(h[2:]))
		case 127:
			size = binary.BigEndian.Uint64(h[2:])
		}
		var mask uint32
		if masked {
			mask = binary.LittleEndian.Uint32(h[n-4:])
		}
		first := h[0]
		op := first & 0xf

		switch op {
		case opText, opBinary, opContinuation:
			wsc.mask = mask
			wsc.left = size
			_, _ = wsc.reader.Discard(n)
			return nil
		case opPing, opPong, opClose:
		default:
			return errors.New("websocket: unknown opcode")
		}
		if size > 125 {
			return errors.New("websocket: control frame too long")
		}
		// Peek the whole control frame so a read timeout can't leave it half consumed.
		if h, err = wsc.reader.Peek(n + int(size)); err != nil {
			return unexpectedEOF(err)
		}
		payload := make([]byte, size)
		copy(payload, h[n:])
		if mask != 0 {
			N.MaskWebSocket(mask, payload)
		}
		_, _ = wsc.reader.Discard(n + int(size))

		switch op {
		case opPing:
			wsc.answer(opPong, payload)
		case opPong:
		case opClose:
			if len(payload) == 0 {
				_ = wsc.writeFrame(opClose, nil)
				return wsutil.ClosedError{Code: ws.StatusNoStatusRcvd}
			}
			code, reason := ws.ParseCloseFrameData(payload)
			if err := ws.CheckCloseFrameData(code, reason); err != nil {
				_ = wsc.writeFrame(opClose, ws.NewCloseFrameBody(ws.StatusProtocolError, err.Error()))
				return err
			}
			_ = wsc.writeFrame(opClose, payload[:2])
			return wsutil.ClosedError{Code: code, Reason: reason}
		}
	}
}

// answer doesn't block the reading: a write may wait until the peer reads, and the peer until we do.
// Only one is on its way, it's fine to skip a pong.
func (wsc *websocketConn) answer(op byte, payload []byte) {
	if wsc.answering.CompareAndSwap(false, true) {
		go func() {
			_ = wsc.writeFrame(op, payload)
			wsc.answering.Store(false)
		}()
	}
}

// frameSize is the largest payload of one data message: a client keeps its
// upstream frames within one TLS record (header included), a server may send
// up to 64 KiB.
func (wsc *websocketConn) frameSize() int {
	if wsc.client {
		return clientFrameSize
	}
	return serverFrameSize
}

// chunkLimit is the largest write to the underlying connection: one TLS record
// for a TLS connection, otherwise the size of the write scratch buffer.
func (wsc *websocketConn) chunkLimit() int {
	if wsc.maxFrame == 0 {
		return writeBufferSize
	}
	return wsc.maxFrame
}

func headerLen(size int, client bool) int {
	n := 2
	switch {
	case size < 126:
	case size < 1<<16:
		n = 4
	default:
		n = 10
	}
	if client {
		n += 4
	}
	return n
}

// putHeader writes a frame header into b and returns its length and mask key.
func putHeader(b []byte, op byte, size int, client bool) (int, uint32) {
	b[0] = finBit | op
	n := 2
	switch {
	case size < 126:
		b[1] = byte(size)
	case size < 1<<16:
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:], uint16(size))
		n = 4
	default:
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:], uint64(size))
		n = 10
	}
	if !client {
		return n, 0
	}
	b[1] |= maskBit
	mask := randv2.Uint32()
	binary.LittleEndian.PutUint32(b[n:], mask)
	return n + 4, mask
}

// Write implements io.Writer.
// Write sends b in binary messages of at most the connection's frame size.
// It does not modify b.
func (wsc *websocketConn) Write(b []byte) (int, error) {
	if len(b) == 0 {
		if err := wsc.writeFrame(opBinary, nil); err != nil {
			return 0, err
		}
		return 0, nil
	}
	limit := wsc.frameSize()
	for off := 0; off < len(b); {
		n := min(len(b)-off, limit)
		if err := wsc.writeFrame(opBinary, b[off:off+n]); err != nil {
			return 0, err
		}
		off += n
	}
	return len(b), nil
}

// WriteBuffer implements N.ExtendedWriter.WriteBuffer().
// It sends buffer in binary messages of at most the connection's frame size
// and takes ownership of buffer.
func (wsc *websocketConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()

	data := buffer.Bytes()
	dataLen := len(data)
	if dataLen == 0 {
		return wsc.writeFrame(opBinary, nil)
	}
	limit := wsc.frameSize()

	// Send the first frame straight from the buffer when its header fits into
	// the reserved front headroom, so the common case doesn't copy the payload.
	chunk := min(dataLen, limit)
	hlen := headerLen(chunk, wsc.client)
	if buffer.Start() >= hlen {
		header := buffer.ExtendHeader(hlen)
		_, mask := putHeader(header, opBinary, chunk, wsc.client)
		if mask != 0 {
			N.MaskWebSocket(mask, data[:chunk])
		}
		if err := wsc.writePrebuiltFrame(buffer.Bytes()[:hlen+chunk], false); err != nil {
			return err
		}
		data = data[chunk:]
	}
	for len(data) > 0 {
		n := min(len(data), limit)
		if err := wsc.writeFrame(opBinary, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (wsc *websocketConn) FrontHeadroom() int {
	return 14
}

func (wsc *websocketConn) Upstream() any {
	return wsc.Conn
}

// writeFrame writes payload as a single frame of op.
func (wsc *websocketConn) writeFrame(op byte, payload []byte) error {
	b := pool.Get(writeBufferSize)
	defer func() { _ = pool.Put(b) }()

	size := len(payload)
	n, mask := putHeader(b, op, size, wsc.client)

	limit := wsc.chunkLimit()
	total := n + size
	chunks := (total + limit - 1) / limit
	base, extra := total/chunks, total%chunks

	wsc.writing.Lock()
	defer wsc.writing.Unlock()
	if wsc.closed {
		return io.ErrClosedPipe
	}
	wsc.closed = true // until all of it is written, nothing can follow a part of a frame

	sent := 0
	for i := 0; i < chunks; i++ {
		chunk := base
		if i < extra {
			chunk++
		}
		payloadLen := chunk - n
		if payloadLen > 0 {
			if payloadLen > size-sent {
				payloadLen = size - sent
			}
			copy(b[n:n+payloadLen], payload[sent:sent+payloadLen])
			if mask != 0 {
				mask = N.MaskWebSocket(mask, b[n:n+payloadLen])
			}
			sent += payloadLen
			chunk = n + payloadLen
		} else if n > 0 {
			chunk = n
		}
		if _, err := wsc.Conn.Write(b[:chunk]); err != nil {
			return err
		}
		n = 0
	}
	wsc.closed = op == opClose
	return nil
}

// writePrebuiltFrame writes a complete frame (header and payload) as one unit,
// splitting it into equally sized writes aligned to the transport.
func (wsc *websocketConn) writePrebuiltFrame(frame []byte, isClose bool) error {
	wsc.writing.Lock()
	defer wsc.writing.Unlock()
	if wsc.closed {
		return io.ErrClosedPipe
	}
	wsc.closed = true

	limit := wsc.chunkLimit()
	total := len(frame)
	chunks := (total + limit - 1) / limit
	base, extra := total/chunks, total%chunks
	off := 0
	for i := 0; i < chunks; i++ {
		chunk := base
		if i < extra {
			chunk++
		}
		if _, err := wsc.Conn.Write(frame[off : off+chunk]); err != nil {
			return err
		}
		off += chunk
	}
	wsc.closed = isClose
	return nil
}

// Close sends a close frame without a reason, like the old implementation did.
func (wsc *websocketConn) Close() error {
	_ = wsc.Conn.SetWriteDeadline(time.Now().Add(time.Second * 5))
	_ = wsc.writeFrame(opClose, []byte{0x03, 0xe8})
	_ = wsc.Conn.Close()
	return nil
}
