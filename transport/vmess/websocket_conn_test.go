package vmess

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/metacubex/http"
)

type rawFrameInfo struct {
	op      byte
	fin     bool
	masked  bool
	payload []byte
}

func readRawFrame(t *testing.T, r *bufio.Reader) rawFrameInfo {
	t.Helper()
	h, err := r.Peek(2)
	if err != nil {
		t.Fatalf("peek frame header: %v", err)
	}
	f := rawFrameInfo{
		op:     h[0] & 0xf,
		fin:    h[0]&finBit != 0,
		masked: h[1]&maskBit != 0,
	}
	n := 2
	size := uint64(h[1] &^ maskBit)
	switch size {
	case 126:
		n = 4
	case 127:
		n = 10
	}
	if f.masked {
		n += 4
	}
	if h, err = r.Peek(n); err != nil {
		t.Fatalf("peek frame header: %v", err)
	}
	switch size {
	case 126:
		size = uint64(binary.BigEndian.Uint16(h[2:]))
	case 127:
		size = binary.BigEndian.Uint64(h[2:])
	}
	var mask uint32
	if f.masked {
		mask = binary.LittleEndian.Uint32(h[n-4:])
	}
	if _, err := r.Discard(n); err != nil {
		t.Fatalf("discard frame header: %v", err)
	}
	f.payload = make([]byte, size)
	if _, err := io.ReadFull(r, f.payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	if mask != 0 {
		N.MaskWebSocket(mask, f.payload)
	}
	return f
}

func rawFrame(op byte, payload []byte, masked bool) []byte {
	var hdr [14]byte
	n, mask := putHeader(hdr[:], op, len(payload), masked)
	frame := make([]byte, 0, n+len(payload))
	frame = append(frame, hdr[:n]...)
	body := make([]byte, len(payload))
	copy(body, payload)
	if masked && mask != 0 {
		N.MaskWebSocket(mask, body)
	}
	return append(frame, body...)
}

func makePayload(size int) []byte {
	p := make([]byte, size)
	for i := range p {
		p[i] = byte(i*31 + 7)
	}
	return p
}

func checkFrames(t *testing.T, frames []rawFrameInfo, payload []byte, masked bool, maxPayload int, direction string) {
	t.Helper()
	if len(frames) == 0 {
		t.Fatalf("%s: no frames", direction)
	}
	got := make([]byte, 0, len(payload))
	maxSeen := 0
	for i, f := range frames {
		if f.op != opBinary || !f.fin {
			t.Fatalf("%s: frame %d has op=%d fin=%v", direction, i, f.op, f.fin)
		}
		if f.masked != masked {
			t.Fatalf("%s: frame %d masked=%v, want %v", direction, i, f.masked, masked)
		}
		if len(f.payload) > maxPayload {
			t.Fatalf("%s: frame %d payload %d exceeds %d", direction, i, len(f.payload), maxPayload)
		}
		if len(f.payload) > maxSeen {
			maxSeen = len(f.payload)
		}
		got = append(got, f.payload...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("%s: payload mismatch: got %d bytes, want %d", direction, len(got), len(payload))
	}
	if maxSeen != maxPayload {
		t.Fatalf("%s: largest frame payload %d, want %d", direction, maxSeen, maxPayload)
	}
}

func TestWebsocketConnFrameSizes(t *testing.T) {
	payload := makePayload(100<<10 + 123)

	t.Run("client Write", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
		errc := make(chan error, 1)
		go func() {
			_, err := client.Write(payload)
			errc <- err
		}()

		br := bufio.NewReaderSize(serverSide, 64<<10)
		var frames []rawFrameInfo
		total := 0
		for total < len(payload) {
			f := readRawFrame(t, br)
			frames = append(frames, f)
			total += len(f.payload)
		}
		if err := <-errc; err != nil {
			t.Fatalf("client Write: %v", err)
		}
		checkFrames(t, frames, payload, true, clientFrameSize, "client Write")
		if len(frames) != 7 {
			t.Fatalf("client Write: %d frames, want 7", len(frames))
		}
	})

	t.Run("client WriteBuffer", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
		errc := make(chan error, 1)
		go func() {
			b := buf.NewSize(len(payload) + 14)
			b.Resize(14, 0)
			_, _ = b.Write(payload)
			errc <- client.WriteBuffer(b)
		}()

		br := bufio.NewReaderSize(serverSide, 64<<10)
		var frames []rawFrameInfo
		total := 0
		for total < len(payload) {
			f := readRawFrame(t, br)
			frames = append(frames, f)
			total += len(f.payload)
		}
		if err := <-errc; err != nil {
			t.Fatalf("client WriteBuffer: %v", err)
		}
		checkFrames(t, frames, payload, true, clientFrameSize, "client WriteBuffer")
		if len(frames) != 7 {
			t.Fatalf("client WriteBuffer: %d frames, want 7", len(frames))
		}
	})

	t.Run("server Write", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		server := newWebsocketConn(serverSide, bufio.NewReaderSize(serverSide, readBufferSize), false)
		serverPayload := makePayload(200 << 10)
		errc := make(chan error, 1)
		go func() {
			_, err := server.Write(serverPayload)
			errc <- err
		}()

		br := bufio.NewReaderSize(clientSide, 64<<10)
		var frames []rawFrameInfo
		total := 0
		for total < len(serverPayload) {
			f := readRawFrame(t, br)
			frames = append(frames, f)
			total += len(f.payload)
		}
		if err := <-errc; err != nil {
			t.Fatalf("server Write: %v", err)
		}
		checkFrames(t, frames, serverPayload, false, serverFrameSize, "server Write")
		if len(frames) != 4 {
			t.Fatalf("server Write: %d frames, want 4", len(frames))
		}
	})

	t.Run("server WriteBuffer", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		server := newWebsocketConn(serverSide, bufio.NewReaderSize(serverSide, readBufferSize), false)
		serverPayload := makePayload(32 << 10)
		errc := make(chan error, 1)
		go func() {
			b := buf.NewSize(len(serverPayload) + 14)
			b.Resize(14, 0)
			_, _ = b.Write(serverPayload)
			errc <- server.WriteBuffer(b)
		}()

		br := bufio.NewReaderSize(clientSide, 64<<10)
		f := readRawFrame(t, br)
		if err := <-errc; err != nil {
			t.Fatalf("server WriteBuffer: %v", err)
		}
		checkFrames(t, []rawFrameInfo{f}, serverPayload, false, 32<<10, "server WriteBuffer")
	})
}

func TestWebsocketConnRoundTrip(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
	server := newWebsocketConn(serverSide, bufio.NewReaderSize(serverSide, readBufferSize), false)

	sizes := []int{1, 125, 126, 127, 512, 4096, 16383, 16384, 16385, 65535, 65536, 65537, 100000}
	var expected []byte
	payloads := make([][]byte, len(sizes))
	for i, size := range sizes {
		p := makePayload(size)
		payloads[i] = p
		expected = append(expected, p...)
	}

	writeErrc := make(chan error, 1)
	go func() {
		for i, p := range payloads {
			if i%2 == 0 {
				if _, err := client.Write(p); err != nil {
					writeErrc <- err
					return
				}
				continue
			}
			b := buf.NewSize(len(p) + 14)
			b.Resize(14, 0)
			_, _ = b.Write(p)
			if err := client.WriteBuffer(b); err != nil {
				writeErrc <- err
				return
			}
		}
		writeErrc <- nil
	}()

	got := make([]byte, 0, len(expected))
	round := 0
	for len(got) < len(expected) {
		round++
		if round%2 == 0 {
			b := buf.NewSize(32 << 10)
			b.Resize(14, 0)
			if err := server.ReadBuffer(b); err != nil {
				t.Fatalf("server ReadBuffer: %v", err)
			}
			got = append(got, b.Bytes()...)
			b.Release()
			continue
		}
		tmp := make([]byte, 700)
		n, err := server.Read(tmp)
		if err != nil {
			t.Fatalf("server Read: %v", err)
		}
		got = append(got, tmp[:n]...)
	}
	if err := <-writeErrc; err != nil {
		t.Fatalf("client write: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("client->server payload mismatch: got %d bytes, want %d", len(got), len(expected))
	}

	// server -> client, server frames may be up to 64 KiB
	serverSizes := []int{100, 16384, 70000, 131072}
	expected = expected[:0]
	serverPayloads := make([][]byte, len(serverSizes))
	for i, size := range serverSizes {
		p := makePayload(size)
		serverPayloads[i] = p
		expected = append(expected, p...)
	}
	go func() {
		for i, p := range serverPayloads {
			if i%2 == 0 {
				if _, err := server.Write(p); err != nil {
					writeErrc <- err
					return
				}
				continue
			}
			b := buf.NewSize(len(p) + 14)
			b.Resize(14, 0)
			_, _ = b.Write(p)
			if err := server.WriteBuffer(b); err != nil {
				writeErrc <- err
				return
			}
		}
		writeErrc <- nil
	}()

	got = got[:0]
	round = 0
	for len(got) < len(expected) {
		round++
		if round%2 == 0 {
			b := buf.NewSize(32 << 10)
			b.Resize(14, 0)
			if err := client.ReadBuffer(b); err != nil {
				t.Fatalf("client ReadBuffer: %v", err)
			}
			got = append(got, b.Bytes()...)
			b.Release()
			continue
		}
		tmp := make([]byte, 700)
		n, err := client.Read(tmp)
		if err != nil {
			t.Fatalf("client Read: %v", err)
		}
		got = append(got, tmp[:n]...)
	}
	if err := <-writeErrc; err != nil {
		t.Fatalf("server write: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("server->client payload mismatch: got %d bytes, want %d", len(got), len(expected))
	}
}

func TestWebsocketConnPing(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
		br := bufio.NewReaderSize(serverSide, 64<<10)

		raw := append(rawFrame(opPing, []byte("ping!"), false), rawFrame(opBinary, []byte("data"), false)...)
		writeErrc := make(chan error, 1)
		go func() {
			_, err := serverSide.Write(raw)
			writeErrc <- err
		}()

		data := make([]byte, 4)
		if _, err := io.ReadFull(client, data); err != nil {
			t.Fatalf("client Read: %v", err)
		}
		if string(data) != "data" {
			t.Fatalf("client Read: got %q", data)
		}
		pong := readRawFrame(t, br)
		if pong.op != opPong || !pong.masked || !pong.fin || string(pong.payload) != "ping!" {
			t.Fatalf("pong frame: op=%d masked=%v fin=%v payload=%q", pong.op, pong.masked, pong.fin, pong.payload)
		}
		if err := <-writeErrc; err != nil {
			t.Fatalf("raw write: %v", err)
		}
	})

	t.Run("server", func(t *testing.T) {
		clientSide, serverSide := net.Pipe()
		defer clientSide.Close()
		defer serverSide.Close()

		server := newWebsocketConn(serverSide, bufio.NewReaderSize(serverSide, readBufferSize), false)
		br := bufio.NewReaderSize(clientSide, 64<<10)

		raw := append(rawFrame(opPing, []byte("ping!"), true), rawFrame(opBinary, []byte("data"), true)...)
		writeErrc := make(chan error, 1)
		go func() {
			_, err := clientSide.Write(raw)
			writeErrc <- err
		}()

		data := make([]byte, 4)
		if _, err := io.ReadFull(server, data); err != nil {
			t.Fatalf("server Read: %v", err)
		}
		if string(data) != "data" {
			t.Fatalf("server Read: got %q", data)
		}
		pong := readRawFrame(t, br)
		if pong.op != opPong || pong.masked || !pong.fin || string(pong.payload) != "ping!" {
			t.Fatalf("pong frame: op=%d masked=%v fin=%v payload=%q", pong.op, pong.masked, pong.fin, pong.payload)
		}
		if err := <-writeErrc; err != nil {
			t.Fatalf("raw write: %v", err)
		}
	})
}

func TestWebsocketConnCloseFrame(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	server := newWebsocketConn(serverSide, bufio.NewReaderSize(serverSide, readBufferSize), false)
	br := bufio.NewReaderSize(clientSide, 64<<10)

	go func() {
		_, _ = clientSide.Write(rawFrame(opClose, ws.NewCloseFrameBody(ws.StatusNormalClosure, "bye"), true))
	}()

	readErrc := make(chan error, 1)
	go func() {
		b := make([]byte, 16)
		_, err := server.Read(b)
		readErrc <- err
	}()
	reply := readRawFrame(t, br)
	if reply.op != opClose || reply.masked || !reply.fin {
		t.Fatalf("close reply: op=%d masked=%v fin=%v", reply.op, reply.masked, reply.fin)
	}
	if len(reply.payload) != 2 || binary.BigEndian.Uint16(reply.payload) != uint16(ws.StatusNormalClosure) {
		t.Fatalf("close reply payload: %v", reply.payload)
	}
	err := <-readErrc
	var closedErr wsutil.ClosedError
	if !errors.As(err, &closedErr) {
		t.Fatalf("expected wsutil.ClosedError, got %v", err)
	}
	if closedErr.Code != ws.StatusNormalClosure || closedErr.Reason != "bye" {
		t.Fatalf("closed error: code=%d reason=%q", closedErr.Code, closedErr.Reason)
	}
}

func TestWebsocketConnCloseSendsFrame(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
	br := bufio.NewReaderSize(serverSide, 64<<10)

	done := make(chan error, 1)
	go func() {
		done <- client.Close()
	}()
	f := readRawFrame(t, br)
	if f.op != opClose || !f.masked || !f.fin {
		t.Fatalf("close frame: op=%d masked=%v fin=%v", f.op, f.masked, f.fin)
	}
	if len(f.payload) != 2 || binary.BigEndian.Uint16(f.payload) != 1000 {
		t.Fatalf("close frame payload: %v", f.payload)
	}
	if err := <-done; err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestWebsocketConnReadDeadline(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	defer serverSide.Close()

	client := newWebsocketConn(clientSide, bufio.NewReaderSize(clientSide, readBufferSize), true)
	b := make([]byte, 8)
	if err := client.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	if _, err := client.Read(b); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}
	if err := client.SetReadDeadline(time.Time{}); err != nil {
		t.Fatalf("clear read deadline: %v", err)
	}
	go func() {
		_, _ = serverSide.Write(rawFrame(opBinary, []byte("ok"), false))
	}()
	n, err := client.Read(b)
	if err != nil || string(b[:n]) != "ok" {
		t.Fatalf("Read after deadline: n=%d err=%v data=%q", n, err, b[:n])
	}
}

func TestWebsocketUpgradeEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	connCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := StreamUpgradedWebsocketConn(w, r)
		if err != nil {
			errCh <- err
			return
		}
		connCh <- conn
	})
	srv := &http.Server{Handler: mux, Protocols: new(http.Protocols)}
	srv.Protocols.SetHTTP1(true)
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	clientConn, err := streamWebsocketConn(context.Background(), raw, &WebsocketConfig{
		Host:    "example.com",
		Port:    port,
		Path:    "/ws",
		Headers: http.Header{},
	}, nil)
	if err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-connCh:
	case err := <-errCh:
		t.Fatalf("server upgrade: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for server upgrade")
	}
	defer serverConn.Close()

	wsServer, ok := serverConn.(*websocketConn)
	if !ok {
		t.Fatalf("server conn type %T", serverConn)
	}
	if _, ok := clientConn.(*websocketConn); !ok {
		t.Fatalf("client conn type %T", clientConn)
	}

	up := makePayload(40 << 10)
	writeErrc := make(chan error, 1)
	go func() {
		_, err := clientConn.Write(up)
		writeErrc <- err
	}()
	b := buf.NewSize(32 << 10)
	b.Resize(14, 0)
	var got []byte
	for len(got) < len(up) {
		if err := wsServer.ReadBuffer(b); err != nil {
			t.Fatalf("server ReadBuffer: %v", err)
		}
		got = append(got, b.Bytes()...)
		b.Resize(14, 0)
	}
	if err := <-writeErrc; err != nil {
		t.Fatalf("client Write: %v", err)
	}
	if !bytes.Equal(got, up) {
		t.Fatalf("client->server payload mismatch: got %d bytes, want %d", len(got), len(up))
	}

	down := makePayload(100 << 10)
	go func() {
		b := buf.NewSize(len(down) + 14)
		b.Resize(14, 0)
		_, _ = b.Write(down)
		writeErrc <- wsServer.WriteBuffer(b)
	}()
	got = got[:0]
	tmp := make([]byte, 32<<10)
	for len(got) < len(down) {
		n, err := clientConn.Read(tmp)
		if err != nil {
			t.Fatalf("client Read: %v", err)
		}
		got = append(got, tmp[:n]...)
	}
	if err := <-writeErrc; err != nil {
		t.Fatalf("server WriteBuffer: %v", err)
	}
	if !bytes.Equal(got, down) {
		t.Fatalf("server->client payload mismatch: got %d bytes, want %d", len(got), len(down))
	}
}

type recordingConn struct {
	discardConn
	writes []int
}

func (c *recordingConn) Write(b []byte) (int, error) {
	c.writes = append(c.writes, len(b))
	return len(b), nil
}

func TestWebsocketConnClientFrameFitsTLSRecord(t *testing.T) {
	rec := &recordingConn{}
	client := newWebsocketConn(rec, nil, true)
	client.maxFrame = tlsRecordSize
	if _, err := client.Write(makePayload(3 * clientFrameSize)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if len(rec.writes) != 3 {
		t.Fatalf("got %d writes, want 3", len(rec.writes))
	}
	for i, n := range rec.writes {
		if n != tlsRecordSize {
			t.Fatalf("write %d is %d bytes, want one full TLS record (%d bytes)", i, n, tlsRecordSize)
		}
	}
}

type testAddr string

func (a testAddr) Network() string { return "test" }
func (a testAddr) String() string  { return string(a) }

type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return testAddr("local") }
func (discardConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

type streamConn struct {
	data []byte
	pos  int
}

func (c *streamConn) Read(p []byte) (int, error) {
	n := copy(p, c.data[c.pos:])
	c.pos += n
	if c.pos >= len(c.data) {
		c.pos = 0
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}
func (c *streamConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *streamConn) Close() error                     { return nil }
func (c *streamConn) LocalAddr() net.Addr              { return testAddr("local") }
func (c *streamConn) RemoteAddr() net.Addr             { return testAddr("remote") }
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkWebsocketConnWriteBuffer(b *testing.B) {
	for _, tc := range []struct {
		name   string
		client bool
	}{{"client", true}, {"server", false}} {
		b.Run(tc.name, func(b *testing.B) {
			conn := newWebsocketConn(discardConn{}, nil, tc.client)
			conn.maxFrame = tlsRecordSize
			data := makePayload(32<<10 - 14)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				buffer := buf.NewSize(len(data) + 14)
				buffer.Resize(14, 0)
				_, _ = buffer.Write(data)
				if err := conn.WriteBuffer(buffer); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWebsocketConnWrite(b *testing.B) {
	for _, tc := range []struct {
		name   string
		client bool
	}{{"client", true}, {"server", false}} {
		b.Run(tc.name, func(b *testing.B) {
			conn := newWebsocketConn(discardConn{}, nil, tc.client)
			conn.maxFrame = tlsRecordSize
			data := makePayload(16 << 10)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := conn.Write(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWebsocketConnReadBuffer(b *testing.B) {
	payload := makePayload(16 << 10)
	frame := rawFrame(opBinary, payload, false)
	stream := bytes.Repeat(frame, 64)
	conn := newWebsocketConn(&streamConn{data: stream}, nil, true)
	conn.maxFrame = tlsRecordSize
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buffer := buf.NewSize(len(payload) + 14)
		buffer.Resize(14, 0)
		if err := conn.ReadBuffer(buffer); err != nil {
			b.Fatal(err)
		}
		if !bytes.Equal(buffer.Bytes(), payload) {
			b.Fatal("payload mismatch")
		}
		buffer.Release()
	}
}
