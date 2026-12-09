package dialer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	stdnet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pipeDialer hands out net.Pipe connections so a test can decide exactly when
// a parked connection dies.
type pipeDialer struct {
	dials atomic.Int64

	mu      sync.Mutex
	clients []stdnet.Conn
	peers   []stdnet.Conn
}

func (d *pipeDialer) dial(context.Context) (stdnet.Conn, error) {
	d.dials.Add(1)
	client, peer := stdnet.Pipe()
	d.mu.Lock()
	d.clients = append(d.clients, client)
	d.peers = append(d.peers, peer)
	d.mu.Unlock()
	return client, nil
}

func (d *pipeDialer) known(conn stdnet.Conn) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.clients {
		if c == conn {
			return true
		}
	}
	return false
}

func (d *pipeDialer) closePeers() {
	d.mu.Lock()
	peers := d.peers
	d.peers = nil
	d.mu.Unlock()
	for _, p := range peers {
		p.Close()
	}
}

func (d *pipeDialer) closeAll() {
	d.mu.Lock()
	all := append([]stdnet.Conn{}, d.clients...)
	all = append(all, d.peers...)
	d.clients = nil
	d.peers = nil
	d.mu.Unlock()
	for _, c := range all {
		c.Close()
	}
}

func newTestTCPPool() *tcpConnPool {
	return newTCPConnPool(tcpPoolConfig{
		size:        5,
		ttl:         time.Minute,
		maxKeys:     8,
		workers:     2,
		dialTimeout: time.Second,
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPPoolPrewarmsAndReuses(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}

	conn, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("first acquire returned no connection")
	}
	if got := d.dials.Load(); got != 1 {
		t.Fatalf("first acquire dialed %d times, want 1", got)
	}

	// The pool must top itself up to 5 parked connections without being asked.
	waitFor(t, "5 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 5
	})
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits after first acquire = %d, want 0", got)
	}

	// The second request is served from the pool without a synchronous dial.
	second, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits after second acquire = %d, want 1", got)
	}
	if got := p.counters.dials.Load(); got != 1 {
		t.Fatalf("synchronous dials after second acquire = %d, want 1", got)
	}
	if !d.known(second) {
		t.Fatal("second acquire returned a connection that was not pre-dialed")
	}

	// The connection taken from the pool is replenished in the background.
	waitFor(t, "refill after a hit", func() bool {
		return p.counters.refills.Load() >= 6
	})
}

func TestTCPPoolSkipsDeadConnections(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}
	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "5 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 5
	})

	// The peer closes every parked connection: they must never be handed out.
	d.closePeers()
	time.Sleep(50 * time.Millisecond)

	conn, err := p.acquire(context.Background(), key, d.dial, nil)
	if err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("acquire returned no connection")
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits = %d, want 0: a closed connection was reused", got)
	}
	if got := p.counters.dials.Load(); got != 2 {
		t.Fatalf("synchronous dials = %d, want 2", got)
	}
	if got := p.counters.expired.Load(); got < 5 {
		t.Fatalf("expired = %d, want at least 5 closed connections to be dropped", got)
	}
}

func TestTCPPoolDropsExpiredConnections(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        3,
		ttl:         30 * time.Millisecond,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}
	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "3 pre-dialed connections", func() bool {
		return p.counters.refills.Load() >= 3
	})

	time.Sleep(80 * time.Millisecond)

	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("hits = %d, want 0: an expired connection was reused", got)
	}
	if got := p.counters.dials.Load(); got != 2 {
		t.Fatalf("synchronous dials = %d, want 2", got)
	}
}

func TestTCPPoolDisabled(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        0,
		ttl:         time.Minute,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}
	for i := 0; i < 3; i++ {
		if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := d.dials.Load(); got != 3 {
		t.Fatalf("dials = %d, want 3 with the pool disabled", got)
	}
	if got := p.counters.refills.Load(); got != 0 {
		t.Fatalf("refills = %d, want 0 with the pool disabled", got)
	}
}

func TestTCPPoolConcurrentAcquire(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				conn, err := p.acquire(context.Background(), key, d.dial, nil)
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
			}
		}()
	}
	wg.Wait()

	if got := p.counters.hits.Load() + p.counters.misses.Load(); got != 16*8 {
		t.Fatalf("served %d requests, want %d", got, 16*8)
	}
}

func TestTCPPoolKeyIncludesDialOptions(t *testing.T) {
	base := optionKey(option{})
	if base == optionKey(option{interfaceName: "eth0"}) {
		t.Fatal("interface is not part of the pool key")
	}
	if base == optionKey(option{routingMark: 1}) {
		t.Fatal("routing mark is not part of the pool key")
	}
	if base == optionKey(option{tfo: true}) {
		t.Fatal("tfo is not part of the pool key")
	}
	if base == optionKey(option{mpTcp: true}) {
		t.Fatal("mptcp is not part of the pool key")
	}
	if base == optionKey(option{network: 4}) {
		t.Fatal("ip version is not part of the pool key")
	}
	if base != optionKey(option{}) {
		t.Fatal("identical dial options produced different pool keys")
	}
}

// TestTCPPoolLiveListener exercises the pool against a real TCP listener: the
// parked connections must be genuine sockets that a request can write through,
// and a hit must not open a new socket.
func TestTCPPoolLiveListener(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var accepted atomic.Int64
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func(c stdnet.Conn) {
				io.Copy(c, c)
				c.Close()
			}(c)
		}
	}()

	addr := listener.Addr().String()
	dialFn := func(ctx context.Context) (stdnet.Conn, error) {
		var d stdnet.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	p := newTestTCPPool()
	defer p.shutdown()

	key := tcpPoolKey{network: "tcp", address: addr}

	conn, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	echo := func(c stdnet.Conn, want string) {
		t.Helper()
		if _, err := c.Write([]byte(want)); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, len(want))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(buf) != want {
			t.Fatalf("echo = %q, want %q", buf, want)
		}
	}
	echo(conn, "ping")
	conn.Close()

	waitFor(t, "5 parked sockets", func() bool {
		return p.counters.refills.Load() >= 5
	})
	acceptedBefore := accepted.Load()

	reused, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	if got := accepted.Load(); got != acceptedBefore {
		t.Fatalf("reuse opened a new socket: accepted %d -> %d", acceptedBefore, got)
	}
	echo(reused, "pong")
	reused.Close()

	waitFor(t, "refill after a live hit", func() bool {
		return p.counters.refills.Load() >= 6
	})
}

// taggedConn marks a connection the warm handshake has already been applied to.
type taggedConn struct{ stdnet.Conn }

func TestTCPPoolWarmsPreDialedConnections(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	var warmed atomic.Int64
	warm := &WarmHandshake{key: "tls", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		warmed.Add(1)
		return &taggedConn{Conn: conn}, nil
	}}
	key := tcpPoolKey{network: "tcp", address: "example.com:443", warm: "tls"}

	conn, err := p.acquire(context.Background(), key, d.dial, warm)
	if err != nil {
		t.Fatal(err)
	}
	if !IsWarmConn(conn) {
		t.Fatalf("dialed connection was not marked warm: %T", conn)
	}
	if _, ok := UnwrapWarmConn(conn).(*taggedConn); !ok {
		t.Fatalf("dialed connection was not warmed: %T", UnwrapWarmConn(conn))
	}

	// The parked connections must be warmed as well, not only the one the
	// caller receives. One synchronous dial plus five pre-dials.
	waitFor(t, "6 warmed connections", func() bool {
		return warmed.Load() == 6
	})

	reused, err := p.acquire(context.Background(), key, d.dial, warm)
	if err != nil {
		t.Fatal(err)
	}
	if !IsWarmConn(reused) {
		t.Fatalf("reused connection was not marked warm: %T", reused)
	}
	if _, ok := UnwrapWarmConn(reused).(*taggedConn); !ok {
		t.Fatalf("reused connection was not warmed: %T", UnwrapWarmConn(reused))
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	reused.Close()

	// The hit triggers one more pre-dial, which must be warmed too.
	waitFor(t, "refill warmed after a hit", func() bool {
		return warmed.Load() == 7
	})
}

func TestTCPPoolWarmFailureDoesNotParkConnections(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	warm := &WarmHandshake{key: "tls", warm: func(context.Context, stdnet.Conn) (stdnet.Conn, error) {
		return nil, stdnet.ErrClosed
	}}
	key := tcpPoolKey{network: "tcp", address: "example.com:443", warm: "tls"}

	if _, err := p.acquire(context.Background(), key, d.dial, warm); err == nil {
		t.Fatal("acquire succeeded although the warm handshake failed")
	}
	entry := p.entry(key, d.dial, warm)
	if got := entry.idleCount(); got != 0 {
		t.Fatalf("a connection that failed its handshake was parked: idle = %d", got)
	}
}

func TestTCPPoolKeepsWarmKeysApart(t *testing.T) {
	p := newTestTCPPool()
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	warmA := &WarmHandshake{key: "a", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return conn, nil
	}}
	warmB := &WarmHandshake{key: "b", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return conn, nil
	}}
	keyA := tcpPoolKey{network: "tcp", address: "example.com:443", warm: "a"}
	keyB := tcpPoolKey{network: "tcp", address: "example.com:443", warm: "b"}

	if _, err := p.acquire(context.Background(), keyA, d.dial, warmA); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "5 parked connections", func() bool {
		return p.counters.refills.Load() >= 5
	})
	if _, err := p.acquire(context.Background(), keyB, d.dial, warmB); err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 0 {
		t.Fatalf("a connection warmed under another key was handed out: hits = %d", got)
	}
}

func TestTCPPoolSweepDropsIdleEntries(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        2,
		ttl:         20 * time.Millisecond,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	defer p.shutdown()
	d := &pipeDialer{}
	defer d.closeAll()

	key := tcpPoolKey{network: "tcp", address: "example.com:443"}
	if _, err := p.acquire(context.Background(), key, d.dial, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "parked connections", func() bool {
		return p.counters.refills.Load() >= 2
	})

	p.sweep(time.Now().Add(time.Minute))
	if stats := p.entry(key, d.dial, nil).idleCount(); stats != 0 {
		t.Fatalf("idle = %d after a sweep past the ttl, want 0", stats)
	}
}

func TestWarmHandshakeContext(t *testing.T) {
	warm := func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return conn, nil
	}
	ctx := WithWarmHandshake(context.Background(), "k", warm)
	if WarmHandshakeFromContext(ctx) == nil {
		t.Fatal("warm handshake was not attached to the context")
	}
	if WarmHandshakeFromContext(WithoutWarmHandshake(ctx)) != nil {
		t.Fatal("warm handshake was not removed from the context")
	}
	if WarmHandshakeFromContext(context.Background()) != nil {
		t.Fatal("background context reports a warm handshake")
	}
	if WithWarmHandshake(context.Background(), "k", nil) != context.Background() {
		t.Fatal("attaching a nil handshake must return the context unchanged")
	}
}

func TestTCPPoolDisabledStillAppliesWarmHandshake(t *testing.T) {
	p := newTCPConnPool(tcpPoolConfig{
		size:        0,
		ttl:         time.Minute,
		maxKeys:     4,
		workers:     1,
		dialTimeout: time.Second,
	})
	d := &pipeDialer{}
	defer d.closeAll()

	warm := &WarmHandshake{key: "tls", warm: func(_ context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		return &taggedConn{Conn: conn}, nil
	}}
	key := tcpPoolKey{network: "tcp", address: "example.com:443", warm: "tls"}

	conn, err := p.acquire(context.Background(), key, d.dial, warm)
	if err != nil {
		t.Fatal(err)
	}
	if !IsWarmConn(conn) {
		t.Fatalf("connection was not marked warm with the pool disabled: %T", conn)
	}
	if _, ok := UnwrapWarmConn(conn).(*taggedConn); !ok {
		t.Fatalf("connection was not warmed with the pool disabled: %T", UnwrapWarmConn(conn))
	}
}

// newLocalTLSListener starts a TLS echo server and returns it together with
// the number of completed TLS handshakes.
func newLocalTLSListener(t *testing.T) (stdnet.Listener, *atomic.Int64) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "warm-pool-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var handshakes atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c stdnet.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				handshakes.Add(1)
				io.Copy(tc, tc)
			}(c)
		}
	}()
	return ln, &handshakes
}

func echoThrough(t *testing.T, c stdnet.Conn, want string) {
	t.Helper()
	if _, err := c.Write([]byte(want)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(want))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != want {
		t.Fatalf("echo = %q, want %q", buf, want)
	}
}

// TestDialTCPContextUsesWarmPool runs the real DialContext against a local TLS
// server: the first request dials and handshakes, the pool warms connections
// in the background, and the next request receives a connection whose TLS
// handshake already happened.
func TestDialTCPContextUsesWarmPool(t *testing.T) {
	ln, handshakes := newLocalTLSListener(t)
	defer ln.Close()

	pool := newTCPConnPool(tcpPoolConfig{
		size:        2,
		ttl:         time.Minute,
		maxKeys:     4,
		workers:     2,
		dialTimeout: 2 * time.Second,
	})
	old := tcpPool
	tcpPool = pool
	defer func() {
		pool.shutdown()
		tcpPool = old
	}()

	warmFn := func(ctx context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) // test certificate
		if err := c.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}
	ctx := WithWarmHandshake(context.Background(), "tls:test", warmFn)
	addr := ln.Addr().String()

	first, err := DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if !IsWarmConn(first) {
		t.Fatalf("dialed connection was not marked warm: %T", first)
	}
	if _, ok := UnwrapWarmConn(first).(*tls.Conn); !ok {
		t.Fatalf("dialed connection is not TLS: %T", UnwrapWarmConn(first))
	}
	echoThrough(t, first, "ping")
	first.Close()

	// One synchronous dial plus two pre-dials, all handshaken.
	waitFor(t, "2 pre-dialed connections", func() bool {
		return pool.counters.refills.Load() >= 2
	})
	waitFor(t, "3 TLS handshakes", func() bool {
		return handshakes.Load() >= 3
	})

	before := handshakes.Load()
	second, err := DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if got := pool.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1: the request was not served from the pool", got)
	}
	if !IsWarmConn(second) {
		t.Fatalf("reused connection was not marked warm: %T", second)
	}
	echoThrough(t, second, "pong")
	second.Close()

	// The hit triggers a refill whose handshake completes in the background.
	waitFor(t, "refill handshake after a hit", func() bool {
		return handshakes.Load() > before
	})
}

// TestDialTCPContextCustomNetDialerBypassesPool ensures connections produced
// by a custom net dialer are never parked or pre-dialed by the pool; the warm
// handshake contract still holds for the connection the caller receives.
func TestDialTCPContextCustomNetDialerBypassesPool(t *testing.T) {
	ln, _ := newLocalTLSListener(t)
	defer ln.Close()

	pool := newTCPConnPool(tcpPoolConfig{
		size:        2,
		ttl:         time.Minute,
		maxKeys:     4,
		workers:     2,
		dialTimeout: 2 * time.Second,
	})
	old := tcpPool
	tcpPool = pool
	defer func() {
		pool.shutdown()
		tcpPool = old
	}()

	var customDials atomic.Int64
	netDialer := NetDialerFunc(func(ctx context.Context, network, address string) (stdnet.Conn, error) {
		customDials.Add(1)
		var d stdnet.Dialer
		return d.DialContext(ctx, network, address)
	})

	warmFn := func(ctx context.Context, conn stdnet.Conn) (stdnet.Conn, error) {
		c := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) // test certificate
		if err := c.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return c, nil
	}
	ctx := WithWarmHandshake(context.Background(), "tls:custom", warmFn)

	conn, err := DialContext(ctx, "tcp", ln.Addr().String(), WithNetDialer(netDialer))
	if err != nil {
		t.Fatal(err)
	}
	if got := customDials.Load(); got != 1 {
		t.Fatalf("custom dialer calls = %d, want 1", got)
	}
	if !IsWarmConn(conn) {
		t.Fatalf("connection was not marked warm: %T", conn)
	}
	if _, ok := UnwrapWarmConn(conn).(*tls.Conn); !ok {
		t.Fatalf("connection is not TLS: %T", UnwrapWarmConn(conn))
	}
	echoThrough(t, conn, "ping")
	conn.Close()

	// Nothing may be parked or pre-dialed for a custom dialer.
	time.Sleep(100 * time.Millisecond)
	if got := pool.counters.refills.Load(); got != 0 {
		t.Fatalf("refills = %d, want 0: the pool pre-dialed through a custom dialer", got)
	}
	if got := pool.counters.hits.Load() + pool.counters.misses.Load(); got != 0 {
		t.Fatalf("served requests = %d, want 0: the custom dial went through the pool", got)
	}
	if got := pool.entryCount(); got != 0 {
		t.Fatalf("pool entries = %d, want 0", got)
	}
}

func (p *tcpConnPool) entryCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// TestTCPPoolConnectsLazyDialConns checks that a lazily dialed connection (TFO
// defers the dial to the first write) is established before it is parked, so
// the watchdog can inspect it and a hit hands out a usable socket. The
// connection the caller receives directly must stay lazy to keep early data.
func TestTCPPoolConnectsLazyDialConns(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c stdnet.Conn) {
				io.Copy(c, c)
				c.Close()
			}(c)
		}
	}()

	dialFn := func(ctx context.Context) (stdnet.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, time.Second)
		return &tfoConn{
			dialed: make(chan bool, 1),
			cancel: cancel,
			ctx:    dialCtx,
			dialFn: func(ctx context.Context, earlyData []byte) (stdnet.Conn, error) {
				var d stdnet.Dialer
				c, err := d.DialContext(ctx, "tcp", listener.Addr().String())
				if err != nil {
					return nil, err
				}
				if len(earlyData) > 0 {
					if _, err := c.Write(earlyData); err != nil {
						c.Close()
						return nil, err
					}
				}
				return c, nil
			},
		}, nil
	}

	p := newTestTCPPool()
	defer p.shutdown()
	key := tcpPoolKey{network: "tcp", address: listener.Addr().String()}

	conn, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tc, ok := conn.(*tfoConn); !ok || tc.Conn != nil {
		t.Fatalf("caller conn = %T, want a still lazy *tfoConn", conn)
	}
	echo := func(c stdnet.Conn, want string) {
		t.Helper()
		if _, err := c.Write([]byte(want)); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, len(want))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("read: %v", err)
		}
		if string(buf) != want {
			t.Fatalf("echo = %q, want %q", buf, want)
		}
	}
	echo(conn, "ping")
	conn.Close()

	waitFor(t, "5 parked connections", func() bool {
		return p.counters.refills.Load() >= 5
	})

	p.mu.Lock()
	entry := p.entries[key]
	p.mu.Unlock()
	if entry == nil {
		t.Fatal("pool entry missing")
	}
	entry.mu.Lock()
	idle := append([]*tcpPooledConn(nil), entry.idle...)
	entry.mu.Unlock()
	if len(idle) == 0 {
		t.Fatal("no parked connections")
	}
	for _, pc := range idle {
		tc, ok := pc.conn.(*tfoConn)
		if !ok {
			t.Fatalf("parked conn = %T, want *tfoConn", pc.conn)
		}
		if tc.Conn == nil {
			t.Fatal("a lazy connection was parked without being dialed")
		}
		if pc.tcp == nil {
			t.Fatal("parked connection has no keep-alive armed")
		}
	}

	reused, err := p.acquire(context.Background(), key, dialFn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.counters.hits.Load(); got != 1 {
		t.Fatalf("hits = %d, want 1", got)
	}
	echo(reused, "pong")
	reused.Close()
}

// TestUnderlyingTCPConnUnwrapsLayers checks that the keep-alive arming reaches
// the socket under the wrappers the pool can park.
func TestUnderlyingTCPConnUnwrapsLayers(t *testing.T) {
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	raw, err := stdnet.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	tcp, ok := raw.(*stdnet.TCPConn)
	if !ok {
		t.Fatalf("raw conn = %T, want *net.TCPConn", raw)
	}
	if got := underlyingTCPConn(raw); got != tcp {
		t.Fatalf("plain conn: got %v, want %v", got, tcp)
	}
	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // test certificate, no handshake needed
	if got := underlyingTCPConn(tlsConn); got != tcp {
		t.Fatalf("tls conn: got %v, want %v", got, tcp)
	}
	if got := underlyingTCPConn(&tfoConn{Conn: raw}); got != tcp {
		t.Fatalf("tfo conn: got %v, want %v", got, tcp)
	}

	lazy := &tfoConn{}
	if got := underlyingTCPConn(lazy); got != nil {
		t.Fatalf("lazy tfo conn: got %v, want nil", got)
	}
	pipeClient, pipePeer := stdnet.Pipe()
	defer pipeClient.Close()
	defer pipePeer.Close()
	if got := underlyingTCPConn(pipeClient); got != nil {
		t.Fatalf("pipe conn: got %v, want nil", got)
	}
}
