package dialer

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/log"
)

// Warm TCP connection pool
// ========================
//
// Every outbound TCP dial first asks this pool for an already established
// connection. A hit is handed out immediately, a miss dials as usual, and in
// both cases the pool tops itself back up in the background so that the next
// dial finds a ready connection instead of paying the TCP handshake again.
//
// A parked connection is watched by a small goroutine blocked on a one byte
// read: if the peer closes it (or sends unsolicited data) while it is idle,
// the connection is dropped and replaced instead of being handed to a dial.
//
// While a connection is parked, the pool also shortens the TCP keep-alive
// schedule on its socket: a peer that vanishes without a FIN/RST (NAT entry
// expiry, firewall blackhole) then makes the watchdog read fail within
// seconds, so the connection is dropped instead of being handed out. The
// regular schedule is restored when the connection is handed out.
//
// Lazy dials (TCP Fast Open defers the dial to the first write) are completed
// before a connection is parked: early data has no value once a connection is
// pooled, and the watchdog cannot inspect an unconnected socket.
//
// Tuning (environment variables):
//
//	MIHOMO_TCP_POOL_SIZE          idle connections kept per destination, default 5, 0 disables
//	MIHOMO_TCP_POOL_TTL           maximum idle age of a parked connection, default 20s
//	MIHOMO_TCP_POOL_MAX_KEYS      maximum number of destinations tracked, default 32
//	MIHOMO_TCP_POOL_WORKERS       background dialers used for refilling, default 4
//	MIHOMO_TCP_POOL_DIAL_TIMEOUT  timeout of a single background pre-dial, default 10s

const (
	tcpPoolSizeEnv        = "MIHOMO_TCP_POOL_SIZE"
	tcpPoolTTLEnv         = "MIHOMO_TCP_POOL_TTL"
	tcpPoolMaxKeysEnv     = "MIHOMO_TCP_POOL_MAX_KEYS"
	tcpPoolWorkersEnv     = "MIHOMO_TCP_POOL_WORKERS"
	tcpPoolDialTimeoutEnv = "MIHOMO_TCP_POOL_DIAL_TIMEOUT"

	defaultTCPPoolSize        = 5
	defaultTCPPoolTTL         = 20 * time.Second
	defaultTCPPoolMaxKeys     = 32
	defaultTCPPoolWorkers     = 4
	defaultTCPPoolDialTimeout = 10 * time.Second

	// tcpPoolTakeTimeout bounds how long a request waits for a parked
	// connection's watchdog to give up the connection. A watchdog that does
	// not react means the connection cannot be inspected safely, so it is
	// dropped rather than blocking the request.
	tcpPoolTakeTimeout = 250 * time.Millisecond

	// tcpPoolMinBackoff is the delay before retrying a failed pre-dial; it
	// doubles on every consecutive failure.
	tcpPoolMinBackoff = 200 * time.Millisecond
)

type tcpPoolConfig struct {
	size        int
	ttl         time.Duration
	maxKeys     int
	workers     int
	dialTimeout time.Duration
}

func loadTCPPoolConfig() tcpPoolConfig {
	cfg := tcpPoolConfig{
		size:        envInt(tcpPoolSizeEnv, defaultTCPPoolSize),
		ttl:         envDuration(tcpPoolTTLEnv, defaultTCPPoolTTL),
		maxKeys:     envInt(tcpPoolMaxKeysEnv, defaultTCPPoolMaxKeys),
		workers:     envInt(tcpPoolWorkersEnv, defaultTCPPoolWorkers),
		dialTimeout: envDuration(tcpPoolDialTimeoutEnv, defaultTCPPoolDialTimeout),
	}
	if cfg.size < 0 {
		cfg.size = 0
	}
	if cfg.ttl <= 0 {
		cfg.ttl = defaultTCPPoolTTL
	}
	if cfg.maxKeys < 1 {
		cfg.maxKeys = 1
	}
	if cfg.workers < 1 {
		cfg.workers = 1
	}
	if cfg.dialTimeout <= 0 {
		cfg.dialTimeout = defaultTCPPoolDialTimeout
	}
	// A pool keeps sockets open in the background, which would race with unit
	// tests that count dials or accepted connections. Tests that exercise the
	// pool build their own instance.
	if cfg.size > 0 && runningInTests() && strings.TrimSpace(os.Getenv(tcpPoolSizeEnv)) == "" {
		cfg.size = 0
	}
	return cfg
}

// runningInTests reports whether this process is a Go test binary.
func runningInTests() bool {
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.") || strings.HasPrefix(arg, "--test.") {
			return true
		}
	}
	return false
}

func envInt(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

func envDuration(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	if v, err := time.ParseDuration(raw); err == nil {
		return v
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		return time.Duration(secs) * time.Second
	}
	return def
}

// tcpPoolKey identifies the socket a connection belongs to. Connections are
// only ever shared inside one key: the network, the destination and every
// dial option that changes the socket (interface, routing mark, TFO, MPTCP,
// ...) all take part.
type tcpPoolKey struct {
	network string
	address string
	opt     string
}

// optionKey fingerprints the dial options that change the socket a connection
// belongs to, so that connections pre-dialed under different options are
// never handed out to each other.
func optionKey(opt option) string {
	iface := opt.interfaceName
	if iface == "" {
		iface = DefaultInterface.Load()
	}
	mark := opt.routingMark
	if mark == 0 {
		mark = int(DefaultRoutingMark.Load())
	}
	return fmt.Sprintf("%s|%t|%d|%d|%d|%t|%t|%p",
		iface, opt.fallbackBind, mark, opt.network, opt.prefer,
		opt.tfo, opt.mpTcp, opt.resolver)
}

// tcpPooledConn is an established but unused connection parked in the pool.
type tcpPooledConn struct {
	conn    net.Conn
	created time.Time

	// tcp is the socket under conn while the shortened keep-alive schedule is
	// armed on it; nil when the socket cannot be reached or keep-alive is
	// disabled. take() restores the regular schedule before handing the
	// connection out.
	tcp *net.TCPConn

	// verdict receives the watchdog result once it stopped reading: nil means
	// the connection is still open and silent, anything else means it must not
	// be handed out.
	verdict chan error
}

func newTCPPooledConn(conn net.Conn, now time.Time) *tcpPooledConn {
	pc := &tcpPooledConn{
		conn:    conn,
		created: now,
		tcp:     armParkedKeepAlive(conn),
		verdict: make(chan error, 1),
	}
	go pc.watch()
	return pc
}

// underlyingTCPConn returns the TCP socket under conn, unwrapping the layers
// the pool can park (the TFO lazy dialer). It returns nil when the socket is
// not reachable.
func underlyingTCPConn(conn net.Conn) *net.TCPConn {
	for i := 0; i < 4 && conn != nil; i++ {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c
		case *tfoConn:
			conn = c.Conn
		case interface{ NetConn() net.Conn }:
			conn = c.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// watch blocks on the connection so that a peer close (FIN/RST) or an
// unsolicited server greeting is noticed while the connection is idle.
func (pc *tcpPooledConn) watch() {
	var probe [1]byte
	n, err := pc.conn.Read(probe[:])
	switch {
	case n > 0:
		err = fmt.Errorf("unexpected data on idle connection")
	case err == nil:
		err = fmt.Errorf("connection closed")
	default:
		if te, ok := err.(interface{ Timeout() bool }); ok && te.Timeout() {
			// Interrupted by take(): the connection is still open and silent.
			err = nil
		}
	}
	pc.verdict <- err
}

// take stops the watchdog and reports whether the connection can be used.
func (pc *tcpPooledConn) take() bool {
	// Interrupt the blocked watchdog read. A verdict that was already
	// delivered is returned immediately, so the common case costs one poller
	// wakeup and no timer.
	_ = pc.conn.SetReadDeadline(time.Now())

	var err error
	select {
	case err = <-pc.verdict:
	case <-time.After(tcpPoolTakeTimeout):
		// The watchdog does not honour deadlines: the connection cannot be
		// inspected without risking a stolen first read, so drop it.
		pc.conn.Close()
		<-pc.verdict
		return false
	}
	_ = pc.conn.SetReadDeadline(time.Time{})

	if err != nil {
		pc.conn.Close()
		return false
	}
	restoreParkedKeepAlive(pc.tcp)
	return true
}

type tcpPoolPopResult int

const (
	tcpPoolEmpty tcpPoolPopResult = iota
	tcpPoolDead
	tcpPoolHit
)

type tcpPoolEntry struct {
	key  tcpPoolKey
	dial func(context.Context) (net.Conn, error)

	mu        sync.Mutex
	idle      []*tcpPooledConn
	refilling bool
	closed    bool

	failures    int       // consecutive pre-dial failures
	nextAttempt time.Time // earliest time for the next pre-dial

	lastUsed time.Time // guarded by tcpConnPool.mu
}

func (e *tcpPoolEntry) idleCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.idle)
}

// pop returns the freshest parked connection. Expired or dead connections are
// closed and reported so the caller can try the next one.
func (e *tcpPoolEntry) pop(ttl time.Duration, now time.Time) (net.Conn, tcpPoolPopResult) {
	e.mu.Lock()
	if len(e.idle) == 0 {
		e.mu.Unlock()
		return nil, tcpPoolEmpty
	}
	last := len(e.idle) - 1
	pc := e.idle[last]
	e.idle[last] = nil
	e.idle = e.idle[:last]
	e.mu.Unlock()

	if now.Sub(pc.created) > ttl {
		pc.conn.Close()
		return nil, tcpPoolDead
	}
	if !pc.take() {
		return nil, tcpPoolDead
	}
	return pc.conn, tcpPoolHit
}

// closeIdle drops every parked connection and prevents further refills.
func (e *tcpPoolEntry) closeIdle() {
	e.mu.Lock()
	idle := e.idle
	e.idle = nil
	e.closed = true
	e.mu.Unlock()
	for _, pc := range idle {
		pc.conn.Close()
	}
}

type tcpPoolCounters struct {
	hits    atomic.Uint64
	misses  atomic.Uint64
	dials   atomic.Uint64
	refills atomic.Uint64
	expired atomic.Uint64
}

type tcpConnPool struct {
	cfg tcpPoolConfig

	mu      sync.Mutex
	entries map[tcpPoolKey]*tcpPoolEntry

	refillCh  chan *tcpPoolEntry
	startOnce sync.Once
	stop      chan struct{}
	stopOnce  sync.Once
	counters  tcpPoolCounters
}

func newTCPConnPool(cfg tcpPoolConfig) *tcpConnPool {
	return &tcpConnPool{
		cfg:      cfg,
		entries:  make(map[tcpPoolKey]*tcpPoolEntry),
		refillCh: make(chan *tcpPoolEntry, 256),
		stop:     make(chan struct{}),
	}
}

// shutdown closes every parked connection and stops the background workers.
// The pool must not be used afterwards.
func (p *tcpConnPool) shutdown() {
	if p == nil {
		return
	}
	p.stopOnce.Do(func() {
		close(p.stop)
	})
	p.mu.Lock()
	entries := p.entries
	p.entries = make(map[tcpPoolKey]*tcpPoolEntry)
	p.mu.Unlock()
	for _, e := range entries {
		e.closeIdle()
	}
}

// tcpPool is the process wide warm pool used by DialContext. It is built on
// first use so that its configuration is read after start-up.
var (
	tcpPool     *tcpConnPool
	tcpPoolOnce sync.Once
)

func defaultTCPPool() *tcpConnPool {
	tcpPoolOnce.Do(func() {
		if tcpPool == nil { // allow a test to install its own instance
			tcpPool = newTCPConnPool(loadTCPPoolConfig())
		}
	})
	return tcpPool
}

type warmPoolBypassCtxKey struct{}

// WithoutWarmPool marks the context so dials bypass the warm TCP connection
// pool and dial directly. Health checks and delay tests use it: a parked
// connection would skip the handshake the measurement is meant to include,
// and the pre-dials it triggers would multiply the connections a probe opens
// to the server.
func WithoutWarmPool(ctx context.Context) context.Context {
	return context.WithValue(ctx, warmPoolBypassCtxKey{}, true)
}

// warmPoolBypassed reports whether ctx asks dials to skip the warm pool.
func warmPoolBypassed(ctx context.Context) bool {
	bypass, _ := ctx.Value(warmPoolBypassCtxKey{}).(bool)
	return bypass
}

// acquire hands out a parked connection or dials a fresh one, and makes sure
// the pool is replenished in the background either way.
func (p *tcpConnPool) acquire(ctx context.Context, key tcpPoolKey, dialFn func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if p == nil || p.cfg.size <= 0 {
		return dialFn(ctx)
	}
	select {
	case <-p.stop:
		return dialFn(ctx)
	default:
	}

	entry := p.entry(key, dialFn)
	// A parked connection may turn out to be dead; try the next one instead of
	// dialing, but never scan more than the pool can hold.
	for tries := 0; tries <= p.cfg.size; tries++ {
		conn, result := entry.pop(p.cfg.ttl, time.Now())
		if result == tcpPoolHit {
			p.counters.hits.Add(1)
			p.touch(entry)
			p.requestRefill(entry)
			log.Debugln("[TCP Pool] reuse pre-dialed connection to %s", key.address)
			return conn, nil
		}
		if result == tcpPoolEmpty {
			break
		}
		p.counters.expired.Add(1)
	}

	p.counters.misses.Add(1)
	p.requestRefill(entry)
	conn, err := dialFn(ctx)
	if err != nil {
		return nil, err
	}
	p.counters.dials.Add(1)
	return conn, nil
}

func (p *tcpConnPool) entry(key tcpPoolKey, dialFn func(context.Context) (net.Conn, error)) *tcpPoolEntry {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()

	if e, found := p.entries[key]; found {
		e.lastUsed = now
		e.mu.Lock()
		e.dial = dialFn
		e.mu.Unlock()
		return e
	}
	if len(p.entries) >= p.cfg.maxKeys {
		p.evictLocked()
	}
	e := &tcpPoolEntry{key: key, dial: dialFn, lastUsed: now}
	p.entries[key] = e
	return e
}

// evictLocked drops the least recently used entry. The caller must hold p.mu.
func (p *tcpConnPool) evictLocked() {
	var oldest *tcpPoolEntry
	var oldestKey tcpPoolKey
	for key, e := range p.entries {
		if oldest == nil || e.lastUsed.Before(oldest.lastUsed) {
			oldest, oldestKey = e, key
		}
	}
	if oldest == nil {
		return
	}
	delete(p.entries, oldestKey)
	oldest.closeIdle()
}

func (p *tcpConnPool) touch(e *tcpPoolEntry) {
	p.mu.Lock()
	e.lastUsed = time.Now()
	p.mu.Unlock()
}

func (p *tcpConnPool) start() {
	p.startOnce.Do(func() {
		for i := 0; i < p.cfg.workers; i++ {
			go p.refillWorker()
		}
		go p.sweeper()
	})
}

// requestRefill asks a background worker to top the entry back up to the
// configured size. Requests never wait for it.
func (p *tcpConnPool) requestRefill(e *tcpPoolEntry) {
	if p.cfg.size <= 0 {
		return
	}
	p.start()

	e.mu.Lock()
	if e.refilling || e.closed || len(e.idle) >= p.cfg.size {
		e.mu.Unlock()
		return
	}
	e.refilling = true
	e.mu.Unlock()

	select {
	case p.refillCh <- e:
	default:
		// Refill queue is saturated; give the slot back so a later request can
		// retry instead of the entry staying stuck in "refilling".
		e.mu.Lock()
		e.refilling = false
		e.mu.Unlock()
	}
}

func (p *tcpConnPool) refillWorker() {
	for {
		select {
		case <-p.stop:
			return
		case e := <-p.refillCh:
			p.refill(e)
		}
	}
}

func (p *tcpConnPool) refill(e *tcpPoolEntry) {
	ctx := context.Background()
	for {
		e.mu.Lock()
		if e.closed || len(e.idle) >= p.cfg.size || time.Now().Before(e.nextAttempt) {
			e.refilling = false
			e.mu.Unlock()
			return
		}
		dialFn := e.dial
		e.mu.Unlock()

		if dialFn == nil {
			e.mu.Lock()
			e.refilling = false
			e.mu.Unlock()
			return
		}

		dialCtx, cancel := context.WithTimeout(ctx, p.cfg.dialTimeout)
		conn, err := dialFn(dialCtx)
		if err == nil {
			// A TFO connection dials lazily on its first write. A parked
			// connection must be established for the watchdog to inspect it,
			// and early data has no value once a connection is pooled, so the
			// dial is completed here instead.
			if tfo, ok := conn.(*tfoConn); ok && tfo.Conn == nil {
				err = tfo.Dial(nil)
			}
		}
		cancel()
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			log.Debugln("[TCP Pool] pre-dial to %s failed: %s", e.key.address, err.Error())
			e.mu.Lock()
			// Back off so an unreachable destination is not dialed again on
			// every request.
			e.failures++
			e.nextAttempt = time.Now().Add(p.backoff(e.failures))
			e.refilling = false
			e.mu.Unlock()
			return
		}
		p.counters.refills.Add(1)

		e.mu.Lock()
		if e.closed || len(e.idle) >= p.cfg.size {
			e.refilling = false
			e.mu.Unlock()
			conn.Close()
			return
		}
		e.failures = 0
		e.nextAttempt = time.Time{}
		e.idle = append(e.idle, newTCPPooledConn(conn, time.Now()))
		e.mu.Unlock()
	}
}

// backoff returns how long to wait before pre-dialing again after consecutive
// failures, doubling up to the connection ttl.
func (p *tcpConnPool) backoff(failures int) time.Duration {
	shift := failures - 1
	if shift > 8 {
		shift = 8
	}
	wait := tcpPoolMinBackoff << uint(shift)
	if wait <= 0 || wait > p.cfg.ttl {
		wait = p.cfg.ttl
	}
	return wait
}

func (p *tcpConnPool) sweeper() {
	interval := p.cfg.ttl / 4
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-ticker.C:
			p.sweep(now)
		}
	}
}

// sweep closes parked connections that stayed idle for too long and forgets
// destinations that are no longer in use.
func (p *tcpConnPool) sweep(now time.Time) {
	var expired []net.Conn

	p.mu.Lock()
	for key, e := range p.entries {
		e.mu.Lock()
		kept := e.idle[:0]
		for _, pc := range e.idle {
			if now.Sub(pc.created) > p.cfg.ttl {
				expired = append(expired, pc.conn)
				continue
			}
			kept = append(kept, pc)
		}
		e.idle = kept
		empty := len(kept) == 0
		idleFor := now.Sub(e.lastUsed)
		e.mu.Unlock()

		if empty && idleFor > p.cfg.ttl {
			delete(p.entries, key)
			e.mu.Lock()
			e.closed = true
			e.mu.Unlock()
		}
	}
	p.mu.Unlock()

	for _, conn := range expired {
		conn.Close()
		p.counters.expired.Add(1)
	}
}

// TCPPoolStats is a snapshot of the warm TCP connection pool.
type TCPPoolStats struct {
	// Hits is the number of requests served by a pre-established connection.
	Hits uint64
	// Misses is the number of requests that had to dial synchronously.
	Misses uint64
	// Dials is the number of synchronous dials performed for requests.
	Dials uint64
	// Refills is the number of connections established in the background.
	Refills uint64
	// Expired is the number of pre-established connections dropped unused.
	Expired uint64
	// Idle is the number of connections currently parked in the pool.
	Idle int
	// Destinations is the number of destinations currently tracked.
	Destinations int
	// Size is the number of connections kept per destination, or 0 when the
	// pool is disabled.
	Size int
}

// TCPPoolStatistics returns a snapshot of the warm TCP connection pool.
func TCPPoolStatistics() TCPPoolStats {
	p := defaultTCPPool()
	if p == nil {
		return TCPPoolStats{}
	}
	stats := TCPPoolStats{
		Hits:    p.counters.hits.Load(),
		Misses:  p.counters.misses.Load(),
		Dials:   p.counters.dials.Load(),
		Refills: p.counters.refills.Load(),
		Expired: p.counters.expired.Load(),
		Size:    p.cfg.size,
	}
	p.mu.Lock()
	stats.Destinations = len(p.entries)
	for _, e := range p.entries {
		stats.Idle += e.idleCount()
	}
	p.mu.Unlock()
	return stats
}
