//go:build go1.23

package dialer

import (
	"net"
	"time"

	"github.com/metacubex/mihomo/component/keepalive"
)

// While a connection is parked, keep-alive probes run on a short schedule so
// that a peer that vanished silently (NAT entry expiry, firewall blackhole)
// makes the watchdog's blocked read fail within seconds instead of looking
// alive until the application notices.
const (
	parkedKeepAliveIdle     = 2 * time.Second
	parkedKeepAliveInterval = 2 * time.Second
	parkedKeepAliveCount    = 3
)

// armParkedKeepAlive shortens the keep-alive schedule of the socket under conn
// and returns the socket so the schedule can be restored later. It returns nil
// when the socket cannot be reached or keep-alive is disabled.
func armParkedKeepAlive(conn net.Conn) *net.TCPConn {
	tcp := underlyingTCPConn(conn)
	if tcp == nil || keepalive.DisableKeepAlive() {
		return nil
	}
	err := tcp.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     parkedKeepAliveIdle,
		Interval: parkedKeepAliveInterval,
		Count:    parkedKeepAliveCount,
	})
	if err != nil {
		return nil
	}
	return tcp
}

// restoreParkedKeepAlive puts the socket back on the keep-alive schedule
// mihomo uses for regular connections.
func restoreParkedKeepAlive(tcp *net.TCPConn) {
	if tcp == nil {
		return
	}
	if keepalive.DisableKeepAlive() {
		_ = tcp.SetKeepAlive(false)
		return
	}
	config := net.KeepAliveConfig{
		Enable:   true,
		Idle:     keepalive.KeepAliveIdle(),
		Interval: keepalive.KeepAliveInterval(),
	}
	if !keepalive.SupportTCPKeepAliveCount() {
		config.Count = -1
	}
	_ = tcp.SetKeepAliveConfig(config)
}
