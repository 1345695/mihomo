//go:build !go1.23

package dialer

import (
	"net"
	"time"

	"github.com/metacubex/mihomo/component/keepalive"
)

// Without SetKeepAliveConfig the probe count cannot be tuned, so the interval
// is shortened instead: nine unanswered probes (the common OS default) are
// detected in about ten seconds. This is the same reason the schedule uses a
// single period: SetKeepAlivePeriod sets both the idle time and the interval.
const parkedKeepAlivePeriod = time.Second

// armParkedKeepAlive shortens the keep-alive schedule of the socket under conn
// and returns the socket so the schedule can be restored later. It returns nil
// when the socket cannot be reached or keep-alive is disabled.
func armParkedKeepAlive(conn net.Conn) *net.TCPConn {
	tcp := underlyingTCPConn(conn)
	if tcp == nil || keepalive.DisableKeepAlive() {
		return nil
	}
	if err := tcp.SetKeepAlive(true); err != nil {
		return nil
	}
	if err := tcp.SetKeepAlivePeriod(parkedKeepAlivePeriod); err != nil {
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
	period := keepalive.KeepAliveInterval()
	if period <= 0 {
		period = 15 * time.Second // net.Dialer default when KeepAlive is 0
	}
	_ = tcp.SetKeepAlive(true)
	_ = tcp.SetKeepAlivePeriod(period)
}
