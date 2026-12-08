package outbound

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/transport/shadowtls"
	"github.com/metacubex/mihomo/transport/vmess"
)

func TestTLSWarmKey(t *testing.T) {
	base := &vmess.TLSConfig{Host: "example.com", NextProtos: []string{"h2", "http/1.1"}}
	if tlsWarmKey(base) != tlsWarmKey(&vmess.TLSConfig{Host: "example.com", NextProtos: []string{"h2", "http/1.1"}}) {
		t.Fatal("identical TLS configs produced different warm keys")
	}
	if tlsWarmKey(base) == tlsWarmKey(&vmess.TLSConfig{Host: "other.com", NextProtos: []string{"h2", "http/1.1"}}) {
		t.Fatal("SNI is not part of the warm key")
	}
	if tlsWarmKey(base) == tlsWarmKey(&vmess.TLSConfig{Host: "example.com", NextProtos: []string{"h2"}}) {
		t.Fatal("ALPN is not part of the warm key")
	}
	if tlsWarmKey(base) == tlsWarmKey(&vmess.TLSConfig{Host: "example.com", NextProtos: []string{"h2", "http/1.1"}, SkipCertVerify: true}) {
		t.Fatal("skip-cert-verify is not part of the warm key")
	}
	if tlsWarmKey(base) == tlsWarmKey(&vmess.TLSConfig{Host: "example.com", NextProtos: []string{"h2", "http/1.1"}, ClientFingerprint: "chrome"}) {
		t.Fatal("client fingerprint is not part of the warm key")
	}
}

func TestWithTLSWarmHandshake(t *testing.T) {
	ctx := withTLSWarmHandshake(context.Background(), &vmess.TLSConfig{Host: "example.com"})
	if dialer.WarmHandshakeFromContext(ctx) == nil {
		t.Fatal("plain TLS config was not attached to the dial context")
	}

	ctx = withTLSWarmHandshake(context.Background(), &vmess.TLSConfig{Host: "example.com", ShadowTLS: &shadowtls.Config{}})
	if dialer.WarmHandshakeFromContext(ctx) != nil {
		t.Fatal("shadowtls must not be pre-warmed")
	}

	if withTLSWarmHandshake(context.Background(), nil) != context.Background() {
		t.Fatal("nil config must return the context unchanged")
	}
}

// TestStreamTLSConnSkipsWarmConn checks that a connection marked warm by the
// dialer bypasses the TLS stage instead of being wrapped a second time.
func TestStreamTLSConnSkipsWarmConn(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	warm := &dialer.WarmConn{Conn: client}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	trojanProxy := &Trojan{option: &TrojanOption{SNI: "example.com"}}
	if conn, err := trojanProxy.streamTLSConn(ctx, warm); err != nil || conn != client {
		t.Fatalf("trojan: warm connection was not passed through (err: %v)", err)
	}

	vlessProxy := &Vless{option: &VlessOption{TLS: true}}
	if conn, err := vlessProxy.streamTLSConn(ctx, warm, false); err != nil || conn != client {
		t.Fatalf("vless: warm connection was not passed through (err: %v)", err)
	}

	vmessProxy := &Vmess{option: &VmessOption{TLS: true}}
	if conn, err := vmessProxy.streamTLSConn(ctx, warm, false); err != nil || conn != client {
		t.Fatalf("vmess: warm connection was not passed through (err: %v)", err)
	}
}
