package vmess

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	"github.com/metacubex/mihomo/common/convert"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ech"
	tlsC "github.com/metacubex/mihomo/component/tls"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/http"
	"github.com/metacubex/tls"
)

type websocketWithEarlyDataConn struct {
	conn     N.ExtendedConn
	underlay net.Conn
	dialed   chan struct{}
	cancel   context.CancelFunc
	ctx      context.Context
	config   *WebsocketConfig
}

var _ N.ExtendedConn = (*websocketWithEarlyDataConn)(nil)

type WebsocketConfig struct {
	Host                     string
	Port                     string
	Path                     string
	Headers                  http.Header
	TLS                      bool
	TLSConfig                *tls.Config
	ECHConfig                *ech.Config
	MaxEarlyData             int
	EarlyDataHeaderName      string
	ClientFingerprint        string
	V2rayHttpUpgrade         bool
	V2rayHttpUpgradeFastOpen bool
}

func (wsedc *websocketWithEarlyDataConn) dial(earlyData []byte) error {
	base64DataBuf := &bytes.Buffer{}
	base64EarlyDataEncoder := base64.NewEncoder(base64.RawURLEncoding, base64DataBuf)

	earlyDataBuf := bytes.NewBuffer(earlyData)
	if _, err := base64EarlyDataEncoder.Write(earlyDataBuf.Next(wsedc.config.MaxEarlyData)); err != nil {
		return fmt.Errorf("failed to encode early data: %w", err)
	}

	if err := base64EarlyDataEncoder.Close(); err != nil {
		return fmt.Errorf("failed to encode early data tail: %w", err)
	}

	conn, err := streamWebsocketConn(wsedc.ctx, wsedc.underlay, wsedc.config, base64DataBuf)
	if err != nil {
		_ = wsedc.Close()
		return fmt.Errorf("failed to dial WebSocket: %w", err)
	}

	wsedc.conn = N.NewExtendedConn(conn)
	close(wsedc.dialed)
	if earlyDataBuf.Len() != 0 {
		_, err = wsedc.conn.Write(earlyDataBuf.Bytes())
	}

	return err
}

func (wsedc *websocketWithEarlyDataConn) Write(b []byte) (int, error) {
	select {
	case <-wsedc.ctx.Done():
		return 0, io.ErrClosedPipe
	case <-wsedc.dialed:
		return wsedc.conn.Write(b)
	default:
		if err := wsedc.dial(b); err != nil {
			return 0, err
		}
		return len(b), nil
	}
}

func (wsedc *websocketWithEarlyDataConn) WriteBuffer(buffer *buf.Buffer) error {
	select {
	case <-wsedc.ctx.Done():
		return io.ErrClosedPipe
	case <-wsedc.dialed:
		return wsedc.conn.WriteBuffer(buffer)
	default:
		if err := wsedc.dial(buffer.Bytes()); err != nil {
			return err
		}
		return nil
	}
}

func (wsedc *websocketWithEarlyDataConn) Read(b []byte) (int, error) {
	select {
	case <-wsedc.ctx.Done():
		return 0, io.ErrClosedPipe
	case <-wsedc.dialed:
		return wsedc.conn.Read(b)
	}
}

func (wsedc *websocketWithEarlyDataConn) ReadBuffer(buffer *buf.Buffer) error {
	select {
	case <-wsedc.ctx.Done():
		return io.ErrClosedPipe
	case <-wsedc.dialed:
		return wsedc.conn.ReadBuffer(buffer)
	}
}

func (wsedc *websocketWithEarlyDataConn) Close() error {
	wsedc.cancel()
	select {
	case <-wsedc.dialed:
		return wsedc.conn.Close()
	default:
		return wsedc.underlay.Close()
	}
}

func (wsedc *websocketWithEarlyDataConn) LocalAddr() net.Addr {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.LocalAddr()
	default:
		return wsedc.underlay.LocalAddr()
	}
}

func (wsedc *websocketWithEarlyDataConn) RemoteAddr() net.Addr {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.RemoteAddr()
	default:
		return wsedc.underlay.RemoteAddr()
	}
}

func (wsedc *websocketWithEarlyDataConn) SetDeadline(t time.Time) error {
	if err := wsedc.SetReadDeadline(t); err != nil {
		return err
	}
	return wsedc.SetWriteDeadline(t)
}

func (wsedc *websocketWithEarlyDataConn) SetReadDeadline(t time.Time) error {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.SetReadDeadline(t)
	default:
		return nil
	}
}

func (wsedc *websocketWithEarlyDataConn) SetWriteDeadline(t time.Time) error {
	select {
	case <-wsedc.dialed:
		return wsedc.conn.SetWriteDeadline(t)
	default:
		return nil
	}
}

func (wsedc *websocketWithEarlyDataConn) FrontHeadroom() int {
	return 14
}

func (wsedc *websocketWithEarlyDataConn) Upstream() any {
	return wsedc.underlay
}

//func (wsedc *websocketWithEarlyDataConn) LazyHeadroom() bool {
//	return wsedc.Conn == nil
//}
//
//func (wsedc *websocketWithEarlyDataConn) Upstream() any {
//	if wsedc.Conn == nil { // ensure return a nil interface not an interface with nil value
//		return nil
//	}
//	return wsedc.Conn
//}

func (wsedc *websocketWithEarlyDataConn) NeedHandshake() bool {
	select {
	case <-wsedc.dialed:
		return false
	default:
		return true
	}
}

func streamWebsocketWithEarlyDataConn(conn net.Conn, c *WebsocketConfig) (net.Conn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	conn = &websocketWithEarlyDataConn{
		dialed:   make(chan struct{}),
		cancel:   cancel,
		ctx:      ctx,
		underlay: conn,
		config:   c,
	}
	// websocketWithEarlyDataConn can't correct handle Deadline
	// it will not apply the already set Deadline after Dial()
	// so call N.NewDeadlineConn to add a safe wrapper
	return N.NewDeadlineConn(conn), nil
}

func streamWebsocketConn(ctx context.Context, conn net.Conn, c *WebsocketConfig, earlyData *bytes.Buffer) (_ net.Conn, err error) {
	u, err := url.Parse(c.Path)
	if err != nil {
		return nil, fmt.Errorf("parse url %s error: %w", c.Path, err)
	}

	uri := url.URL{
		Scheme:   "ws",
		Host:     net.JoinHostPort(c.Host, c.Port),
		Path:     u.Path,
		RawQuery: u.RawQuery,
	}

	if !strings.HasPrefix(uri.Path, "/") {
		uri.Path = "/" + uri.Path
	}

	if c.TLS {
		uri.Scheme = "wss"
		config := c.TLSConfig
		if config == nil { // The config cannot be nil
			config = &tls.Config{NextProtos: []string{"http/1.1"}}
		}
		if config.ServerName == "" && !config.InsecureSkipVerify { // users must set either ServerName or InsecureSkipVerify in the config.
			config = config.Clone()
			config.ServerName = c.Host
		}

		if clientFingerprint, ok := tlsC.GetFingerprint(c.ClientFingerprint); ok {
			tlsConfig := tlsC.UConfig(config)
			err = c.ECHConfig.ClientHandleUTLS(ctx, tlsConfig)
			if err != nil {
				return nil, err
			}
			tlsConn := tlsC.UClient(conn, tlsConfig, clientFingerprint)
			if err = tlsC.BuildWebsocketHandshakeState(tlsConn, tlsConfig); err != nil {
				return nil, fmt.Errorf("parse url %s error: %w", c.Path, err)
			}
			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				return nil, err
			}
			conn = tlsConn
		} else {
			err = c.ECHConfig.ClientHandle(ctx, config)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(conn, config)
			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				return nil, err
			}
			conn = tlsConn
		}
	}

	request := &http.Request{
		Method: http.MethodGet,
		URL:    &uri,
		Header: c.Headers.Clone(),
		Host:   c.Host,
	}

	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "websocket")

	if host := request.Header.Get("Host"); host != "" {
		// For client requests, Host optionally overrides the Host
		// header to send. If empty, the Request.Write method uses
		// the value of URL.Host. Host may contain an international
		// domain name.
		request.Host = host
	}
	request.Header.Del("Host")
	convert.SetUserAgent(request.Header)

	var secKey string
	if !c.V2rayHttpUpgrade {
		const nonceKeySize = 16
		// NOTE: bts does not escape.
		bts := make([]byte, nonceKeySize)
		if _, err = rand.Read(bts); err != nil {
			return nil, fmt.Errorf("rand read error: %w", err)
		}
		secKey = base64.StdEncoding.EncodeToString(bts)
		request.Header.Set("Sec-WebSocket-Version", "13")
		request.Header.Set("Sec-WebSocket-Key", secKey)
	}

	if earlyData != nil {
		earlyDataString := earlyData.String()
		if c.EarlyDataHeaderName == "" {
			uri.Path += earlyDataString
		} else {
			if strings.EqualFold(c.EarlyDataHeaderName, "Referer") {
				earlyDataString, err = encodeWebSocketRefererEarlyData(request.Host, earlyDataString)
				if err != nil {
					return nil, fmt.Errorf("failed to encode websocket early data referer: %w", err)
				}
			}
			request.Header.Set(c.EarlyDataHeaderName, earlyDataString)
		}
	}

	if ctx.Done() != nil {
		done := N.SetupContextForConn(ctx, conn)
		defer done(&err)
	}

	err = request.Write(conn)
	if err != nil {
		return nil, err
	}
	bufferedConn := N.NewBufferedConnSize(conn, readBufferSize)

	if c.V2rayHttpUpgrade && c.V2rayHttpUpgradeFastOpen {
		return N.NewEarlyConn(bufferedConn, func() error {
			response, err := http.ReadResponse(bufferedConn.Reader(), request)
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusSwitchingProtocols ||
				!strings.EqualFold(response.Header.Get("Connection"), "upgrade") ||
				!strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
				return fmt.Errorf("unexpected status: %s", response.Status)
			}
			return nil
		}), nil
	}

	response, err := http.ReadResponse(bufferedConn.Reader(), request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(response.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(response.Header.Get("Upgrade"), "websocket") {
		return nil, fmt.Errorf("unexpected status: %s", response.Status)
	}

	if c.V2rayHttpUpgrade {
		return bufferedConn, nil
	}

	if log.Level() == log.DEBUG { // we might not check this for performance
		secAccept := response.Header.Get("Sec-Websocket-Accept")
		const acceptSize = 28 // base64.StdEncoding.EncodedLen(sha1.Size)
		if lenSecAccept := len(secAccept); lenSecAccept != acceptSize {
			return nil, fmt.Errorf("unexpected Sec-Websocket-Accept length: %d", lenSecAccept)
		}
		if N.GetWebSocketSecAccept(secKey) != secAccept {
			return nil, errors.New("unexpected Sec-Websocket-Accept")
		}
	}

	conn = newWebsocketConn(conn, bufferedConn.Reader(), true)
	return conn, nil
}

func StreamWebsocketConn(ctx context.Context, conn net.Conn, c *WebsocketConfig) (net.Conn, error) {
	if u, err := url.Parse(c.Path); err == nil {
		if q := u.Query(); q.Get("ed") != "" {
			if ed, err := strconv.Atoi(q.Get("ed")); err == nil {
				c.MaxEarlyData = ed
				c.EarlyDataHeaderName = "Referer"
				q.Del("ed")
				u.RawQuery = q.Encode()
				c.Path = u.String()
			}
		}
	}

	if c.MaxEarlyData > 0 {
		return streamWebsocketWithEarlyDataConn(conn, c)
	}

	return streamWebsocketConn(ctx, conn, c, nil)
}

var replacer = strings.NewReplacer("+", "-", "/", "_", "=", "")

func decodeEd(host string, s string) ([]byte, error) {
	return decodeWebSocketRefererEarlyData(host, s)
}

func decodeXray0rtt(host string, requestHeader http.Header) []byte {
	// read inHeader's `Referer` for Xray's 0rtt ws
	if secProtocol := requestHeader.Get("Referer"); len(secProtocol) > 0 {
		if edBuf, err := decodeEd(host, secProtocol); err == nil { // sure could base64 decode
			return edBuf
		}
	}
	return nil
}

var ErrNotWebSocketUpgrade = errors.New("not a websocket upgrade request")

func IsWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
}

func IsV2rayHttpUpdate(r *http.Request) bool {
	return IsWebSocketUpgrade(r) && r.Header.Get("Sec-WebSocket-Key") == ""
}

func StreamUpgradedWebsocketConn(w http.ResponseWriter, r *http.Request) (net.Conn, error) {
	var conn net.Conn
	var rw *bufio.ReadWriter
	var err error
	if !IsWebSocketUpgrade(r) {
		return nil, ErrNotWebSocketUpgrade
	}
	hijacker, canHijack := w.(http.Hijacker)
	if !canHijack {
		return nil, errors.New("invalid connection, maybe HTTP/2")
	}
	isRaw := IsV2rayHttpUpdate(r)
	w.Header().Set("Connection", "upgrade")
	w.Header().Set("Upgrade", "websocket")
	if !isRaw {
		w.Header().Set("Sec-Websocket-Accept", N.GetWebSocketSecAccept(r.Header.Get("Sec-WebSocket-Key")))
	}
	w.WriteHeader(http.StatusSwitchingProtocols)
	if flusher, isFlusher := w.(interface{ FlushError() error }); isFlusher && writeHeaderShouldFlush {
		err = flusher.FlushError()
		if err != nil {
			return nil, fmt.Errorf("flush response: %w", err)
		}
	}
	conn, rw, err = hijacker.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack failed: %w", err)
	}

	// rw.Writer was flushed, so we only need wrap rw.Reader
	if isRaw {
		conn = N.WarpConnWithBioReader(conn, rw.Reader)
	} else {
		// Keep whatever net/http already buffered from the client, then switch
		// to a full-size reader for the frames.
		var r io.Reader = conn
		if n := rw.Reader.Buffered(); n > 0 {
			if pending, peekErr := rw.Reader.Peek(n); peekErr == nil {
				r = io.MultiReader(bytes.NewReader(append([]byte(nil), pending...)), conn)
			}
		}
		reader := bufio.NewReaderSize(r, readBufferSize)
		conn = newWebsocketConn(conn, reader, false)
	}

	if edBuf := decodeXray0rtt(r.Host, r.Header); len(edBuf) > 0 {
		if bufConn, ok := conn.(*N.BufferedConn); ok {
			bufConn.PrependData(edBuf)
		} else {
			conn = N.NewCachedConn(conn, edBuf)
		}

	}

	return conn, nil
}
