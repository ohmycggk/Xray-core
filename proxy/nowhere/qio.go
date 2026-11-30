package nowhere

import (
	"context"
	"crypto/tls"
	goerrors "errors"
	stdnet "net"
	"sync"
	"sync/atomic"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/proxy/nowhere/core/morph"
	"github.com/xtls/xray-core/proxy/nowhere/core/qio"
	nwruntime "github.com/xtls/xray-core/proxy/nowhere/core/runtime"
	"github.com/xtls/xray-core/proxy/nowhere/core/wire"
	"github.com/xtls/xray-core/transport/internet"
)

// nowhereV3MaxDatagramSize is the fragment size the vendored core uses when it
// splits a UDP payload across QUIC DATAGRAM frames. The host cannot read
// quic-go's dynamic payload estimate, so the value is pinned below the smallest
// path-MTU-derived bound; a DatagramTooLargeError lowers it further at runtime.
const nowhereV3MaxDatagramSize = 1000

// nowhereV3MaxIncomingStreams bounds the streams the peer may open. quic-go maps
// a negative value to zero, which would forbid the peer from opening any stream
// at all, so the bound stays positive.
const nowhereV3MaxIncomingStreams = (1 << 32) - 1

// qioStream adapts *quic.Stream to the vendored qio.Stream. quic-go's Close
// sends FIN and keeps the receive side open, which is exactly CloseWrite; a
// full Close additionally aborts the receive side, like the reference CLI.
type qioStream struct {
	*quic.Stream
}

var _ qio.Stream = (*qioStream)(nil)

func (s *qioStream) CloseWrite() error { return s.Stream.Close() }

func (s *qioStream) Close() error {
	s.CancelRead(0)
	return s.Stream.Close()
}

func (s *qioStream) ID() uint64 { return uint64(s.Stream.StreamID()) }

// qioConn adapts *quic.Conn to the vendored qio.Conn.
type qioConn struct {
	conn *quic.Conn
	// datagrams records whether the peer negotiated QUIC DATAGRAM support.
	// MaxDatagramSize reports zero when it did not, so the vendored core
	// refuses UDP instead of writing datagrams the peer will drop.
	datagrams bool
	// maxData remembers a smaller path payload limit reported by quic-go.
	maxData atomic.Int64
	// releasePreAuth lets a Portal connection's receive window grow past the
	// pre-authentication cap once AuthFrame succeeds.
	releasePreAuth func()
}

var (
	_ qio.Conn    = (*qioConn)(nil)
	_ qio.PreAuth = (*qioConn)(nil)
)

func newQIOConn(conn *quic.Conn) *qioConn {
	return newQIOConnWithPreAuth(conn, nil)
}

func newQIOConnWithPreAuth(conn *quic.Conn, releasePreAuth func()) *qioConn {
	return &qioConn{
		conn:           conn,
		datagrams:      conn.ConnectionState().SupportsDatagrams.Remote,
		releasePreAuth: releasePreAuth,
	}
}

// ReleasePreAuth implements qio.PreAuth.
func (c *qioConn) ReleasePreAuth() {
	if c.releasePreAuth != nil {
		c.releasePreAuth()
	}
}

func (c *qioConn) TLSVersion() uint16 { return c.conn.ConnectionState().TLS.Version }
func (c *qioConn) ALPN() string       { return c.conn.ConnectionState().TLS.NegotiatedProtocol }

func (c *qioConn) Exporter() ([]byte, error) {
	state := c.conn.ConnectionState().TLS
	return (&state).ExportKeyingMaterial(wire.ExporterLabel, []byte{}, wire.ExporterLen)
}

func (c *qioConn) AcceptStream(ctx context.Context) (qio.Stream, error) {
	stream, err := c.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &qioStream{Stream: stream}, nil
}

func (c *qioConn) OpenStream(ctx context.Context) (qio.Stream, error) {
	stream, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &qioStream{Stream: stream}, nil
}

func (c *qioConn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.conn.ReceiveDatagram(ctx)
}

// SendDatagram writes one DATAGRAM and remembers a smaller limit the path
// reports, so the next MaxDatagramSize call converges instead of failing every
// oversized datagram.
func (c *qioConn) SendDatagram(b []byte) error {
	err := c.conn.SendDatagram(b)
	if err != nil {
		var tooLarge *quic.DatagramTooLargeError
		if goerrors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize > 0 {
			c.maxData.Store(tooLarge.MaxDatagramPayloadSize)
		}
	}
	return err
}

func (c *qioConn) MaxDatagramSize() int {
	if !c.datagrams {
		return 0
	}
	if n := c.maxData.Load(); n > 0 && int(n) < nowhereV3MaxDatagramSize {
		return int(n)
	}
	return nowhereV3MaxDatagramSize
}

func (c *qioConn) CloseWithError(code uint64, message string) error {
	return c.conn.CloseWithError(quic.ApplicationErrorCode(code), message)
}

func (c *qioConn) Context() context.Context { return c.conn.Context() }
func (c *qioConn) RemoteAddr() stdnet.Addr  { return c.conn.RemoteAddr() }

// preAuthGate tracks per-connection authentication state for a Portal QUIC
// listener so unauthenticated peers stay capped at the pre-auth window.
type preAuthGate struct {
	mu       sync.RWMutex
	released map[*quic.Conn]struct{}
}

func newPreAuthGate() *preAuthGate {
	return &preAuthGate{released: make(map[*quic.Conn]struct{})}
}

func (g *preAuthGate) allow(conn *quic.Conn, _ uint64) bool {
	g.mu.RLock()
	_, ok := g.released[conn]
	g.mu.RUnlock()
	return ok
}

func (g *preAuthGate) release(conn *quic.Conn) {
	if conn == nil {
		return
	}
	g.mu.Lock()
	// Checking the connection context under g.mu linearizes with forget(conn)
	// scheduled on the same context, so a closed connection never leaves an
	// orphaned entry behind.
	if ctx := conn.Context(); ctx == nil || ctx.Err() == nil {
		g.released[conn] = struct{}{}
	}
	g.mu.Unlock()
}

func (g *preAuthGate) forget(conn *quic.Conn) {
	g.mu.Lock()
	delete(g.released, conn)
	g.mu.Unlock()
}

func (g *preAuthGate) clear() {
	g.mu.Lock()
	for conn := range g.released {
		delete(g.released, conn)
	}
	g.mu.Unlock()
}

// qioListener adapts *quic.Listener to the vendored qio.Listener.
type qioListener struct {
	listener  *quic.Listener
	tr        *quic.Transport
	gate      *preAuthGate
	stopCtx   func() bool
	closeOnce sync.Once
	closeErr  error
}

var _ qio.Listener = (*qioListener)(nil)

func (l *qioListener) Accept(ctx context.Context) (qio.Conn, error) {
	conn, err := l.listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	var releasePreAuth func()
	if l.gate != nil {
		gate := l.gate
		releasePreAuth = func() { gate.release(conn) }
		context.AfterFunc(conn.Context(), func() { gate.forget(conn) })
	}
	return newQIOConnWithPreAuth(conn, releasePreAuth), nil
}

func (l *qioListener) Close() error {
	l.closeOnce.Do(func() {
		if l.stopCtx != nil {
			l.stopCtx()
		}
		if l.gate != nil {
			l.gate.clear()
		}
		err := l.listener.Close()
		if l.tr != nil {
			if trErr := l.tr.Close(); err == nil {
				err = trErr
			}
		}
		l.closeErr = err
	})
	return l.closeErr
}

// connectedPacketConn presents a connected UDP socket as a net.PacketConn so
// the Nowhere 3 Morph wrapper can seal it below QUIC.
type connectedPacketConn struct {
	stdnet.Conn
	remote stdnet.Addr
}

func (c *connectedPacketConn) ReadFrom(p []byte) (int, stdnet.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.remote, err
}

func (c *connectedPacketConn) WriteTo(p []byte, _ stdnet.Addr) (int, error) {
	return c.Conn.Write(p)
}

// Write sends on the connected socket. A host quic stack may reach a connected
// packet conn through net.Conn.Write, which would bypass the Morph wrapper's
// WriteTo and skip the UDP prelude, so a wrapped socket's own Write is honored
// before falling back to the underlying connection.
func (c *connectedPacketConn) Write(p []byte) (int, error) {
	if w, ok := c.Conn.(morph.PacketWriter); ok {
		return w.Write(p)
	}
	return c.Conn.Write(p)
}

// nowhereV3QUICConfig builds the Nowhere 3.5 QUIC transport config: the runtime
// memory profile and idle timeout seed the defaults, then the caller's explicit
// values win. A Portal listener passes a gate to start every connection at the
// pre-authentication window.
func nowhereV3QUICConfig(settings nwruntime.Settings, morphOn bool, gate *preAuthGate) *quic.Config {
	config := &quic.Config{
		EnableDatagrams:                true,
		Allow0RTT:                      false,
		KeepAlivePeriod:                0,
		MaxIdleTimeout:                 settings.UDPIdleTimeout,
		MaxIncomingStreams:             nowhereV3MaxIncomingStreams,
		MaxIncomingUniStreams:          nowhereV3MaxIncomingStreams,
		InitialStreamReceiveWindow:     settings.Profile.Stream,
		MaxStreamReceiveWindow:         settings.Profile.Stream,
		InitialConnectionReceiveWindow: settings.Profile.Connection,
		MaxConnectionReceiveWindow:     settings.Profile.Connection,
	}
	if gate != nil {
		config.InitialConnectionReceiveWindow = nwruntime.PreAuthConnWindow
		config.AllowConnectionWindowIncrease = gate.allow
	}
	if morphOn {
		// Morph seals every datagram with a 12-byte nonce below QUIC. Pin the
		// packet size at the QUIC minimum and skip path-MTU discovery so the
		// UDP payload stays inside a 1212-byte path instead of growing to the
		// link MTU and getting IP-fragmented.
		config.DisablePathMTUDiscovery = true
		config.InitialPacketSize = 1200
	}
	return config
}

// dialNowhereV3QUICCarrier opens the QUIC carrier for the Vector/Egress client.
// Morph seals the packet socket below QUIC on the host side; the TLS config
// already pins TLS 1.3 and ALPN nw3 with session resumption disabled.
func dialNowhereV3QUICCarrier(ctx context.Context, dial func(context.Context, string) (stdnet.PacketConn, stdnet.Addr, error), addr string, tlsConfig *tls.Config, keys *morph.Keys) (qio.Conn, error) {
	packetConn, remote, err := dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	if keys != nil {
		wrapped, wrapErr := morph.WrapPacketConn(packetConn, *keys, true)
		if wrapErr != nil {
			_ = packetConn.Close()
			return nil, wrapErr
		}
		packetConn = wrapped
	}
	settings, err := nwruntime.Load("", false)
	if err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	tr := &quic.Transport{Conn: packetConn, DisableGSO: true}
	qconn, err := tr.Dial(ctx, remote, tlsConfig.Clone(), nowhereV3QUICConfig(settings, keys != nil, nil))
	if err != nil {
		_ = tr.Close()
		_ = packetConn.Close()
		return nil, err
	}
	context.AfterFunc(qconn.Context(), func() {
		_ = tr.Close()
		_ = packetConn.Close()
	})
	return newQIOConn(qconn), nil
}

// dialNowhereV3TLSCarrier opens the raw TLS-over-TCP carrier towards a Portal.
// The vendored Vector/Egress derives the Morph keys, wraps the socket below TLS
// and performs the TLS 1.3 handshake itself, so this dialer only opens TCP.
func dialNowhereV3TLSCarrier(ctx context.Context, dial func(context.Context, string) (stdnet.Conn, error), addr string) (stdnet.Conn, error) {
	return dial(ctx, addr)
}

// listenNowhereV3QUIC starts the non-Early QUIC listener for the Portal. Morph
// seals the listening socket below QUIC when enabled.
func listenNowhereV3QUIC(ctx context.Context, packetConn stdnet.PacketConn, tlsConfig *tls.Config, keys *morph.Keys) (qio.Listener, error) {
	if keys != nil {
		wrapped, wrapErr := morph.WrapPacketConn(packetConn, *keys, false)
		if wrapErr != nil {
			_ = packetConn.Close()
			return nil, wrapErr
		}
		packetConn = wrapped
	}
	settings, err := nwruntime.Load("", false)
	if err != nil {
		_ = packetConn.Close()
		return nil, err
	}
	gate := newPreAuthGate()
	tr := &quic.Transport{Conn: packetConn, DisableGSO: true}
	listener, err := tr.Listen(tlsConfig, nowhereV3QUICConfig(settings, keys != nil, gate))
	if err != nil {
		_ = tr.Close()
		_ = packetConn.Close()
		return nil, err
	}
	ql := &qioListener{listener: listener, tr: tr, gate: gate}
	ready := make(chan struct{})
	ql.stopCtx = context.AfterFunc(ctx, func() {
		<-ready
		_ = ql.Close()
	})
	close(ready)
	return ql, nil
}

// udpCarrierSocket opens the listening UDP socket the QUIC carrier needs.
func udpCarrierSocket(ctx context.Context, addr *stdnet.UDPAddr, sockopt *internet.SocketConfig) (stdnet.PacketConn, error) {
	return internet.ListenSystemPacket(ctx, addr, sockopt)
}
