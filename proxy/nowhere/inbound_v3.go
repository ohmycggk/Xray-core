package nowhere

import (
	"context"
	"crypto/tls"
	goerrors "errors"
	stdnet "net"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/nowhere/core/morph"
	"github.com/xtls/xray-core/proxy/nowhere/core/portal"
	"github.com/xtls/xray-core/proxy/nowhere/core/qio"
	"github.com/xtls/xray-core/proxy/nowhere/core/wire"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// ServerV3 is the Nowhere 3 Portal. It serves one transport with ALPN nw3 and
// TLS 1.3, applies the Nowhere 3 Morph transform when enabled, and either
// routes authenticated flows through the Xray dispatcher or bridges them to a
// single registered Egress exit (egress mode). The TCP transport is fed by
// Xray's listener through Process; the QUIC transport listens on the same
// address because Nowhere datagrams cannot be demuxed per source.
type ServerV3 struct {
	config      *ServerConfig
	ctx         context.Context
	portal      *portal.Server
	tlsConfig   *tls.Config
	net         string
	morph       bool
	morphCipher morph.Cipher
	morphGrade  morph.Grade
	sharedKey   string
	userLevel   uint32

	listenAddr xnet.Address
	listenPort xnet.Port
	sockopt    *internet.SocketConfig

	tcpConns chan stdnet.Conn

	closing   chan struct{}
	closeOnce sync.Once
	closeErr  error

	lifecycleMu  sync.Mutex
	closed       bool
	started      bool
	serveCancel  context.CancelFunc
	serveDone    chan struct{}
	quicListener qio.Listener
	packetConn   stdnet.PacketConn
}

// NewServerV3 builds the Nowhere 3 Portal inbound. The nw2 inbound keeps its
// own constructor; NewServer dispatches between the two by ALPN.
func NewServerV3(ctx context.Context, config *ServerConfig) (*ServerV3, error) {
	if StackFromALPN(config.GetAlpn()) != StackNw3 {
		return nil, errors.New("nowhere: Nowhere 3 constructor called with the Nowhere 2 stack")
	}
	if config.GetPassword() == "" {
		return nil, errors.New("nowhere: missing password")
	}
	if err := validateNowhereV3Server(config); err != nil {
		return nil, err
	}
	net, err := nowhereV3Net(config.GetNet())
	if err != nil {
		return nil, err
	}
	if err := validateNowhereV3Networks(config.GetNetworks(), net); err != nil {
		return nil, err
	}
	// Since Nowhere 3.3 an exit bridge accepts Egress registrations on both
	// carriers: QUIC registrations stay in a FIFO and serve many flows, TLS
	// registrations carry exactly one flow.
	if err := wire.ValidateServiceKey(config.GetPassword()); err != nil {
		return nil, errors.New("nowhere: portal key").Base(err)
	}
	stream, err := validateRawStream(ctx)
	if err != nil {
		return nil, err
	}
	certs, err := loadServerCertificates(config.GetCertificates())
	if err != nil {
		return nil, err
	}
	tlsConfig := buildNowhereV3ServerTLS(certs)
	// Cipher and grade are Nowhere 3.5 Morph fields. They are validated even
	// when morph is off, so a typo cannot hide until Morph is enabled.
	morphCipher, err := nowhereV3MorphCipher(config.GetCipher())
	if err != nil {
		return nil, errors.New("nowhere: cipher").Base(err)
	}
	morphGrade, err := nowhereV3MorphGrade(config.GetGrade())
	if err != nil {
		return nil, errors.New("nowhere: grade").Base(err)
	}
	morphOn := resolveNowhereMorph(config.Morph, StackNw3)
	var upstream portal.Upstream
	if !config.GetEgress() {
		v := core.MustFromContext(ctx)
		var sniff session.SniffingRequest
		if content := session.ContentFromContext(ctx); content != nil {
			sniff = content.SniffingRequest
		}
		tag := ""
		if inbound := session.InboundFromContext(ctx); inbound != nil {
			tag = inbound.Tag
		}
		raw := v.GetFeature(routing.DispatcherType())
		dispatcher, _ := raw.(routing.Dispatcher)
		if dispatcher == nil {
			return nil, errors.New("nowhere: dispatcher is not available")
		}
		upstream = &nw3Upstream{dispatcher: dispatcher, tag: tag, level: config.GetUserLevel(), sniff: sniff}
	}
	portalServer, err := portal.New(portal.Config{
		SharedKey:        config.GetPassword(),
		Morph:            morphOn,
		MorphCipher:      morphCipher,
		MorphGrade:       morphGrade,
		TLS:              tlsConfig,
		Upstream:         upstream,
		Egress:           config.GetEgress(),
		DatagramOverhead: nowhereV3DatagramOverhead(morphOn, net),
	})
	if err != nil {
		return nil, err
	}

	s := &ServerV3{
		config:      config,
		ctx:         ctx,
		portal:      portalServer,
		tlsConfig:   tlsConfig,
		net:         net,
		morph:       morphOn,
		morphCipher: morphCipher,
		morphGrade:  morphGrade,
		sharedKey:   config.GetPassword(),
		userLevel:   config.GetUserLevel(),
		tcpConns:    make(chan stdnet.Conn, 64),
		closing:     make(chan struct{}),
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		if inbound.Source.Address != nil {
			s.listenAddr = inbound.Source.Address
		}
		s.listenPort = inbound.Source.Port
	}
	if stream != nil {
		s.sockopt = stream.SocketSettings
	}
	return s, nil
}

func (s *ServerV3) Network() []xnet.Network {
	if s.net == nowhereV3NetTCP {
		return []xnet.Network{xnet.Network_TCP}
	}
	// The QUIC transport owns its own UDP socket, so Xray registers no worker.
	return nil
}

func (s *ServerV3) Process(ctx context.Context, network xnet.Network, conn stat.Connection, _ routing.Dispatcher) error {
	if network != xnet.Network_TCP || s.net != nowhereV3NetTCP {
		return errors.New("nowhere: tcp transport is not enabled")
	}
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		inbound.Name = "nowhere"
		inbound.CanSpliceCopy = 3
		if inbound.User == nil {
			inbound.User = &protocol.MemoryUser{Level: s.userLevel}
		}
	}
	// The vendored Portal applies the TCP Morph transform itself; handing it an
	// already-wrapped socket would seal the prelude twice.
	watched := &closeSignalConn{Conn: conn, done: make(chan struct{})}
	select {
	case s.tcpConns <- watched:
	case <-s.closing:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	// The vendored Portal owns the socket once it accepted it; block until the
	// protocol closes it so the TCP worker does not tear the carrier down early.
	select {
	case <-watched.done:
	case <-s.closing:
	case <-ctx.Done():
	}
	return nil
}

func (s *ServerV3) Start() error {
	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		return stdnet.ErrClosed
	}
	if s.started {
		s.lifecycleMu.Unlock()
		return nil
	}
	s.started = true
	serveCtx, serveCancel := context.WithCancel(s.ctx)
	serveDone := make(chan struct{})
	s.serveCancel = serveCancel
	s.serveDone = serveDone
	s.lifecycleMu.Unlock()

	logNowhereV3PortalFingerprint(core.ToBackgroundDetachedContext(s.ctx), s.tlsConfig)
	if s.net == nowhereV3NetTCP {
		go func() {
			defer close(serveDone)
			_ = s.portal.Serve(serveCtx, &pushedListener{addr: s.tcpListenAddr(), conns: s.tcpConns, closed: s.closing})
		}()
		return nil
	}
	rollback := func() {
		serveCancel()
		close(serveDone)
		s.lifecycleMu.Lock()
		s.started = false
		s.serveCancel = nil
		s.serveDone = nil
		s.lifecycleMu.Unlock()
	}
	if s.listenPort == 0 {
		rollback()
		return errors.New("nowhere: quic transport requires an inbound listen port")
	}
	packetConn, err := udpCarrierSocket(core.ToBackgroundDetachedContext(s.ctx), udpListenAddr(s.listenAddr, s.listenPort), s.sockopt)
	if err != nil {
		rollback()
		return errors.New("nowhere: failed to listen QUIC").Base(err)
	}
	keys, err := nowhereV3DeriveMorphKeys(s.sharedKey, s.morphCipher, s.morphGrade, s.morph)
	if err != nil {
		_ = packetConn.Close()
		rollback()
		return errors.New("nowhere: morph keys").Base(err)
	}
	quicListener, err := listenNowhereV3QUIC(serveCtx, packetConn, s.tlsConfig, keys)
	if err != nil {
		_ = packetConn.Close()
		rollback()
		return errors.New("nowhere: failed to listen QUIC").Base(err)
	}
	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		_ = quicListener.Close()
		_ = packetConn.Close()
		close(serveDone)
		return stdnet.ErrClosed
	}
	s.quicListener = quicListener
	s.packetConn = packetConn
	s.lifecycleMu.Unlock()
	go func() {
		defer close(serveDone)
		_ = s.portal.ServeQUIC(serveCtx, quicListener)
	}()
	return nil
}

func (s *ServerV3) Close() error {
	s.closeOnce.Do(func() {
		close(s.closing)
		s.lifecycleMu.Lock()
		s.closed = true
		serveCancel := s.serveCancel
		serveDone := s.serveDone
		quicListener := s.quicListener
		packetConn := s.packetConn
		s.serveCancel = nil
		s.serveDone = nil
		s.quicListener = nil
		s.packetConn = nil
		s.lifecycleMu.Unlock()

		if serveCancel != nil {
			serveCancel()
		}
		var errs []error
		if quicListener != nil {
			if err := quicListener.Close(); err != nil && !goerrors.Is(err, stdnet.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if serveDone != nil {
			<-serveDone
		}
		if packetConn != nil {
			if err := packetConn.Close(); err != nil && !goerrors.Is(err, stdnet.ErrClosed) {
				errs = append(errs, err)
			}
		}
		s.closeErr = errors.Combine(errs...)
	})
	return s.closeErr
}

func (s *ServerV3) tcpListenAddr() stdnet.Addr {
	ip := stdnet.IPv4zero
	if s.listenAddr != nil && s.listenAddr.Family().IsIP() {
		ip = s.listenAddr.IP()
	}
	return &stdnet.TCPAddr{IP: ip, Port: int(s.listenPort)}
}

// pushedListener is the net.Listener view of the TCP transport: connections
// Xray accepted are queued by Process and drained by the vendored Portal.
type pushedListener struct {
	addr   stdnet.Addr
	conns  chan stdnet.Conn
	closed chan struct{}
}

func (l *pushedListener) Accept() (stdnet.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, stdnet.ErrClosed
	}
}

// Close is a no-op: the queued connections belong to Xray's TCP workers, which
// close them through the inbound handler's own lifecycle.
func (l *pushedListener) Close() error { return nil }

func (l *pushedListener) Addr() stdnet.Addr { return l.addr }

var (
	_ proxy.Inbound   = (*ServerV3)(nil)
	_ common.Runnable = (*ServerV3)(nil)
	_ common.Closable = (*ServerV3)(nil)
	_ stdnet.Listener = (*pushedListener)(nil)
)
