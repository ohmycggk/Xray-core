package nowhere

import (
	"context"
	"crypto/tls"
	goerrors "errors"
	stdnet "net"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/nowhere/core/egress"
	"github.com/xtls/xray-core/proxy/nowhere/core/morph"
	"github.com/xtls/xray-core/proxy/nowhere/core/qio"
	nwruntime "github.com/xtls/xray-core/proxy/nowhere/core/runtime"
	"github.com/xtls/xray-core/proxy/nowhere/core/wire"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// nowhereEgressReconnectDelay matches the reference CLI: a dropped
// registration waits three seconds before the host dials the Portal again.
const nowhereEgressReconnectDelay = 3 * time.Second

// EgressServer is the Nowhere 3 Egress client. It never listens: it dials the
// Portal over QUIC or TLS, registers as one of that Portal's exits, and serves
// the flows the Portal opens through the Xray dispatcher. A QUIC registration
// stays claimable and carries many flows; a TLS registration carries exactly
// one flow, so the TLS side keeps a standby pool in step with demand. A Portal
// whose pending set is full answers BUSY, and this inbound keeps retrying
// without preempting the exits already registered.
type EgressServer struct {
	config *EgressConfig
	ctx    context.Context

	dialQUIC         func(ctx context.Context) (qio.Conn, error)
	dialTCP          func(ctx context.Context, addr string) (stdnet.Conn, error)
	upstream         *nw3Upstream
	morph            bool
	morphCipher      morph.Cipher
	morphGrade       morph.Grade
	portalAddr       string
	tlsConfig        *tls.Config
	datagramOverhead int

	lifecycleMu sync.Mutex
	closed      bool
	runCtx      context.Context
	cancelRun   context.CancelFunc
	done        chan struct{}

	closeOnce sync.Once
}

// NewEgressServer builds the Nowhere 3 Egress inbound.
func NewEgressServer(ctx context.Context, config *EgressConfig) (*EgressServer, error) {
	if config == nil || config.GetPassword() == "" {
		return nil, errors.New("nowhere: missing password")
	}
	if err := wire.ValidateServiceKey(config.GetPassword()); err != nil {
		return nil, errors.New("nowhere: egress key").Base(err)
	}
	if config.GetAddress() == "" || config.GetPort() == 0 {
		return nil, errors.New("nowhere: missing server")
	}
	// An omitted net is QUIC, the Nowhere 3 egress default, so existing
	// configurations keep dialing over UDP. nowhereV3Net maps an omitted value
	// to the Portal listener default (tcp), so the egress default is applied
	// before that resolution.
	requestedNet := config.GetNet()
	if requestedNet == "" {
		requestedNet = nowhereV3NetUDP
	}
	netName, err := nowhereV3Net(requestedNet)
	if err != nil {
		return nil, errors.New("nowhere: egress net").Base(err)
	}
	morphCipher, err := nowhereV3MorphCipher(config.GetCipher())
	if err != nil {
		return nil, errors.New("nowhere: cipher").Base(err)
	}
	morphGrade, err := nowhereV3MorphGrade(config.GetGrade())
	if err != nil {
		return nil, errors.New("nowhere: grade").Base(err)
	}
	morphOn := resolveNowhereMorph(config.Morph, StackNw3)
	// Validate Nowhere 3.5 runtime env settings at construction time so a typo
	// fails config load instead of looping forever in run().
	if _, err := nwruntime.Load(config.GetPassword(), morphOn && netName == nowhereV3NetUDP); err != nil {
		return nil, errors.New("nowhere: egress runtime").Base(err)
	}
	if morphOn && netName == nowhereV3NetTCP {
		if err := morph.ValidateTCPPreludeEnv(); err != nil {
			return nil, errors.New("nowhere: egress runtime").Base(err)
		}
	}
	v := core.MustFromContext(ctx)
	raw := v.GetFeature(routing.DispatcherType())
	dispatcher, _ := raw.(routing.Dispatcher)
	if dispatcher == nil {
		return nil, errors.New("nowhere: dispatcher is not available")
	}
	tag := ""
	if inbound := session.InboundFromContext(ctx); inbound != nil {
		tag = inbound.Tag
	}
	// The Portal connection itself uses the system-selected source address; the
	// exit dials toward targets stay with the dispatcher.
	tlsConfig, err := buildNowhereV3EgressTLS(config)
	if err != nil {
		return nil, err
	}
	morphKeys, err := nowhereV3DeriveMorphKeys(config.GetPassword(), morphCipher, morphGrade, morphOn && netName == nowhereV3NetUDP)
	if err != nil {
		return nil, errors.New("nowhere: morph keys").Base(err)
	}
	endpoint := &Endpoint{
		Address: config.GetAddress(),
		Port:    config.GetPort(),
	}
	carrierDialer := xrayDialer{system: true}
	server := &EgressServer{
		config:           config,
		ctx:              ctx,
		upstream:         &nw3Upstream{dispatcher: dispatcher, tag: tag},
		morph:            morphOn,
		morphCipher:      morphCipher,
		morphGrade:       morphGrade,
		portalAddr:       endpoint.hostport(),
		tlsConfig:        tlsConfig,
		datagramOverhead: nowhereV3DatagramOverhead(morphOn, netName),
	}
	if netName == nowhereV3NetUDP {
		server.dialQUIC = func(dialCtx context.Context) (qio.Conn, error) {
			return dialNowhereV3QUICCarrier(dialCtx, carrierDialer.DialPacket, endpoint.hostport(), tlsConfig, morphKeys)
		}
	} else {
		// The vendored Egress derives the Morph keys, wraps the socket below
		// TLS and performs the TLS 1.3 handshake itself.
		server.dialTCP = carrierDialer.DialTCP
	}
	return server, nil
}

func (s *EgressServer) Network() []xnet.Network { return nil }

func (s *EgressServer) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	return errors.New("nowhere: egress does not accept inbound connections")
}

// Start launches the registration loop. The loop owns the registration:
// egress.Run dials the Portal over the configured carrier and serves flows
// until the connection drops (QUIC) or the TLS supervisor stops. Every stop
// returns here, waits out the cooldown, and dials again, so a restarted Portal
// is picked up without operator action. The core owns the per-carrier retry
// loops, so this loop mostly sees construction errors.
func (s *EgressServer) Start() error {
	s.lifecycleMu.Lock()
	if s.closed {
		s.lifecycleMu.Unlock()
		return stdnet.ErrClosed
	}
	if s.cancelRun != nil {
		s.lifecycleMu.Unlock()
		return nil
	}
	runCtx, cancelRun := context.WithCancel(s.ctx)
	done := make(chan struct{})
	s.runCtx = runCtx
	s.cancelRun = cancelRun
	s.done = done
	s.lifecycleMu.Unlock()
	go func() {
		defer close(done)
		s.run(runCtx)
	}()
	return nil
}

func (s *EgressServer) run(ctx context.Context) {
	for {
		err := egress.Run(ctx, egress.Config{
			SharedKey:        s.config.GetPassword(),
			Morph:            s.morph,
			MorphCipher:      s.morphCipher,
			MorphGrade:       s.morphGrade,
			PortalAddr:       s.portalAddr,
			TLS:              s.tlsConfig,
			DialQUIC:         s.dialQUIC,
			DialTCP:          s.dialTCP,
			Upstream:         s.upstream,
			DatagramOverhead: s.datagramOverhead,
		})
		if ctx.Err() != nil {
			return
		}
		switch {
		case goerrors.Is(err, egress.ErrBusy):
			errors.LogWarning(context.Background(), "nowhere egress: portal pending set is full; retrying")
		case err != nil:
			errors.LogWarning(context.Background(), "nowhere egress: registration dropped: ", err)
		default:
			errors.LogWarning(context.Background(), "nowhere egress: registration closed; reconnecting")
		}
		timer := time.NewTimer(nowhereEgressReconnectDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (s *EgressServer) Close() error {
	s.closeOnce.Do(func() {
		s.lifecycleMu.Lock()
		s.closed = true
		cancelRun := s.cancelRun
		done := s.done
		s.lifecycleMu.Unlock()
		if cancelRun != nil {
			cancelRun()
		}
		if done != nil {
			<-done
		}
	})
	return nil
}

var (
	_ common.Runnable = (*EgressServer)(nil)
	_ common.Closable = (*EgressServer)(nil)
)

func init() {
	common.Must(common.RegisterConfig((*EgressConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewEgressServer(ctx, config.(*EgressConfig))
	}))
}

// buildNowhereV3EgressTLS produces the client config the Egress uses for its
// Portal connection: TLS 1.3, ALPN nw3, and the same trust rules as the Vector.
func buildNowhereV3EgressTLS(config *EgressConfig) (*tls.Config, error) {
	ep := &Endpoint{
		Address:       config.GetAddress(),
		Port:          config.GetPort(),
		ServerName:    config.GetServerName(),
		Pin:           config.GetPin(),
		AllowInsecure: config.GetAllowInsecure(),
	}
	return buildNowhereV3ClientTLS(ep)
}
