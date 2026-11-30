package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/proxy/nowhere"
	"github.com/xtls/xray-core/proxy/nowhere/core/nw2/bundle"
	"github.com/xtls/xray-core/proxy/nowhere/core/wire"
	"google.golang.org/protobuf/proto"
)

type NowhereEndpointConfig struct {
	Address       *Address `json:"address"`
	Port          uint16   `json:"port"`
	Password      string   `json:"password"`
	Up            string   `json:"up"`
	Down          string   `json:"down"`
	Mux           bool     `json:"mux"`
	Morph         *bool    `json:"morph"`
	ServerName    string   `json:"serverName"`
	Pin           string   `json:"pin"`
	AllowInsecure bool     `json:"allowInsecure"`
	Pool          int32    `json:"pool"`
	// ALPN selects the protocol stack: an empty value or "nw3" runs Nowhere 3,
	// which speaks only ALPN nw3, uses exactly one transport, requires a
	// 32-character lowercase hex key, and turns Morph on by default. Any other
	// value keeps the legacy Nowhere 2 stack, which uses the up/down matrix and
	// the negotiated ALPN above. The two stacks share no handshake, so a single
	// endpoint runs exactly one stack and the fields of the other stack are
	// rejected.
	ALPN  string `json:"alpn"`
	Dial4 string `json:"dial4"`
	Dial6 string `json:"dial6"`
	// Net selects the single Nowhere 3 transport: tcp (TLS over TCP) or udp
	// (QUIC). Empty means tcp. It is a Nowhere 3 field: the nw2 stack selects
	// its transports via up/down instead and rejects net.
	Net string `json:"net"`
	// Cipher selects the Nowhere 3.5 Morph cipher: chacha (default) or aes.
	// Validated even when morph is off; Nowhere 2 rejects it.
	Cipher string `json:"cipher"`
	// Grade selects the Nowhere 3.5 Morph masking grade: full (default) or core.
	// Validated even when morph is off; Nowhere 2 rejects it.
	Grade string `json:"grade"`
}

func (c *NowhereEndpointConfig) Build() (*nowhere.Endpoint, error) {
	if c == nil || c.Address == nil || c.Address.Address == nil || c.Port == 0 || c.Password == "" {
		return nil, errors.New("nowhere: endpoint requires address, port, and password")
	}
	stack := nowhere.StackFromALPN(c.ALPN)
	if stack == nowhere.StackNw3 {
		// The Nowhere 3 key is exactly 32 lowercase hex characters; the nw2
		// admission rules below would also accept longer keys nw3 rejects.
		if err := wire.ValidateServiceKey(c.Password); err != nil {
			return nil, errors.New("nowhere: Nowhere 3 key").Base(err)
		}
	} else {
		for _, mode := range []string{c.Up, c.Down} {
			normalized := strings.ToLower(strings.TrimSpace(mode))
			if normalized == "" {
				continue
			}
			if _, err := bundle.ParseCarrierMode(normalized); err != nil {
				return nil, err
			}
		}
		if _, err := nowhere.ParseDialPolicy(c.Dial4, c.Dial6); err != nil {
			return nil, err
		}
	}
	endpoint := &nowhere.Endpoint{
		Address:       c.Address.String(),
		Port:          uint32(c.Port),
		Password:      c.Password,
		Up:            c.Up,
		Down:          c.Down,
		Mux:           c.Mux,
		Morph:         c.Morph,
		ServerName:    c.ServerName,
		Pin:           c.Pin,
		AllowInsecure: c.AllowInsecure,
		Pool:          c.Pool,
		Alpn:          c.ALPN,
		Dial4:         c.Dial4,
		Dial6:         c.Dial6,
		Net:           c.Net,
		Cipher:        c.Cipher,
		Grade:         c.Grade,
	}
	return endpoint, nil
}

type NowhereServerConfig struct {
	Password     string           `json:"password"`
	Networks     []string         `json:"networks"`
	Morph        *bool            `json:"morph"`
	Certificates []*TLSCertConfig `json:"certificates"`
	// ALPN selects the protocol stack: an empty value or "nw3" runs Nowhere 3,
	// which serves ALPN nw3 only, selects its single transport via net, and
	// rejects the nw2-only fields above. Any other value keeps the legacy
	// Nowhere 2 stack, which keeps next chaining and the network list
	// meaningful and negotiates the ALPN above.
	ALPN      string                 `json:"alpn"`
	Next      *NowhereEndpointConfig `json:"next"`
	UserLevel uint32                 `json:"userLevel"`
	// Net selects the single Nowhere 3 transport: tcp (TLS over TCP) or udp
	// (QUIC). Empty means tcp. It is a Nowhere 3 field: the nw2 stack selects
	// its transports via networks instead and rejects net.
	Net string `json:"net"`
	// Egress turns the Nowhere 3 Portal into an exit bridge: it accepts Egress
	// registrations on its carrier (tcp or udp) and forwards every authenticated
	// flow to one of them instead of the local router.
	Egress bool `json:"egress"`
	// Cipher selects the Nowhere 3.5 Morph cipher: chacha (default) or aes.
	// Validated even when morph is off; Nowhere 2 rejects it.
	Cipher string `json:"cipher"`
	// Grade selects the Nowhere 3.5 Morph masking grade: full (default) or core.
	// Validated even when morph is off; Nowhere 2 rejects it.
	Grade string `json:"grade"`
}

func (c *NowhereServerConfig) Build() (proto.Message, error) {
	if c == nil || c.Password == "" {
		return nil, errors.New("nowhere: missing password")
	}
	stack := nowhere.StackFromALPN(c.ALPN)
	if stack == nowhere.StackNw3 {
		if err := wire.ValidateServiceKey(c.Password); err != nil {
			return nil, errors.New("nowhere: Nowhere 3 portal key").Base(err)
		}
	} else if err := validatePortalKey("Portal listener", c.Password); err != nil {
		return nil, err
	}
	config := &nowhere.ServerConfig{
		Password:  c.Password,
		Networks:  append([]string(nil), c.Networks...),
		Morph:     c.Morph,
		Alpn:      c.ALPN,
		UserLevel: c.UserLevel,
		Net:       c.Net,
		Egress:    c.Egress,
		Cipher:    c.Cipher,
		Grade:     c.Grade,
	}
	for _, cert := range c.Certificates {
		built, err := cert.Build()
		if err != nil {
			return nil, errors.New("nowhere: invalid certificate").Base(err)
		}
		config.Certificates = append(config.Certificates, &nowhere.Certificate{
			Certificate: built.Certificate,
			Key:         built.Key,
		})
	}
	if c.Next != nil {
		if stack == nowhere.StackNw3 {
			return nil, errors.New("nowhere: Nowhere 3 does not support next chaining")
		}
		if err := validatePortalKey("Portal next endpoint", c.Next.Password); err != nil {
			return nil, err
		}
		next, err := c.Next.Build()
		if err != nil {
			return nil, err
		}
		config.Next = next
	}
	return config, nil
}

// NowhereEgressConfig is the Nowhere 3 Egress client. It never listens: it dials
// a Nowhere 3 Portal over QUIC or TLS, registers as one of the Portal's exits,
// and serves the flows the Portal opens through the local router.
type NowhereEgressConfig struct {
	Address       *Address `json:"address"`
	Port          uint16   `json:"port"`
	Password      string   `json:"password"`
	ServerName    string   `json:"serverName"`
	Pin           string   `json:"pin"`
	AllowInsecure bool     `json:"allowInsecure"`
	// Net selects the carrier towards the Portal: udp (QUIC, the default) or
	// tcp (TLS).
	Net string `json:"net"`
	// Morph seals the socket below the carrier (QUIC or TLS). Unset means on,
	// which is the Nowhere 3 default.
	Morph *bool `json:"morph"`
	// Cipher selects the Nowhere 3.5 Morph cipher: chacha (default) or aes.
	// Validated even when morph is off.
	Cipher string `json:"cipher"`
	// Grade selects the Nowhere 3.5 Morph masking grade: full (default) or core.
	// Validated even when morph is off.
	Grade string `json:"grade"`
}

func (c *NowhereEgressConfig) Build() (proto.Message, error) {
	if c == nil || c.Address == nil || c.Address.Address == nil || c.Port == 0 || c.Password == "" {
		return nil, errors.New("nowhere: egress requires address, port, and password")
	}
	if err := wire.ValidateServiceKey(c.Password); err != nil {
		return nil, errors.New("nowhere: Nowhere 3 egress key").Base(err)
	}
	return &nowhere.EgressConfig{
		Address:       c.Address.String(),
		Port:          uint32(c.Port),
		Password:      c.Password,
		ServerName:    c.ServerName,
		Pin:           c.Pin,
		AllowInsecure: c.AllowInsecure,
		Net:           c.Net,
		Morph:         c.Morph,
		Cipher:        c.Cipher,
		Grade:         c.Grade,
	}, nil
}

// Portal key admission bounds: the Nowhere 2.2 Portal shared key is 32-64
// lowercase hexadecimal characters after URL percent-decoding. Odd lengths are
// allowed; the bytes are used directly without hex decoding.
const (
	portalKeyMinLen = 32
	portalKeyMaxLen = 64
)

// validatePortalKey enforces the Portal shared-key rule. JSON configuration
// already carries the percent-decoded value, so no second decoding is applied.
// Client-side keys stay lenient (1-255 decoded bytes) and are bounded by
// wire.NewCredentials instead.
func validatePortalKey(context, key string) error {
	if len(key) < portalKeyMinLen || len(key) > portalKeyMaxLen {
		return errors.New("nowhere: ", context, ": shared key must be 32-64 lowercase hexadecimal characters; use nowhere generate-key")
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return errors.New("nowhere: ", context, ": shared key must be 32-64 lowercase hexadecimal characters; use nowhere generate-key")
		}
	}
	return nil
}

type NowhereClientConfig struct {
	NowhereEndpointConfig
	UserLevel uint32 `json:"userLevel"`
}

func (c *NowhereClientConfig) Build() (proto.Message, error) {
	endpoint, err := c.NowhereEndpointConfig.Build()
	if err != nil {
		return nil, err
	}
	return &nowhere.ClientConfig{Endpoint: endpoint, UserLevel: c.UserLevel}, nil
}
