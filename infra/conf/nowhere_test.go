package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/nowhere"
)

func TestNowhereJSONConfig(t *testing.T) {
	raw := []byte(`{
		"address": "example.com",
		"port": 443,
		"password": "secret",
		"alpn": "nw2",
		"up": "tcp",
		"down": "udp",
		"mux": true,
		"serverName": "example.com",
		"allowInsecure": true
	}`)
	client := new(conf.NowhereClientConfig)
	if err := json.Unmarshal(raw, client); err != nil {
		t.Fatal(err)
	}
	built, err := client.Build()
	if err != nil {
		t.Fatal(err)
	}
	config := built.(*nowhere.ClientConfig)
	if config.Endpoint.GetAddress() != "example.com" || config.Endpoint.GetPort() != 443 {
		t.Fatalf("endpoint = %+v", config.Endpoint)
	}
	if !config.Endpoint.GetMux() || config.Endpoint.GetDown() != "udp" {
		t.Fatalf("policy = up %s down %s mux %v", config.Endpoint.GetUp(), config.Endpoint.GetDown(), config.Endpoint.GetMux())
	}

	serverRaw := []byte(`{"password":"0123456789abcdef0123456789abcdef","alpn":"nw2","networks":["tcp"],"morph":true}`)
	server := new(conf.NowhereServerConfig)
	if err := json.Unmarshal(serverRaw, server); err != nil {
		t.Fatal(err)
	}
	serverBuilt, err := server.Build()
	if err != nil {
		t.Fatal(err)
	}
	if !serverBuilt.(*nowhere.ServerConfig).GetMorph() {
		t.Fatal("expected morph")
	}
}

// TestNowhereJSONConfigDefaultsToNw3 covers the new default: an endpoint with
// no alpn runs Nowhere 3, so the strict 32-character lowercase-hex key rule
// applies and an explicit "nw3" behaves the same.
func TestNowhereJSONConfigDefaultsToNw3(t *testing.T) {
	for name, raw := range map[string]string{
		"omitted":  `{"address":"example.com","port":443,"password":"` + nw3Key + `"}`,
		"explicit": `{"address":"example.com","port":443,"password":"` + nw3Key + `","alpn":"nw3"}`,
	} {
		t.Run(name, func(t *testing.T) {
			client := new(conf.NowhereClientConfig)
			if err := json.Unmarshal([]byte(raw), client); err != nil {
				t.Fatal(err)
			}
			built, err := client.Build()
			if err != nil {
				t.Fatalf("nw3 endpoint rejected: %v", err)
			}
			if got := built.(*nowhere.ClientConfig).GetEndpoint().GetAlpn(); got != "" && got != "nw3" {
				t.Fatalf("alpn = %q", got)
			}
			// net is a Nowhere 3 field and must reach the protobuf message.
			withNet := new(conf.NowhereClientConfig)
			if err := json.Unmarshal([]byte(`{"address":"example.com","port":443,"password":"`+nw3Key+`","net":"udp"}`), withNet); err != nil {
				t.Fatal(err)
			}
			netBuilt, err := withNet.Build()
			if err != nil {
				t.Fatalf("nw3 endpoint with net rejected: %v", err)
			}
			if got := netBuilt.(*nowhere.ClientConfig).GetEndpoint().GetNet(); got != "udp" {
				t.Fatalf("net = %q", got)
			}
		})
	}
	// The lenient nw2 secret is not a Nowhere 3 key, so the default stack
	// rejects it.
	client := new(conf.NowhereClientConfig)
	if err := json.Unmarshal([]byte(`{"address":"example.com","port":443,"password":"secret"}`), client); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Build(); err == nil {
		t.Fatal("expected nw3 key rejection")
	}
}

// nw3Key is a valid Nowhere 3 service key: exactly 32 lowercase hex characters.
const nw3Key = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"

func TestNowhereJSONConfigRejectsMixCarrier(t *testing.T) {
	raw := []byte(`{"address":"example.com","port":443,"password":"secret","alpn":"nw2","up":"tcp","down":"mix"}`)
	client := new(conf.NowhereClientConfig)
	if err := json.Unmarshal(raw, client); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Build(); err == nil {
		t.Fatal("expected mix carrier rejection")
	}
}

// portalKey is a valid 32-character lowercase-hex Portal shared key.
const portalKey = "0123456789abcdef0123456789abcdef"

func TestNowhereJSONConfigPortalKeyAdmission(t *testing.T) {
	accepted := []string{
		portalKey,               // exactly 32
		portalKey + portalKey,   // exactly 64
		strings.Repeat("a", 33), // odd length inside the 32-64 window
		strings.Repeat("a", 32), // exactly 32
		strings.Repeat("f", 64), // exactly 64
	}
	for _, key := range accepted {
		server := new(conf.NowhereServerConfig)
		if err := json.Unmarshal([]byte(`{"password":"`+key+`","alpn":"nw2"}`), server); err != nil {
			t.Fatal(err)
		}
		if _, err := server.Build(); err != nil {
			t.Fatalf("key %q rejected: %v", key, err)
		}
	}

	rejected := []struct {
		name string
		key  string
	}{
		{"too short", "0123456789abcdef0123456789abcde"}, // 31
		{"too long", strings.Repeat("a", 65)},            // 65
		{"uppercase", strings.Repeat("A", 32)},           // not lowercase hex
		{"non hex", strings.Repeat("g", 32)},             // not hex at all
		{"short client-style secret", "secret"},          // 1-255 byte client key
	}
	for _, tc := range rejected {
		server := new(conf.NowhereServerConfig)
		if err := json.Unmarshal([]byte(`{"password":"`+tc.key+`","alpn":"nw2"}`), server); err != nil {
			t.Fatal(err)
		}
		if _, err := server.Build(); err == nil {
			t.Fatalf("%s: expected portal key rejection", tc.name)
		}
	}
}

func TestNowhereJSONConfigNextHopKeyAdmission(t *testing.T) {
	raw := []byte(`{
		"password":"` + portalKey + `",
		"alpn":"nw2",
		"networks":["tcp"],
		"next":{"address":"example.com","port":443,"password":"secret"}
	}`)
	server := new(conf.NowhereServerConfig)
	if err := json.Unmarshal(raw, server); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Build(); err == nil {
		t.Fatal("expected next-hop key rejection")
	}

	raw = []byte(`{
		"password":"` + portalKey + `",
		"alpn":"nw2",
		"networks":["tcp"],
		"next":{"address":"example.com","port":443,"password":"` + portalKey + `"}
	}`)
	server = new(conf.NowhereServerConfig)
	if err := json.Unmarshal(raw, server); err != nil {
		t.Fatal(err)
	}
	built, err := server.Build()
	if err != nil {
		t.Fatal(err)
	}
	if built.(*nowhere.ServerConfig).GetNext().GetPassword() != portalKey {
		t.Fatal("next hop password mismatch")
	}
}

func TestNowhereJSONConfigClientKeyStaysLenient(t *testing.T) {
	raw := []byte(`{"address":"example.com","port":443,"password":"secret","alpn":"nw2","up":"tcp","down":"tcp"}`)
	client := new(conf.NowhereClientConfig)
	if err := json.Unmarshal(raw, client); err != nil {
		t.Fatal(err)
	}
	built, err := client.Build()
	if err != nil {
		t.Fatalf("client key must stay lenient: %v", err)
	}
	if built.(*nowhere.ClientConfig).GetEndpoint().GetPassword() != "secret" {
		t.Fatal("client password mismatch")
	}
}

func TestNowhereJSONConfigDialPolicy(t *testing.T) {
	cases := []struct {
		name      string
		dial4     string
		dial6     string
		wantError bool
	}{
		{name: "unset"},
		{name: "auto", dial4: "auto", dial6: "auto"},
		{name: "ipv4", dial4: "127.0.0.1"},
		{name: "ipv6", dial6: "::1"},
		{name: "both", dial4: "127.0.0.1", dial6: "::1"},
		{name: "dial4 not ipv4", dial4: "::1", wantError: true},
		{name: "dial6 not ipv6", dial6: "127.0.0.1", wantError: true},
		{name: "dial6 ipv4 mapped", dial6: "::ffff:127.0.0.1", wantError: true},
		{name: "dial4 garbage", dial4: "not-an-ip", wantError: true},
		{name: "dial6 garbage", dial6: "not-an-ip", wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"address":"example.com","port":443,"password":"secret","alpn":"nw2","up":"tcp","down":"tcp"`)
			if tc.dial4 != "" {
				raw = append(raw, []byte(`,"dial4":"`+tc.dial4+`"`)...)
			}
			if tc.dial6 != "" {
				raw = append(raw, []byte(`,"dial6":"`+tc.dial6+`"`)...)
			}
			raw = append(raw, '}')
			client := new(conf.NowhereClientConfig)
			if err := json.Unmarshal(raw, client); err != nil {
				t.Fatal(err)
			}
			_, err := client.Build()
			if tc.wantError {
				if err == nil {
					t.Fatal("expected dial policy rejection")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected rejection: %v", err)
			}
		})
	}
}

func TestNowhereJSONConfigV3MorphCipherGradeAndEgress(t *testing.T) {
	client := new(conf.NowhereClientConfig)
	if err := json.Unmarshal([]byte(`{
		"address": "example.com",
		"port": 443,
		"password": "`+nw3Key+`",
		"net": "udp",
		"morph": true,
		"cipher": "aes",
		"grade": "core"
	}`), client); err != nil {
		t.Fatal(err)
	}
	builtClient, err := client.Build()
	if err != nil {
		t.Fatal(err)
	}
	ep := builtClient.(*nowhere.ClientConfig).GetEndpoint()
	if ep.GetNet() != "udp" || ep.GetCipher() != "aes" || ep.GetGrade() != "core" {
		t.Fatalf("endpoint = net:%q cipher:%q grade:%q", ep.GetNet(), ep.GetCipher(), ep.GetGrade())
	}

	server := new(conf.NowhereServerConfig)
	if err := json.Unmarshal([]byte(`{
		"password": "`+nw3Key+`",
		"net": "tcp",
		"egress": true,
		"morph": false,
		"cipher": "chacha",
		"grade": "core"
	}`), server); err != nil {
		t.Fatal(err)
	}
	builtServer, err := server.Build()
	if err != nil {
		t.Fatal(err)
	}
	sc := builtServer.(*nowhere.ServerConfig)
	if !sc.GetEgress() || sc.GetNet() != "tcp" || sc.GetCipher() != "chacha" || sc.GetGrade() != "core" {
		t.Fatalf("server = egress:%v net:%q cipher:%q grade:%q", sc.GetEgress(), sc.GetNet(), sc.GetCipher(), sc.GetGrade())
	}

	egress := new(conf.NowhereEgressConfig)
	if err := json.Unmarshal([]byte(`{
		"address": "portal.example.com",
		"port": 2080,
		"password": "`+nw3Key+`",
		"net": "tcp",
		"morph": true,
		"cipher": "aes",
		"grade": "core",
		"allowInsecure": true
	}`), egress); err != nil {
		t.Fatal(err)
	}
	builtEgress, err := egress.Build()
	if err != nil {
		t.Fatal(err)
	}
	ec := builtEgress.(*nowhere.EgressConfig)
	if ec.GetNet() != "tcp" || ec.GetCipher() != "aes" || ec.GetGrade() != "core" || !ec.GetMorph() {
		t.Fatalf("egress = net:%q morph:%v cipher:%q grade:%q", ec.GetNet(), ec.GetMorph(), ec.GetCipher(), ec.GetGrade())
	}
}
