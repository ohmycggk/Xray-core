# Nowhere Egress inbound

Protocol name: `nowhere-egress`. This is the Nowhere 3 exit bridge. It does not listen for Nowhere traffic. It dials a Portal that is in exit mode over QUIC or TLS, registers as one of that Portal's exits, and serves the flows the Portal opens through local Xray routing.

On the Portal, use an inbound `nowhere` with `egress: true` and a `net` matching this side. The Portal keeps one FIFO of registrations: a QUIC registration returns to the tail after each flow and keeps serving, while a TLS registration carries exactly one flow, so the TLS side keeps a standby pool in step with demand. See the [Nowhere inbound](nowhere.md).

```json
{
  "tag": "nw3-egress",
  "listen": "127.0.0.1",
  "port": 1,
  "protocol": "nowhere-egress",
  "settings": {
    "address": "203.0.113.10",
    "port": 443,
    "password": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
    "net": "udp",
    "allowInsecure": true
  }
}
```

The Xray inbound object still requires `listen` and `port`. This protocol declares no listen network, so that address is not bound and any value is fine. The Portal address and port belong in `settings`.

## Fields

| Field | Required | Description |
| --- | --- | --- |
| `address` | Yes | Portal address, an IP or a domain |
| `port` | Yes | Portal port |
| `password` | Yes | Exactly 32 lowercase hexadecimal characters (`[0-9a-f]{32}`), used as raw text. Must match the Portal |
| `net` | No | Carrier towards the Portal: `udp` (QUIC) or `tcp` (TLS). Omitted means `udp`, so existing configurations keep dialing over QUIC. Must match a carrier the Portal has enabled |
| `morph` | No | Key transform under the carrier (under QUIC, or under TLS). Omitted means `true`. Not negotiated; must match the Portal |
| `cipher` | No | Nowhere 3.5 Morph cipher: `chacha` (default) or `aes`. Validated even when `morph` is off. Must match the Portal |
| `grade` | No | Nowhere 3.5 Morph masking grade: `full` (default) or `core`. Validated even when `morph` is off. Must match the Portal |
| `serverName` | No | TLS verification name. If omitted and `address` is a domain, `address` is used. An IP `address` is not copied in |
| `pin` | No | SHA-256 of the leaf certificate, 64 lowercase hex characters. `none` or omitted disables pinning. When set, the pin overrides certificate-chain and name checks |
| `allowInsecure` | No | Skip certificate-chain and name checks. Required for a self-signed certificate when `pin` is not set |

There is no `alpn`. ALPN is fixed to `nw3`, and the protocol performs its own TLS 1.3 on both carriers. When `morph` is enabled, `NOW_MORPH_TCP_PRELUDE` (for `net: "tcp"`) or `NOW_MORPH_UDP_PRELUDE` (for `net: "udp"`, default `fade`) is validated for the active carrier at startup.

## Registration and routing

A Portal whose pending registration set is full answers BUSY. This side waits 3 seconds and retries; it does not preempt the exits already registered. After the registration drops, it waits 3 seconds and dials again, so a restarted Portal is picked up without operator action.

Registered flows enter local routing. This inbound has no `userLevel`; the flow policy level is `0`. `sniffing` on this inbound is not read.

The connection to the Portal is a system dial on either carrier. The kernel chooses the source address. `streamSettings.sockopt` and `sendThrough` on this inbound do not apply to that connection. `streamSettings` may be omitted. If set, keep `network` at `tcp` and `security` at `none`.

On the Portal, write `listen` as an IP. An omitted or non-IP `listen` makes QUIC bind `0.0.0.0`, and the Portal `port` must not be `0`.

When the Portal has no `certificates`, each start replaces the in-memory self-signed certificate (ECDSA P-256, DNS `nowhere.local`). At log level `info` the Portal prints `nowhere TLS certificate SHA-256 fingerprint:`. Put that value in `pin`. For an existing certificate file:

```bash
openssl x509 -in server.crt -outform DER | sha256sum
```

Uppercase hex is rejected.
