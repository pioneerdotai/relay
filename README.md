# Pioneer Relay

Pioneer Relay is an open-source fork of `rathole` focused on SaaS-style
reverse tunnels. The goal is to keep rathole's raw TCP performance model while
adding primitives needed by ngrok-like products: a relay registry, exact
hostname routing and token-hash based tunnel authentication.

The upstream rathole server/client mode is still available. The new `[relay]`
mode is intended for deployments where users get a public URL such as
`https://utuWcUQps7w0.getpioneer.dev` and a high-entropy `token`, while the
relay stores only `token_hash`.

Treat `token_hash` as a relay-side secret verifier. It avoids storing the raw
token, but the registry is still sensitive operational config.

Current relay MVP:

- raw TCP control/data channels; no WebSocket transport in the relay path
- one global ingress listener instead of one public port per user
- exact control hostname registry and optional dedicated App View hosts
- `token_hash = "sha256:<hex>"` on the relay, raw `token` on the client
- `auth = "token_hash"` selects a tunnel by key; client service names are local labels
- no slow hash step in the relay path

Generate a relay token hash:

```bash
./rathole --hash-token '<512-bit-token>'
```

Relay server example:

```toml
[relay]
control_addr = "0.0.0.0:2333"
ingress_addr = "127.0.0.1:8080"

[[relay.tunnels]]
id = "pioneer_gateway"
url = "https://utuWcUQps7w0.getpioneer.dev"
token_hash = "sha256:97152d671dadd150bc531cc5f5786bedce03250ef09fb1fa11f33b0bf865c8b1"
```

Gateway/client example:

```toml
[client]
remote_addr = "relay-eu-west-1.getpioneer.dev:2333"

[client.services.pioneer_gateway]
auth = "token_hash"
token = "replace-with-512-bit-token"
local_addr = "127.0.0.1:17878"
```

With `auth = "token_hash"`, clients can use the same local service name. The key selects the tunnel; `relay.tunnels.id` remains an
internal registry name and does not need to match the client. Each tunnel must
have a distinct key. Existing registry files and stored token hashes need no
migration unless they reuse a key across tunnels (now rejected as ambiguous).

The client sends a public routing id, computed as
`SHA256("relay/token-routing/v1\0" || SHA256(token))`, where `\0` is one
zero byte. This id is **not** the stored token hash. Sending the stored hash would
expose a credential capable of generating authentication responses. After lookup,
the relay still verifies the response to a fresh random challenge before accepting
the connection. Lookup uses a hash index rather than scanning registered keys.

Relay and its clients must be updated together. The existing `auth = "token_hash"`
mode and `ControlChannelHello` now use the token routing id in place of the
service-name digest. There is no service-name lookup or fallback in Relay.
Older clients cannot authenticate to the updated Relay.

Put an HTTPS edge such as nginx/Caddy in front of `ingress_addr` and preserve
the `Host` header. The relay routes by exact hostname and then forwards the
connection over rathole data channels.

For a single-origin Pioneer Gateway deployment with a custom public prefix,
see [`examples/relay/pioneer-nginx.conf`](examples/relay/pioneer-nginx.conf).
It keeps root WSS and `/storage/...` on one tunnel, strips only the configured
public prefix, disables response/request buffering for streams, replaces the
forwarded client address, removes Cookie, and redacts view-grant paths in its
access-log projection. It is a static template, not an active configuration.

### Dedicated App Views on the managed Relay

The user's Gateway address stays `https://<relay-id>.getpioneer.dev`.
An isolated client can open
`https://<relay-id>--<installation-label>.apps.getpioneer.dev` through the same
authenticated tunnel. The installation label is lower-case RFC 4648 base32
without padding, encoded from the case-sensitive installation ID. The Relay
accepts one label of at most 63 bytes. Relay IDs for this feature are at most
27 characters and cannot contain `--`, leaving room for the 34 characters of
a 21-byte installation ID. Other control hostnames retain exact routing.

1. In the existing `getpioneer.dev` DNS zone, point
   `*.apps.getpioneer.dev` at the HTTPS edge that fronts the Relay ingress.
   Issue a wildcard certificate for that name via DNS-01. Publish the explicit
   wildcard before creating the challenge record so resolution does not depend
   on synthesis from the parent wildcard. If the apps apex itself serves a
   Gateway, preserve its address with an explicit record.
2. Add the App View TLS virtual host from the nginx example. Preserve the
   original Host, root paths, cookies and WebSocket upgrades. Keep existing
   control virtual hosts, including the apps apex. If any existing control
   host is below the apps apex, retain an exact TLS virtual host for it so it
   takes precedence over the new wildcard. Keep Relay
   ingress private and avoid pooling upstream connections across authorities.
   Suppress request URL and cookie logging for the apps zone at every edge.
   Keep control credentials in host-only cookies if the edge uses cookies.
   On the control virtual hosts, overwrite or strip client-supplied forwarding
   headers before enabling Gateway's proxy trust.
3. Set `app_view_domain = "apps.getpioneer.dev"` in `[relay]` and restart
   the Relay. The app prefix index comes from configured control URLs and
   uses the same active authenticated tunnel as the corresponding control host.
4. Enable `gateway.relay_app_views` in the Gateway deployment after the edge
   and Relay are ready. Trust the tunnel's local peer (normally
   `127.0.0.1`) via `gateway.trusted_proxy_peers` and deploy a Pioneer client
   with the Relay App View negotiation. Older clients and Gateways using
   the default settings continue to use their existing App View transport.

Relay selects the tunnel once when admitting the ingress connection. The
subsequent byte stream uses the existing raw data channel, including upgrades.
The app authority never enters the Relay's own media route.

## Upstream rathole

![rathole-logo](./docs/img/rathole-logo.png)

[![GitHub stars](https://img.shields.io/github/stars/rapiz1/rathole)](https://github.com/rapiz1/rathole/stargazers)
[![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/rapiz1/rathole)](https://github.com/rapiz1/rathole/releases)
![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/rapiz1/rathole/rust.yml?branch=main)
[![GitHub all releases](https://img.shields.io/github/downloads/rapiz1/rathole/total)](https://github.com/rapiz1/rathole/releases)
[![Docker Pulls](https://img.shields.io/docker/pulls/rapiz1/rathole)](https://hub.docker.com/r/rapiz1/rathole)
[![Join the chat at https://gitter.im/rapiz1/rathole](https://badges.gitter.im/rapiz1/rathole.svg)](https://gitter.im/rapiz1/rathole?utm_source=badge&utm_medium=badge&utm_campaign=pr-badge&utm_content=badge)

[English](README.md) | [简体中文](README-zh.md)

A secure, stable and high-performance reverse proxy for NAT traversal, written in Rust

rathole, like [frp](https://github.com/fatedier/frp) and [ngrok](https://github.com/inconshreveable/ngrok), can help to expose the service on the device behind the NAT to the Internet, via a server with a public IP.

<!-- TOC -->

- [Pioneer Relay](#pioneer-relay)
  - [Upstream rathole](#upstream-rathole)
  - [Features](#features)
  - [Quickstart](#quickstart)
  - [Configuration](#configuration)
    - [Logging](#logging)
    - [Tuning](#tuning)
  - [Benchmark](#benchmark)
  - [Planning](#planning)

<!-- /TOC -->

## Features

- **High Performance** Much higher throughput can be achieved than frp, and more stable when handling a large volume of connections. See [Benchmark](#benchmark)
- **Low Resource Consumption** Consumes much fewer memory than similar tools. See [Benchmark](#benchmark). [The binary can be](docs/build-guide.md) **as small as ~500KiB** to fit the constraints of devices, like embedded devices as routers.
- **Security** Tokens of services are mandatory and service-wise. The server and clients are responsible for their own configs. With the optional Noise Protocol, encryption can be configured at ease. No need to create a self-signed certificate! TLS is also supported.
- **Hot Reload** Services can be added or removed dynamically by hot-reloading the configuration file. HTTP API is WIP.

## Quickstart

A full-powered `rathole` can be obtained from the [release](https://github.com/rapiz1/rathole/releases) page. Or [build from source](docs/build-guide.md) **for other platforms and minimizing the binary**. A [Docker image](https://hub.docker.com/r/rapiz1/rathole) is also available.

The usage of `rathole` is very similar to frp. If you have experience with the latter, then the configuration is very easy for you. The only difference is that configuration of a service is split into the client side and the server side, and a token is mandatory.

To use `rathole`, you need a server with a public IP, and a device behind the NAT, where some services that need to be exposed to the Internet.

Assuming you have a NAS at home behind the NAT, and want to expose its ssh service to the Internet:

1. On the server which has a public IP

Create `server.toml` with the following content and accommodate it to your needs.

```toml
# server.toml
[server]
bind_addr = "0.0.0.0:2333" # `2333` specifies the port that rathole listens for clients

[server.services.my_nas_ssh]
token = "use_a_secret_that_only_you_know" # Token that is used to authenticate the client for the service. Change to an arbitrary value.
bind_addr = "0.0.0.0:5202" # `5202` specifies the port that exposes `my_nas_ssh` to the Internet
```

Then run:

```bash
./rathole server.toml
```

2. On the host which is behind the NAT (your NAS)

Create `client.toml` with the following content and accommodate it to your needs.

```toml
# client.toml
[client]
remote_addr = "myserver.com:2333" # The address of the server. The port must be the same with the port in `server.bind_addr`

[client.services.my_nas_ssh]
token = "use_a_secret_that_only_you_know" # Must be the same with the server to pass the validation
local_addr = "127.0.0.1:22" # The address of the service that needs to be forwarded
```

Then run:

```bash
./rathole client.toml
```

3. Now the client will try to connect to the server `myserver.com` on port `2333`, and any traffic to `myserver.com:5202` will be forwarded to the client's port `22`.

So you can `ssh myserver.com:5202` to ssh to your NAS.

To run `rathole` run as a background service on Linux, checkout the [systemd examples](./examples/systemd).

## Configuration

`rathole` can automatically determine to run in the server mode or the client mode, according to the content of the configuration file, if only one of `[server]` and `[client]` block is present, like the example in [Quickstart](#quickstart).

But the `[client]` and `[server]` block can also be put in one file. Then on the server side, run `rathole --server config.toml` and on the client side, run `rathole --client config.toml` to explicitly tell `rathole` the running mode.

Before heading to the full configuration specification, it's recommend to skim [the configuration examples](./examples) to get a feeling of the configuration format.

See [Transport](./docs/transport.md) for more details about encryption and the `transport` block.

Here is the full configuration specification:

```toml
[client]
remote_addr = "example.com:2333" # Necessary. The address of the server
default_token = "default_token_if_not_specify" # Optional. The default token of services, if they don't define their own ones
heartbeat_timeout = 40 # Optional. Set to 0 to disable the application-layer heartbeat test. The value must be greater than `server.heartbeat_interval`. Default: 40 seconds
retry_interval = 1 # Optional. The interval between retry to connect to the server. Default: 1 second

[client.transport] # The whole block is optional. Specify which transport to use
type = "tcp" # Optional. Possible values: ["tcp", "tls", "noise"]. Default: "tcp"

[client.transport.tcp] # Optional. Also affects `noise` and `tls`
proxy = "socks5://user:passwd@127.0.0.1:1080" # Optional. The proxy used to connect to the server. `http` and `socks5` is supported.
nodelay = true # Optional. Determine whether to enable TCP_NODELAY, if applicable, to improve the latency but decrease the bandwidth. Default: true
keepalive_secs = 20 # Optional. Specify `tcp_keepalive_time` in `tcp(7)`, if applicable. Default: 20 seconds
keepalive_interval = 8 # Optional. Specify `tcp_keepalive_intvl` in `tcp(7)`, if applicable. Default: 8 seconds

[client.transport.tls] # Necessary if `type` is "tls"
trusted_root = "ca.pem" # Necessary. The certificate of CA that signed the server's certificate
hostname = "example.com" # Optional. The hostname that the client uses to validate the certificate. If not set, fallback to `client.remote_addr`

[client.transport.noise] # Noise protocol. See `docs/transport.md` for further explanation
pattern = "Noise_NK_25519_ChaChaPoly_BLAKE2s" # Optional. Default value as shown
local_private_key = "key_encoded_in_base64" # Optional
remote_public_key = "key_encoded_in_base64" # Optional

[client.transport.websocket] # Necessary if `type` is "websocket"
tls = true # If `true` then it will use settings in `client.transport.tls`

[client.services.service1] # A service that needs forwarding. The name `service1` can change arbitrarily, as long as identical to the name in the server's configuration
type = "tcp" # Optional. The protocol that needs forwarding. Possible values: ["tcp", "udp"]. Default: "tcp"
token = "whatever" # Necessary if `client.default_token` not set
local_addr = "127.0.0.1:1081" # Necessary. The address of the service that needs to be forwarded
nodelay = true # Optional. Override the `client.transport.nodelay` per service
retry_interval = 1 # Optional. The interval between retry to connect to the server. Default: inherits the global config

[client.services.service2] # Multiple services can be defined
local_addr = "127.0.0.1:1082"

[server]
bind_addr = "0.0.0.0:2333" # Necessary. The address that the server listens for clients. Generally only the port needs to be change.
default_token = "default_token_if_not_specify" # Optional
heartbeat_interval = 30 # Optional. The interval between two application-layer heartbeat. Set to 0 to disable sending heartbeat. Default: 30 seconds

[server.transport] # Same as `[client.transport]`
type = "tcp"

[server.transport.tcp] # Same as the client
nodelay = true
keepalive_secs = 20
keepalive_interval = 8

[server.transport.tls] # Necessary if `type` is "tls"
pkcs12 = "identify.pfx" # Necessary. pkcs12 file of server's certificate and private key
pkcs12_password = "password" # Necessary. Password of the pkcs12 file

[server.transport.noise] # Same as `[client.transport.noise]`
pattern = "Noise_NK_25519_ChaChaPoly_BLAKE2s"
local_private_key = "key_encoded_in_base64"
remote_public_key = "key_encoded_in_base64"

[server.transport.websocket] # Necessary if `type` is "websocket"
tls = true # If `true` then it will use settings in `server.transport.tls`

[server.services.service1] # The service name must be identical to the client side
type = "tcp" # Optional. Same as the client `[client.services.X.type]
token = "whatever" # Necessary if `server.default_token` not set
bind_addr = "0.0.0.0:8081" # Necessary. The address of the service is exposed at. Generally only the port needs to be change.
nodelay = true # Optional. Same as the client

[server.services.service2]
bind_addr = "0.0.0.1:8082"
```

### Logging

`rathole`, like many other Rust programs, use environment variables to control the logging level. `info`, `warn`, `error`, `debug`, `trace` are available.

```shell
RUST_LOG=error ./rathole config.toml
```

will run `rathole` with only error level logging.

If `RUST_LOG` is not present, the default logging level is `info`.

### Tuning

From v0.4.7, rathole enables TCP_NODELAY by default, which should benefit the latency and interactive applications like rdp, Minecraft servers. However, it slightly decreases the bandwidth.

If the bandwidth is more important, TCP_NODELAY can be opted out with `nodelay = false`.

## Benchmark

rathole has similar latency to [frp](https://github.com/fatedier/frp), but can handle a more connections, provide larger bandwidth, with less memory usage.

For more details, see the separate page [Benchmark](./docs/benchmark.md).

**However, don't take it from here that `rathole` can magically make your forwarded service faster several times than before.** The benchmark is done on local loopback, indicating the performance when the task is cpu-bounded. One can gain quite a improvement if the network is not the bottleneck. Unfortunately, that's not true for many users. In that case, the main benefit is lower resource consumption, while the bandwidth and the latency may not improved significantly.

![http_throughput](./docs/img/http_throughput.svg)
![tcp_bitrate](./docs/img/tcp_bitrate.svg)
![udp_bitrate](./docs/img/udp_bitrate.svg)
![mem](./docs/img/mem-graph.png)

## Planning

- [ ] HTTP APIs for configuration

[Out of Scope](./docs/out-of-scope.md) lists features that are not planned to be implemented and why.

### Pioneer call media in special Relay mode

Set both `media_bind_addr` and `media_public_addr` in `[relay]` to enable
one shared IPv4 UDP ingress for the configured tunnels. Use the externally
reachable IPv4 address and UDP port in `media_public_addr`. Forward that
UDP port to the bind address if Relay is behind NAT. The Gateway's LiveKit
HTTP and UDP sockets use loopback in this mode.

The HTTPS edge must route `<public Gateway prefix>/_pioneer/call-media/v1`
to the same ingress as the Gateway, with the public prefix removed and Host
preserved. Forward HTTP/1.1 Upgrade and Connection headers and carry the
upgraded stream in both directions. The Nginx example's existing prefix
and upgrade forwarding covers this request. Keep the raw HTTP ingress on
a trusted link behind the TLS edge. The upgraded stream authenticates
against the active Gateway tunnel's token verifier using a fresh
challenge. Proofs are independent of the regular TCP control protocol.

Each admitted signaling connection owns its ICE fragments. The Gateway sends
a full replacement set and waits for Relay's acknowledgment before releasing
SDP to the client. A conflicting fragment terminates the claimant's stream.
A STUN binding response from the owning Gateway reserves the remote UDP
tuple for that signaling session and ICE fragment. Before confirmation, the
tuple can only carry ICE checks. Unconfirmed tuples expire after 10 seconds,
confirmed tuples after 90 seconds without a successful binding response.
The Gateway tunnel's closure or replacement also closes its media streams.
Each session is limited to 16 routes and 16 public tuples.

Media control and tunneled datagrams use bounded frames over the upgraded
stream. WebRTC media is still protected by DTLS/SRTP. A shared UDP tuple
cannot be used by multiple independent ICE transports at once. The Relay
does not expose an ICE/TCP or TURN endpoint through this ingress.
