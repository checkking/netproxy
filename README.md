# netproxy

A small Go SOCKS5 client and TLS proxy server. The client encrypts its connection
to the server with TLS 1.3 and authenticates with `NETPROXY_PASSWORD`. The TLS
certificate/private key and connection password are separate settings.

## Python implementation

The `python/` directory contains a compatible implementation requiring Python
3.8 or later with TLS 1.3 support. It uses only the standard library. The Python
and Go clients and servers can be used interchangeably.

Use the certificate and password setup described below, then run:

```sh
python3 python/netproxy.py server --listen :8443 --cert server.crt --key server.key
python3 python/netproxy.py client --server proxy.example.com:8443 --ca server.crt
```

Run the server and client on their respective machines. Their options and
defaults match the Go commands below. Set `NETPROXY_PASSWORD` on both machines.

Python's asyncio TLS streams do not support independently closing the write
side. A connection that relies on TCP half-close to signal end of request
while continuing to receive a response may therefore not work with the Python
implementation.

Run the Python tests with `python3 -m unittest discover -s python`. Integration
tests require OpenSSL; interoperability tests also require Go.

## Build

Requires Go 1.23 or later. No third-party Go modules are used.

```sh
go build -o netproxy ./cmd/netproxy
```

Go can also cross-compile the command for supported desktop operating systems,
for example:

```sh
GOOS=windows GOARCH=amd64 go build -o netproxy.exe ./cmd/netproxy
GOOS=darwin GOARCH=arm64 go build -o netproxy ./cmd/netproxy
```

## Server

On the cloud server, create a TLS certificate whose subject alternative name
matches the DNS name used by clients. For a self-signed certificate:

```sh
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 365 \
  -keyout server.key -out server.crt \
  -subj "/CN=proxy.example.com" \
  -addext "subjectAltName=DNS:proxy.example.com"
```

Keep `server.key` private. Set a separate strong connection password and start
the server:

```sh
export NETPROXY_PASSWORD='replace-with-a-long-random-password'
./netproxy server --listen :8443 --cert server.crt --key server.key
```

Allow inbound TCP port 8443 in the cloud firewall. The server binds to all
interfaces by default; choose another `--listen` address if needed.

## Client

Copy the trusted certificate (`server.crt`) to the client securely. Start the
client on Windows, Linux, or macOS:

```sh
export NETPROXY_PASSWORD='replace-with-a-long-random-password'
./netproxy client --server proxy.example.com:8443 --ca server.crt
```

On Windows Command Prompt, set the variable with
`set NETPROXY_PASSWORD=replace-with-a-long-random-password`. The local SOCKS5
proxy listens only on `127.0.0.1:1080` by default. Configure applications or
the operating system's proxy settings to use SOCKS5 at that address.

## Scope and limitations

- This initial implementation supports TCP connections using SOCKS5 `CONNECT`.
  It does not proxy UDP, configure OS routing, or include a TUN driver, so it
  does **not** transparently capture every application's traffic. Applications
  must support SOCKS5 or use an OS proxy setting that routes their TCP traffic
  through SOCKS5.
- A single server cannot provide server-side high availability or automatic
  failover.
- Protect the server's TLS private key and the shared password. TLS certificates
  are validated against the CA file supplied to the client.

Run the focused tests with `go test ./...`.
