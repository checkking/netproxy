package netproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestClientServerSOCKS5TunnelAndAuthentication(t *testing.T) {
	certificate, roots := testCertificate(t)
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	go func() {
		for {
			conn, err := echoListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buffer := make([]byte, 1024)
				for {
					n, err := conn.Read(buffer)
					if n > 0 {
						_, _ = conn.Write(buffer[:n])
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()

	serverListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer serverListener.Close()
	server := &Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		Password:  "correct-password",
	}
	go func() { _ = server.Serve(serverListener) }()
	clientListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer clientListener.Close()
	client := &Client{
		TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13},
		Password:  "correct-password",
		Server:    serverListener.Addr().String(),
	}
	go func() { _ = client.Serve(clientListener) }()

	echoHost, echoPortString, err := net.SplitHostPort(echoListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	echoPort, err := net.LookupPort("tcp", echoPortString)
	if err != nil {
		t.Fatal(err)
	}
	tunnelExchange(t, clientListener.Addr().String(), echoHost, uint16(echoPort), true)

	wrongListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wrongListener.Close()
	wrongClient := &Client{
		TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13},
		Password:  "wrong-password",
		Server:    serverListener.Addr().String(),
	}
	go func() { _ = wrongClient.Serve(wrongListener) }()
	tunnelExchange(t, wrongListener.Addr().String(), echoHost, uint16(echoPort), false)
}

func tunnelExchange(t *testing.T, proxy, host string, port uint16, wantConnected bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxy, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		t.Fatal(err)
	}
	if method != [2]byte{5, 0} {
		t.Fatalf("SOCKS method response = %v", method)
	}
	address, err := socksAddress(host, port)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(append([]byte{5, 1, 0}, address...)); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatalf("read SOCKS CONNECT response: %v", err)
	}
	connected := reply[1] == 0
	if connected != wantConnected {
		t.Fatalf("connected = %v, want %v (reply %v)", connected, wantConnected, reply)
	}
	if !connected {
		return
	}
	message := []byte("tunnel-check")
	if _, err := conn.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatalf("read relayed echo: %v", err)
	}
	if string(response) != string(message) {
		t.Fatalf("echo response = %q, want %q", response, message)
	}
}

func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return cert, roots
}
