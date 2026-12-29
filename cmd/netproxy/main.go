package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/checkking/netproxy/internal/netproxy"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "server":
		err = runServer(os.Args[2:])
	case "client":
		err = runClient(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func runServer(args []string) error {
	flags := flag.NewFlagSet("server", flag.ContinueOnError)
	listen := flags.String("listen", ":8443", "TCP address for the encrypted proxy listener")
	certPath := flags.String("cert", "", "TLS certificate PEM file")
	keyPath := flags.String("key", "", "TLS private key PEM file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	password := os.Getenv("NETPROXY_PASSWORD")
	if password == "" || *certPath == "" || *keyPath == "" {
		return errors.New("set NETPROXY_PASSWORD and provide --cert and --key")
	}
	certificate, err := tls.LoadX509KeyPair(*certPath, *keyPath)
	if err != nil {
		return fmt.Errorf("load TLS certificate and key: %w", err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "netproxy: ", log.LstdFlags)
	logger.Printf("server listening on %s", listener.Addr())
	return serveUntilSignal(listener, (&netproxy.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		Password:  password,
		Logger:    logger,
	}).Serve)
}

func runClient(args []string) error {
	flags := flag.NewFlagSet("client", flag.ContinueOnError)
	listen := flags.String("listen", "127.0.0.1:1080", "local SOCKS5 listener address")
	server := flags.String("server", "", "remote proxy address, host:port")
	serverName := flags.String("server-name", "", "TLS server name; defaults to the host in --server")
	caPath := flags.String("ca", "", "trusted CA certificate PEM file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	password := os.Getenv("NETPROXY_PASSWORD")
	if password == "" || *server == "" || *caPath == "" {
		return errors.New("set NETPROXY_PASSWORD and provide --server and --ca")
	}
	serverHost, _, err := net.SplitHostPort(*server)
	if err != nil {
		return fmt.Errorf("invalid --server address: %w", err)
	}
	name := *serverName
	if name == "" {
		name = strings.Trim(serverHost, "[]")
	}
	caPEM, err := os.ReadFile(*caPath)
	if err != nil {
		return fmt.Errorf("read CA certificate: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return errors.New("CA file contains no valid certificates")
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	log.Printf("SOCKS5 proxy listening on %s; remote server %s", listener.Addr(), *server)
	client := &netproxy.Client{
		TLSConfig: &tls.Config{RootCAs: roots, ServerName: name, MinVersion: tls.VersionTLS13},
		Password:  password,
		Server:    *server,
	}
	return serveUntilSignal(listener, client.Serve)
}

func serveUntilSignal(listener net.Listener, serve func(net.Listener) error) error {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		<-signals
		_ = listener.Close()
	}()
	return serve(listener)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: netproxy <server|client> [options]")
	fmt.Fprintln(os.Stderr, "set NETPROXY_PASSWORD to the shared connection password")
}
