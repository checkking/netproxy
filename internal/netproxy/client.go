package netproxy

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Client exposes a local SOCKS5 proxy and encrypts each connection to the server.
type Client struct {
	TLSConfig *tls.Config
	Password  string
	Server    string
}

func (c *Client) Serve(listener net.Listener) error {
	if !validPassword(c.Password) {
		return errors.New("invalid password configuration")
	}
	if c.TLSConfig == nil || c.Server == "" {
		return errors.New("TLS configuration and server address are required")
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go c.handle(conn)
	}
}

func (c *Client) handle(local net.Conn) {
	defer local.Close()
	_ = local.SetDeadline(time.Now().Add(15 * time.Second))
	host, port, err := readSOCKSRequest(local)
	if err != nil {
		return
	}
	remote, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", c.Server, c.TLSConfig)
	if err != nil {
		writeSOCKSReply(local, 1)
		return
	}
	defer remote.Close()
	_ = remote.SetDeadline(time.Now().Add(15 * time.Second))
	if err := writeRequest(remote, c.Password, host, port); err != nil {
		writeSOCKSReply(local, 1)
		return
	}
	var status [1]byte
	if _, err := io.ReadFull(remote, status[:]); err != nil || status[0] != 0 {
		writeSOCKSReply(local, 5)
		return
	}
	if err := writeSOCKSReply(local, 0); err != nil {
		return
	}
	_ = local.SetDeadline(time.Time{})
	_ = remote.SetDeadline(time.Time{})
	relay(local, remote)
}

func readSOCKSRequest(conn net.Conn) (string, uint16, error) {
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return "", 0, err
	}
	if greeting[0] != 5 || greeting[1] == 0 {
		return "", 0, errors.New("invalid SOCKS5 greeting")
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", 0, err
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{5, 0xff})
		return "", 0, errors.New("SOCKS5 no-auth method required")
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return "", 0, err
	}
	var request [4]byte
	if _, err := io.ReadFull(conn, request[:]); err != nil {
		return "", 0, err
	}
	if request[0] != 5 || request[2] != 0 {
		writeSOCKSReply(conn, 1)
		return "", 0, errors.New("invalid SOCKS5 request")
	}
	if request[1] != 1 {
		writeSOCKSReply(conn, 7)
		return "", 0, errors.New("only SOCKS5 CONNECT is supported")
	}
	var host string
	switch request[3] {
	case 1:
		address := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 4:
		address := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = net.IP(address).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return "", 0, err
		}
		if size[0] == 0 {
			return "", 0, errors.New("empty SOCKS5 destination")
		}
		address := make([]byte, size[0])
		if _, err := io.ReadFull(conn, address); err != nil {
			return "", 0, err
		}
		host = string(address)
	default:
		writeSOCKSReply(conn, 8)
		return "", 0, errors.New("unsupported SOCKS5 address type")
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if host == "" || port == 0 {
		writeSOCKSReply(conn, 1)
		return "", 0, errors.New("invalid SOCKS5 destination")
	}
	return host, port, nil
}

func writeSOCKSReply(w io.Writer, reply byte) error {
	_, err := w.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}

func socksAddress(host string, port uint16) ([]byte, error) {
	ip := net.ParseIP(host)
	var address []byte
	switch {
	case ip == nil:
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid SOCKS5 hostname")
		}
		address = append([]byte{3, byte(len(host))}, []byte(host)...)
	case ip.To4() != nil:
		address = append([]byte{1}, ip.To4()...)
	default:
		address = append([]byte{4}, ip.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	return append(address, p[:]...), nil
}
