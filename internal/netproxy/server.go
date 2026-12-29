package netproxy

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"time"
)

// Server accepts authenticated TLS connections and relays them to their destination.
type Server struct {
	TLSConfig *tls.Config
	Password  string
	Logger    *log.Logger
}

func (s *Server) Serve(listener net.Listener) error {
	if !validPassword(s.Password) {
		return errors.New("invalid password configuration")
	}
	if s.TLSConfig == nil {
		return errors.New("TLS configuration is required")
	}
	tlsListener := tls.NewListener(listener, s.TLSConfig)
	for {
		conn, err := tlsListener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	hostPort, _, err := readRequest(conn, s.Password)
	if err != nil {
		s.logf("rejected client: %v", err)
		return
	}
	dst, err := net.DialTimeout("tcp", hostPort, 10*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{1})
		s.logf("could not connect to destination: %v", err)
		return
	}
	defer dst.Close()
	if _, err := conn.Write([]byte{0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	s.logf("connected to %s", hostPort)
	relay(conn, dst)
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	<-done
}
