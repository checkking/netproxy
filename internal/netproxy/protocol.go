package netproxy

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	protocolMagic   = "NPX1"
	maxPasswordSize = 1024
	maxHostSize     = 255
)

func validPassword(password string) bool {
	if len(password) == 0 || len(password) > maxPasswordSize {
		return false
	}
	for _, c := range password {
		if c == '\n' || c == '\r' || c == 0 {
			return false
		}
	}
	return true
}

func writeRequest(w io.Writer, password, host string, port uint16) error {
	if !validPassword(password) {
		return errors.New("password must be 1-1024 bytes and contain no control delimiters")
	}
	if len(host) == 0 || len(host) > maxHostSize || port == 0 {
		return errors.New("invalid destination")
	}
	if _, err := io.WriteString(w, protocolMagic); err != nil {
		return err
	}
	if err := binary.Write(w, binary.BigEndian, uint16(len(password))); err != nil {
		return err
	}
	if _, err := io.WriteString(w, password); err != nil {
		return err
	}
	if err := writeHost(w, host); err != nil {
		return err
	}
	return binary.Write(w, binary.BigEndian, port)
}

func readRequest(r io.Reader, password string) (string, uint16, error) {
	var magic [4]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return "", 0, err
	}
	if string(magic[:]) != protocolMagic {
		return "", 0, errors.New("unsupported protocol")
	}
	var passwordSize uint16
	if err := binary.Read(r, binary.BigEndian, &passwordSize); err != nil {
		return "", 0, err
	}
	if passwordSize == 0 || passwordSize > maxPasswordSize {
		return "", 0, errors.New("invalid password length")
	}
	clientPassword := make([]byte, passwordSize)
	if _, err := io.ReadFull(r, clientPassword); err != nil {
		return "", 0, err
	}
	if subtle.ConstantTimeCompare(clientPassword, []byte(password)) != 1 {
		return "", 0, errors.New("authentication failed")
	}
	host, err := readHost(r)
	if err != nil {
		return "", 0, err
	}
	var port uint16
	if err := binary.Read(r, binary.BigEndian, &port); err != nil {
		return "", 0, err
	}
	if port == 0 {
		return "", 0, errors.New("invalid destination port")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), port, nil
}

func readHost(r io.Reader) (string, error) {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return "", err
	}
	if size == 0 || size > maxHostSize {
		return "", errors.New("invalid destination host length")
	}
	host := make([]byte, size)
	if _, err := io.ReadFull(r, host); err != nil {
		return "", err
	}
	return string(host), nil
}

func writeHost(w io.Writer, host string) error {
	if len(host) == 0 || len(host) > maxHostSize {
		return fmt.Errorf("destination host must be 1-%d bytes", maxHostSize)
	}
	if err := binary.Write(w, binary.BigEndian, uint16(len(host))); err != nil {
		return err
	}
	_, err := io.WriteString(w, host)
	return err
}
