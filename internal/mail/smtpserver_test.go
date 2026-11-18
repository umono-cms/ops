package mail

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCertificate makes a certificate for the fake server: a key and a self
// signed certificate for localhost. The key is made at test time, so no key
// is in the repository.
func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial number: %v", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// fakeResult is a copy of what the fake server saw.
type fakeResult struct {
	authCalled  bool
	authOverTLS bool
	auth        string
	mailFrom    string
	rcptTo      string
	data        []byte
}

// fakeServer is an SMTP server on 127.0.0.1 that records what it receives.
type fakeServer struct {
	addr string

	mu          sync.Mutex
	authCalled  bool
	authOverTLS bool
	auth        string
	mailFrom    string
	rcptTo      string
	data        []byte
}

// snapshot returns a copy of what the server saw so far.
func (s *fakeServer) snapshot() fakeResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	return fakeResult{
		authCalled:  s.authCalled,
		authOverTLS: s.authOverTLS,
		auth:        s.auth,
		mailFrom:    s.mailFrom,
		rcptTo:      s.rcptTo,
		data:        append([]byte(nil), s.data...),
	}
}

// newFakeServer starts a server on 127.0.0.1. The mode is "tls", "starttls",
// "nostarttls", "silent" or "dropquit".
func newFakeServer(t *testing.T, mode string, cert tls.Certificate) *fakeServer {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	server := &fakeServer{addr: listener.Addr().String()}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.handle(mode, cert, conn)
		}
	}()

	return server
}

// handle serves one connection.
func (s *fakeServer) handle(mode string, cert tls.Certificate, conn net.Conn) {
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}

	if mode == "silent" {
		// Say nothing and wait until the client closes the connection.
		io.Copy(io.Discard, conn)
		return
	}

	isTLS := false
	if mode == "tls" || mode == "dropquit" {
		tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
		isTLS = true
	}

	reader := bufio.NewReader(conn)
	if _, err := fmt.Fprint(conn, "220 localhost ESMTP\r\n"); err != nil {
		return
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")

		switch {
		case strings.HasPrefix(line, "EHLO ") || strings.HasPrefix(line, "HELO "):
			if _, err := fmt.Fprint(conn, "250-localhost\r\n"); err != nil {
				return
			}
			if mode == "starttls" && !isTLS {
				if _, err := fmt.Fprint(conn, "250-STARTTLS\r\n"); err != nil {
					return
				}
			}
			if _, err := fmt.Fprint(conn, "250 AUTH PLAIN\r\n"); err != nil {
				return
			}

		case line == "STARTTLS":
			if mode != "starttls" || isTLS {
				if _, err := fmt.Fprint(conn, "502 not supported\r\n"); err != nil {
					return
				}
				continue
			}
			if _, err := fmt.Fprint(conn, "220 ready\r\n"); err != nil {
				return
			}
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(tlsConn)
			isTLS = true

		case strings.HasPrefix(line, "AUTH PLAIN "):
			response, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "AUTH PLAIN "))
			if err != nil {
				return
			}
			s.mu.Lock()
			s.authCalled = true
			s.authOverTLS = isTLS
			s.auth = string(response)
			s.mu.Unlock()
			if _, err := fmt.Fprint(conn, "235 ok\r\n"); err != nil {
				return
			}

		case strings.HasPrefix(line, "MAIL FROM:"):
			s.mu.Lock()
			s.mailFrom = address(line, "MAIL FROM:")
			s.mu.Unlock()
			if _, err := fmt.Fprint(conn, "250 ok\r\n"); err != nil {
				return
			}

		case strings.HasPrefix(line, "RCPT TO:"):
			s.mu.Lock()
			s.rcptTo = address(line, "RCPT TO:")
			s.mu.Unlock()
			if _, err := fmt.Fprint(conn, "250 ok\r\n"); err != nil {
				return
			}

		case line == "DATA":
			if _, err := fmt.Fprint(conn, "354 go\r\n"); err != nil {
				return
			}
			var data []byte
			for {
				dataLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if dataLine == ".\r\n" {
					break
				}
				if strings.HasPrefix(dataLine, "..") {
					dataLine = dataLine[1:]
				}
				data = append(data, dataLine...)
			}
			s.mu.Lock()
			s.data = data
			s.mu.Unlock()
			if _, err := fmt.Fprint(conn, "250 ok\r\n"); err != nil {
				return
			}

		case line == "QUIT":
			if mode == "dropquit" {
				// Close the connection without a reply, so that the
				// client fails on QUIT.
				return
			}
			fmt.Fprint(conn, "221 bye\r\n")
			return

		default:
			if _, err := fmt.Fprint(conn, "250 ok\r\n"); err != nil {
				return
			}
		}
	}
}

// address returns the address of a command such as MAIL FROM:<a@b.c>,
// without the brackets.
func address(line, command string) string {
	value := strings.TrimPrefix(line, command)
	value = strings.TrimPrefix(value, "<")
	return strings.TrimSuffix(value, ">")
}
