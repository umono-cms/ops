package mail

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// message is the e-mail that the tests send.
var message = Message{
	Subject: "[ops] GO-2023-2102: new vulnerability",
	Body:    "GO-2023-2102\numono main\n",
}

// testSender makes a sender that talks to the fake server on addr.
func testSender(addr string, port int, pool *x509.CertPool) Sender {
	return Sender{
		Config: Config{
			Host:     "localhost",
			Port:     port,
			Username: "ops@example.com",
			From:     "Ops <ops@example.com>",
			To:       "dev@example.org",
		},
		Password: "s3cret",
		RootCAs:  pool,
		Timeout:  5 * time.Second,
		addr:     addr,
	}
}

// checkDelivered checks that the fake server got the whole e-mail, with the
// password over TLS.
func checkDelivered(t *testing.T, result fakeResult) {
	t.Helper()

	if !result.authCalled {
		t.Error("the server did not get AUTH PLAIN")
	}
	if !result.authOverTLS {
		t.Error("AUTH PLAIN did not come over TLS")
	}
	if want := "\x00ops@example.com\x00s3cret"; result.auth != want {
		t.Errorf("auth = %q, want %q", result.auth, want)
	}
	if result.mailFrom != "ops@example.com" {
		t.Errorf("mail from = %q, want %q", result.mailFrom, "ops@example.com")
	}
	if result.rcptTo != "dev@example.org" {
		t.Errorf("rcpt to = %q, want %q", result.rcptTo, "dev@example.org")
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(result.data))
	if err != nil {
		t.Fatalf("read message: %v", err)
	}
	if got := parsed.Header.Get("Subject"); got != message.Subject {
		t.Errorf("subject = %q, want %q", got, message.Subject)
	}
	for _, header := range []string{
		"From",
		"To",
		"Date",
		"Message-ID",
		"MIME-Version",
		"Content-Type",
		"Content-Transfer-Encoding",
	} {
		if parsed.Header.Get(header) == "" {
			t.Errorf("header %s is empty", header)
		}
	}
	if _, err := mail.ParseDate(parsed.Header.Get("Date")); err != nil {
		t.Errorf("parse date %q: %v", parsed.Header.Get("Date"), err)
	}

	body, err := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if got := strings.ReplaceAll(string(body), "\r\n", "\n"); got != message.Body {
		t.Errorf("body = %q, want %q", got, message.Body)
	}
}

func TestSendTLS(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "tls", cert)
	sender := testSender(server.addr, 465, pool)

	if err := sender.Send(context.Background(), message); err != nil {
		t.Fatalf("send: %v", err)
	}

	checkDelivered(t, server.snapshot())
}

func TestSendEncodesTheDisplayNames(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "tls", cert)
	sender := testSender(server.addr, 465, pool)
	sender.Config.From = "Umono Güvenlik <ops@example.com>"
	sender.Config.To = "Güvenlik Ekibi <dev@example.org>"

	if err := sender.Send(context.Background(), message); err != nil {
		t.Fatalf("send: %v", err)
	}

	result := server.snapshot()
	for _, b := range result.data {
		if b >= 0x80 {
			t.Fatalf("the e-mail has the byte %#02x, it is not ASCII", b)
		}
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(result.data))
	if err != nil {
		t.Fatalf("read message: %v", err)
	}

	if got, want := parsed.Header.Get("From"), "=?utf-8?q?Umono_G=C3=BCvenlik?= <ops@example.com>"; got != want {
		t.Errorf("from header = %q, want %q", got, want)
	}
	if got, want := parsed.Header.Get("To"), "=?utf-8?q?G=C3=BCvenlik_Ekibi?= <dev@example.org>"; got != want {
		t.Errorf("to header = %q, want %q", got, want)
	}

	from, err := mail.ParseAddress(parsed.Header.Get("From"))
	if err != nil {
		t.Fatalf("parse from: %v", err)
	}
	if from.Name != "Umono Güvenlik" {
		t.Errorf("from name = %q, want %q", from.Name, "Umono Güvenlik")
	}
	if from.Address != "ops@example.com" {
		t.Errorf("from address = %q, want %q", from.Address, "ops@example.com")
	}

	to, err := mail.ParseAddress(parsed.Header.Get("To"))
	if err != nil {
		t.Fatalf("parse to: %v", err)
	}
	if to.Name != "Güvenlik Ekibi" {
		t.Errorf("to name = %q, want %q", to.Name, "Güvenlik Ekibi")
	}
	if to.Address != "dev@example.org" {
		t.Errorf("to address = %q, want %q", to.Address, "dev@example.org")
	}

	if result.mailFrom != "ops@example.com" {
		t.Errorf("mail from = %q, want %q", result.mailFrom, "ops@example.com")
	}
	if result.rcptTo != "dev@example.org" {
		t.Errorf("rcpt to = %q, want %q", result.rcptTo, "dev@example.org")
	}
}

func TestSendSTARTTLS(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "starttls", cert)
	sender := testSender(server.addr, 587, pool)

	if err := sender.Send(context.Background(), message); err != nil {
		t.Fatalf("send: %v", err)
	}

	checkDelivered(t, server.snapshot())
}

func TestSendWithoutSTARTTLS(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "nostarttls", cert)
	sender := testSender(server.addr, 587, pool)

	if err := sender.Send(context.Background(), message); err == nil {
		t.Fatal("send: got no error, want one")
	}

	result := server.snapshot()
	if result.authCalled {
		t.Error("the server got AUTH PLAIN, the password was sent without TLS")
	}
	if len(result.data) != 0 {
		t.Errorf("the server got %d bytes of data, want none", len(result.data))
	}
}

func TestSendUntrustedCertificate(t *testing.T) {
	tests := []struct {
		name string
		mode string
		port int
	}{
		{name: "tls", mode: "tls", port: 465},
		{name: "starttls", mode: "starttls", port: 587},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert, _ := testCertificate(t)
			server := newFakeServer(t, test.mode, cert)
			sender := testSender(server.addr, test.port, x509.NewCertPool())

			if err := sender.Send(context.Background(), message); err == nil {
				t.Fatal("send: got no error, want one")
			}

			result := server.snapshot()
			if result.authCalled {
				t.Error("the server got AUTH PLAIN, the password was sent to a server with an untrusted certificate")
			}
			if len(result.data) != 0 {
				t.Errorf("the server got %d bytes of data, want none", len(result.data))
			}
		})
	}
}

func TestSendTimeout(t *testing.T) {
	tests := []struct {
		name string
		mode string
		port int
	}{
		{name: "tls", mode: "silent", port: 465},
		{name: "starttls", mode: "silent", port: 587},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert, pool := testCertificate(t)
			server := newFakeServer(t, test.mode, cert)
			sender := testSender(server.addr, test.port, pool)
			sender.Timeout = 300 * time.Millisecond

			start := time.Now()
			err := sender.Send(context.Background(), message)
			elapsed := time.Since(start)

			if err == nil {
				t.Fatal("send: got no error, want one")
			}
			if elapsed > 3*time.Second {
				t.Errorf("send took %v, want less than 3s", elapsed)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error = %v, want %v", err, context.DeadlineExceeded)
			}
		})
	}
}

func TestSendQuitFailsAfterTheEmailIsAccepted(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "dropquit", cert)
	sender := testSender(server.addr, 465, pool)

	if err := sender.Send(context.Background(), message); err != nil {
		t.Fatalf("send: %v", err)
	}

	checkDelivered(t, server.snapshot())
}

func TestSendBrokenSubjectDoesNotConnect(t *testing.T) {
	cert, pool := testCertificate(t)
	server := newFakeServer(t, "tls", cert)
	sender := testSender(server.addr, 465, pool)

	broken := Message{Subject: "x\r\nBcc: a@example.com", Body: "b"}
	if err := sender.Send(context.Background(), broken); err == nil {
		t.Fatal("send: got no error, want one")
	}

	result := server.snapshot()
	if result.authCalled {
		t.Error("the server got AUTH PLAIN, the password was sent")
	}
	if len(result.data) != 0 {
		t.Errorf("the server got %d bytes of data, want none", len(result.data))
	}
}
