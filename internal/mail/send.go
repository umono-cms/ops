package mail

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"strconv"
	"time"
)

// Sender sends e-mails over SMTP. The connection is always TLS and the
// certificate of the server is always verified, so the password is never
// sent over a connection without TLS.
type Sender struct {
	Config   Config
	Password string
	// RootCAs verifies the certificate of the server. nil uses the roots of
	// the system.
	RootCAs *x509.CertPool
	// Timeout limits one whole Send, from dialing to QUIT.
	Timeout time.Duration

	// addr is the address to dial. Empty means Config.Host and Config.Port.
	// Tests set it to a local server.
	addr string
}

// Send sends m from Config.From to Config.To. Port 465 uses direct TLS. Port
// 587 requires STARTTLS: a server that does not offer it gets no password
// and no e-mail.
func (s Sender) Send(ctx context.Context, m Message) error {
	from, err := mail.ParseAddress(s.Config.From)
	if err != nil {
		return fmt.Errorf("smtp: parse from %q: %w", s.Config.From, err)
	}
	to, err := mail.ParseAddress(s.Config.To)
	if err != nil {
		return fmt.Errorf("smtp: parse to %q: %w", s.Config.To, err)
	}

	messageID, err := newMessageID(s.Config.From)
	if err != nil {
		return fmt.Errorf("smtp: message id: %w", err)
	}
	// The addresses are written with String, because it encodes a display
	// name that is not ASCII as an encoded word of RFC 2047. The raw
	// Config.From and Config.To would go into the headers as UTF-8.
	data, err := m.format(from.String(), to.String(), time.Now(), messageID)
	if err != nil {
		return fmt.Errorf("smtp: format: %w", err)
	}

	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}

	addr := s.addr
	if addr == "" {
		addr = net.JoinHostPort(s.Config.Host, strconv.Itoa(s.Config.Port))
	}

	tlsConfig := &tls.Config{
		ServerName: s.Config.Host,
		RootCAs:    s.RootCAs,
		MinVersion: tls.VersionTLS12,
	}

	var conn net.Conn
	switch s.Config.Port {
	case 465:
		dialer := &tls.Dialer{Config: tlsConfig}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return smtpError(ctx, "dial", err)
		}
	case 587:
		dialer := &net.Dialer{}
		conn, err = dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return smtpError(ctx, "dial", err)
		}
	default:
		return fmt.Errorf("smtp: port %d is not 465 (TLS) or 587 (STARTTLS)", s.Config.Port)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return smtpError(ctx, "deadline", err)
		}
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	c, err := smtp.NewClient(conn, s.Config.Host)
	if err != nil {
		return smtpError(ctx, "client", err)
	}
	defer c.Close()

	if s.Config.Port == 587 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp: the server does not offer STARTTLS, the e-mail is not sent")
		}
		if err := c.StartTLS(tlsConfig); err != nil {
			return smtpError(ctx, "starttls", err)
		}
	}

	if _, ok := c.TLSConnectionState(); !ok {
		return errors.New("smtp: the connection is not TLS, the password is not sent")
	}

	if err := c.Auth(smtp.PlainAuth("", s.Config.Username, s.Password, s.Config.Host)); err != nil {
		return smtpError(ctx, "auth", err)
	}

	if err := c.Mail(from.Address); err != nil {
		return smtpError(ctx, "mail", err)
	}
	if err := c.Rcpt(to.Address); err != nil {
		return smtpError(ctx, "rcpt", err)
	}

	w, err := c.Data()
	if err != nil {
		return smtpError(ctx, "data", err)
	}
	if _, err := w.Write(data); err != nil {
		return smtpError(ctx, "write", err)
	}
	if err := w.Close(); err != nil {
		return smtpError(ctx, "close", err)
	}
	// The e-mail is accepted when w.Close returns nil. A failing QUIT
	// after that must not be an error, or the caller would send the same
	// e-mail again.
	_ = c.Quit()

	return nil
}

// smtpError wraps the error of a step of the sending with the name of the
// step. When the context is done, its error is wrapped too, so that a
// timeout is visible with errors.Is(err, context.DeadlineExceeded). The
// deadline of the connection is the deadline of the context, so a read can
// fail with an i/o timeout before the context reports the timeout: such an
// error is wrapped with context.DeadlineExceeded too.
func smtpError(ctx context.Context, step string, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("smtp: %s: %w: %v", step, ctxErr, err)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("smtp: %s: %w: %v", step, context.DeadlineExceeded, err)
	}
	return fmt.Errorf("smtp: %s: %w", step, err)
}
