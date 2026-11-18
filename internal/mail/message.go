// Package mail sends the e-mails of the scan over SMTP.
package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
)

// Message is the subject and the plain text body of one e-mail.
type Message struct {
	Subject string
	Body    string
}

// format returns the whole e-mail with its headers. Every e-mail has From,
// To, Subject, Date, Message-ID, MIME-Version and Content-Type, because
// net/smtp adds no header and Gmail may reject or spam an e-mail without a
// Message-ID. The body is quoted-printable, so any text, such as the error
// output of git, is safe in it.
func (m Message) format(from, to string, date time.Time, messageID string) ([]byte, error) {
	headers := []struct {
		name  string
		value string
	}{
		{"from", from},
		{"to", to},
		{"subject", m.Subject},
		{"message ID", messageID},
	}
	for _, header := range headers {
		if strings.ContainsAny(header.value, "\r\n") {
			return nil, fmt.Errorf("%s has a line break", header.name)
		}
	}

	if m.Subject == "" {
		return nil, errors.New("subject is empty")
	}
	for i := range len(m.Subject) {
		if m.Subject[i] < 0x20 || m.Subject[i] > 0x7e {
			return nil, errors.New("subject is not printable ASCII")
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", from)
	fmt.Fprintf(&buf, "To: %s\r\n", to)
	fmt.Fprintf(&buf, "Subject: %s\r\n", m.Subject)
	fmt.Fprintf(&buf, "Date: %s\r\n", date.Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", messageID)
	fmt.Fprint(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprint(&buf, "Content-Type: text/plain; charset=UTF-8\r\n")
	fmt.Fprint(&buf, "Content-Transfer-Encoding: quoted-printable\r\n")
	fmt.Fprint(&buf, "\r\n")

	body := quotedprintable.NewWriter(&buf)
	if _, err := io.WriteString(body, m.Body); err != nil {
		return nil, fmt.Errorf("encode body: %w", err)
	}
	if err := body.Close(); err != nil {
		return nil, fmt.Errorf("encode body: %w", err)
	}

	return buf.Bytes(), nil
}

// newMessageID returns a random Message-ID in the domain of the address from,
// for example <3f2a...@example.com>.
func newMessageID(from string) (string, error) {
	address, err := mail.ParseAddress(from)
	if err != nil {
		return "", fmt.Errorf("parse address %s: %w", from, err)
	}

	at := strings.LastIndex(address.Address, "@")
	if at < 0 {
		return "", fmt.Errorf("address %s has no domain", from)
	}
	domain := address.Address[at+1:]
	if domain == "" {
		return "", fmt.Errorf("address %s has no domain", from)
	}

	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}

	return "<" + hex.EncodeToString(random) + "@" + domain + ">", nil
}
