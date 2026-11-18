package mail

import (
	"bytes"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestFormat(t *testing.T) {
	message := Message{
		Subject: "[ops] GO-2023-2102: new vulnerability",
		Body:    "line one\nüç\n",
	}
	date := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)

	raw, err := message.format("ops@example.com", "dev@example.org", date, "<id@example.com>")
	if err != nil {
		t.Fatalf("format() error = %v", err)
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}

	headers := map[string]string{
		"From":                      "ops@example.com",
		"To":                        "dev@example.org",
		"Subject":                   "[ops] GO-2023-2102: new vulnerability",
		"Date":                      "Wed, 18 Nov 2026 06:00:00 +0000",
		"Message-ID":                "<id@example.com>",
		"MIME-Version":              "1.0",
		"Content-Type":              "text/plain; charset=UTF-8",
		"Content-Transfer-Encoding": "quoted-printable",
	}
	for name, want := range headers {
		if got := parsed.Header.Get(name); got != want {
			t.Errorf("header %s = %q, want %q", name, got, want)
		}
	}

	body, err := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	if err != nil {
		t.Fatalf("ReadAll() error = %v", err)
	}
	if got, want := strings.ReplaceAll(string(body), "\r\n", "\n"), "line one\nüç\n"; got != want {
		t.Errorf("body = %q, want %q", got, want)
	}

	if !bytes.Contains(raw, []byte("\r\n\r\n")) {
		t.Errorf("message = %q, want the headers to end with an empty line", raw)
	}
}

func TestFormatRejectsBrokenHeaders(t *testing.T) {
	tests := []struct {
		name      string
		message   Message
		from      string
		to        string
		messageID string
	}{
		{
			name:      "subject with CRLF",
			message:   Message{Subject: "x\r\nBcc: a@example.com", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org",
			messageID: "<id@example.com>",
		},
		{
			name:      "subject with LF",
			message:   Message{Subject: "x\nBcc: a@example.com", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org",
			messageID: "<id@example.com>",
		},
		{
			name:      "empty subject",
			message:   Message{Subject: "", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org",
			messageID: "<id@example.com>",
		},
		{
			name:      "subject that is not ASCII",
			message:   Message{Subject: "açık", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org",
			messageID: "<id@example.com>",
		},
		{
			name:      "from with CRLF",
			message:   Message{Subject: "subject", Body: "body"},
			from:      "ops@example.com\r\nBcc: a@example.com",
			to:        "dev@example.org",
			messageID: "<id@example.com>",
		},
		{
			name:      "to with LF",
			message:   Message{Subject: "subject", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org\nBcc: a@example.com",
			messageID: "<id@example.com>",
		},
		{
			name:      "message ID with CRLF",
			message:   Message{Subject: "subject", Body: "body"},
			from:      "ops@example.com",
			to:        "dev@example.org",
			messageID: "<a@b>\r\nX: y",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := test.message.format(test.from, test.to, time.Now(), test.messageID)
			if err == nil {
				t.Error("format() error = nil, want an error")
			}
		})
	}
}

func TestNewMessageID(t *testing.T) {
	id, err := newMessageID("Ops <ops@example.com>")
	if err != nil {
		t.Fatalf("newMessageID() error = %v", err)
	}
	if !strings.HasPrefix(id, "<") {
		t.Errorf("newMessageID() = %q, want it to start with %q", id, "<")
	}
	if !strings.HasSuffix(id, "@example.com>") {
		t.Errorf("newMessageID() = %q, want it to end with %q", id, "@example.com>")
	}

	other, err := newMessageID("Ops <ops@example.com>")
	if err != nil {
		t.Fatalf("newMessageID() error = %v", err)
	}
	if id == other {
		t.Errorf("newMessageID() = %q twice, want two different IDs", id)
	}

	if _, err := newMessageID("not an address"); err == nil {
		t.Error("newMessageID() error = nil, want an error")
	}
}
