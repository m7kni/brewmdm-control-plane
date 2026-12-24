package email

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"testing"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

type csvAttachmentFixture struct {
	Filename string
	Content  []byte
}

func messageWithCSV(t *testing.T, files ...csvAttachmentFixture) Message {
	t.Helper()
	// Populate via JSON so the same fixture builds and exercises the original
	// transport on the test-only hosted comparator.
	raw, err := json.Marshal(struct{ CSVAttachments []csvAttachmentFixture }{files})
	if err != nil {
		t.Fatal(err)
	}
	message := validMessage()
	if err := json.Unmarshal(raw, &message); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestCSVAttachmentWireDelivery(t *testing.T) {
	files := []csvAttachmentFixture{
		{"inventory.csv", []byte("name,count\nSynthetic Mac,2\n")},
		{"outcomes.csv", []byte("kind,count\r\n" + strings.Repeat("installed,3\r\n", 10))},
	}
	message := messageWithCSV(t, files...)
	t.Run("smtp", func(t *testing.T) {
		wire, err := smtpMessage(message)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := mail.ReadMessage(bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		kind, params, err := mime.ParseMediaType(envelope.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/mixed" {
			t.Fatalf("CSV message envelope = %q, want multipart/mixed", kind)
		}
		parts := multipart.NewReader(envelope.Body, params["boundary"])
		alternative, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		kind, params, err = mime.ParseMediaType(alternative.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/alternative" {
			t.Fatalf("message body = %q, want multipart/alternative", kind)
		}
		bodies := multipart.NewReader(alternative, params["boundary"])
		for _, want := range []string{message.Text, message.HTML} {
			part, err := bodies.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(part)
			if err != nil || string(content) != want {
				t.Fatal("message body changed")
			}
		}
		for _, want := range files {
			part, err := parts.NextPart()
			if err != nil {
				t.Fatal(err)
			}
			kind, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
			if err != nil || kind != "text/csv" || part.FileName() != want.Filename || part.Header.Get("Content-Transfer-Encoding") != "base64" {
				t.Fatal("CSV MIME metadata did not match")
			}
			encoded, err := io.ReadAll(part)
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.SplitSeq(string(encoded), "\r\n") {
				if len(line) > 76 {
					t.Fatal("MIME base64 line exceeds the RFC 2045 bound")
				}
			}
			content, err := base64.StdEncoding.DecodeString(string(encoded))
			if err != nil || !bytes.Equal(content, want.Content) {
				t.Fatal("CSV MIME content changed")
			}
		}
		if _, err := parts.NextPart(); err != io.EOF {
			t.Fatalf("unexpected extra MIME part: %v", err)
		}
	})
	t.Run("cloudflare", func(t *testing.T) {
		var wire []byte
		sender, err := newCloudflareAPISender(&http.Client{Transport: csvRequestSink(func(r *http.Request) {
			wire, _ = io.ReadAll(r.Body)
		})}, apiTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		if receipt, err := sender.Send(context.Background(), message); err != nil || !receipt.Accepted(message.To[0]) {
			t.Fatalf("synthetic request was not accepted: %v", err)
		}
		var body struct {
			Text, HTML  string
			Attachments []struct {
				Filename, Disposition, Type string
				Content                     []byte
			}
		}
		if err := json.Unmarshal(wire, &body); err != nil {
			t.Fatal(err)
		}
		if body.Text != message.Text || body.HTML != message.HTML || len(body.Attachments) != len(files) {
			t.Fatalf("API message has %d CSV attachments, want %d with unchanged bodies", len(body.Attachments), len(files))
		}
		for i, file := range body.Attachments {
			if file.Filename != files[i].Filename || file.Disposition != "attachment" || file.Type != "text/csv" || !bytes.Equal(file.Content, files[i].Content) {
				t.Fatal("API CSV attachment metadata or content changed")
			}
		}
	})
}

func TestCSVAttachmentBundleRejectedBeforeTransport(t *testing.T) {
	// Each file is small enough to send on its own. Together, their base64
	// alone exceeds the wire budget, although their raw bytes fit.
	content := bytes.Repeat([]byte("x"), int(emaillimits.EmailV1SmtpMaximumMessageBytes)*2/5)
	message := messageWithCSV(t, csvAttachmentFixture{"first.csv", content}, csvAttachmentFixture{"second.csv", content})
	dialled := false
	smtp := &smtpSender{from: message.From, dial: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		dialled = true
		return nil, ErrUnavailable
	}}
	if _, err := smtp.Send(context.Background(), message); err == nil || dialled {
		t.Fatal("oversized attachment bundle reached SMTP")
	}
	requested := false
	api, err := newCloudflareAPISender(&http.Client{Transport: csvRequestSink(func(*http.Request) { requested = true })}, apiTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Send(context.Background(), message); err == nil || requested {
		t.Fatal("oversized attachment bundle reached the API")
	}
}

func TestCSVAttachmentWireCeilingIncludesEnvelope(t *testing.T) {
	message := messageWithCSV(t, csvAttachmentFixture{"inventory.csv", []byte("name,count\nSynthetic Mac,2\n")})
	limit := int(emaillimits.EmailV1SmtpMaximumMessageBytes)
	t.Run("smtp", func(t *testing.T) {
		wire, err := smtpMessage(message)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		smtp := &smtpSender{from: message.From, dial: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			calls++
			return nil, ErrUnavailable
		}}
		atLimit := message
		atLimit.Text += strings.Repeat("x", limit-len(wire))
		_, _ = smtp.Send(context.Background(), atLimit)
		if calls != 1 {
			t.Fatal("SMTP rejected a MIME message exactly at the ceiling")
		}
		atLimit.Text += "x"
		if _, err := smtp.Send(context.Background(), atLimit); err == nil || calls != 1 {
			t.Fatal("SMTP dialled for a MIME message one byte over the ceiling")
		}
	})
	t.Run("cloudflare", func(t *testing.T) {
		calls := 0
		var wireSize int64
		api, err := newCloudflareAPISender(&http.Client{Transport: csvRequestSink(func(r *http.Request) {
			calls++
			wireSize, _ = io.Copy(io.Discard, r.Body)
		})}, apiTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := api.Send(context.Background(), message); err != nil || wireSize <= 0 || wireSize > int64(limit) {
			t.Fatalf("synthetic API control failed: %v", err)
		}
		atLimit := message
		atLimit.Text += strings.Repeat("x", limit-int(wireSize)) // #nosec G115 -- checked against the int limit above.
		if _, err := api.Send(context.Background(), atLimit); err != nil || wireSize != int64(limit) {
			t.Fatalf("API message at the ceiling: bytes=%d err=%v", wireSize, err)
		}
		atLimit.Text += "x"
		if _, err := api.Send(context.Background(), atLimit); err == nil || calls != 2 {
			t.Fatal("API request was made for a JSON message one byte over the ceiling")
		}
	})
}

func TestCSVAttachmentRejectsUnsafeEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name, filename string
		extraRecipient bool
	}{
		{name: "header break", filename: "inventory.csv\r\nX-Extra: value"},
		{name: "path", filename: "../inventory.csv"},
		{name: "multiple recipients", filename: "inventory.csv", extraRecipient: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := messageWithCSV(t, csvAttachmentFixture{tc.filename, []byte("count\n2\n")})
			if tc.extraRecipient {
				message.To = append(message.To, "another@example.test")
			}
			dialled, requested := false, false
			smtp := &smtpSender{from: message.From, dial: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
				dialled = true
				return nil, ErrUnavailable
			}}
			api, err := newCloudflareAPISender(&http.Client{Transport: csvRequestSink(func(*http.Request) { requested = true })}, apiTestConfig())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := smtp.Send(context.Background(), message); err == nil || dialled {
				t.Error("invalid CSV envelope reached SMTP")
			}
			if _, err := api.Send(context.Background(), message); err == nil || requested {
				t.Error("invalid CSV envelope reached the API")
			}
		})
	}
}

type csvRequestSink func(*http.Request)

func (sink csvRequestSink) RoundTrip(r *http.Request) (*http.Response, error) {
	defer func() { _ = r.Body.Close() }()
	sink(r)
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(`{"success":true,"result":{"queued":["recipient@example.test"]}}`)),
	}, nil
}
