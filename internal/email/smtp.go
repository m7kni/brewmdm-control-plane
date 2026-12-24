package email

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

type smtpSender struct {
	host     string
	port     uint64
	username string
	password secret
	from     Address
	dial     SMTPTLSDialer
}

func newSMTPSender(config Config, dial SMTPTLSDialer) (*smtpSender, error) {
	if dial == nil || config.Transport != TransportSMTP || !validSMTPHost(config.smtpHost) || config.smtpPort != emaillimits.EmailV1SmtpImplicitTlsPort || config.smtpUsername != "api_token" || len(config.smtpPassword.material) == 0 || !validAddress(config.From.Address) || !validDisplayName(config.From.Name) {
		return nil, ErrUnavailable
	}
	return &smtpSender{host: config.smtpHost, port: config.smtpPort, username: config.smtpUsername, password: secret{material: config.smtpPassword.bytes()}, from: config.From, dial: dial}, nil
}

func (sender *smtpSender) Send(ctx context.Context, message Message) (Receipt, error) {
	if ctx == nil || sender == nil || sender.dial == nil || !sameAddress(message.From, sender.from) {
		return Receipt{}, ErrUnavailable
	}
	if err := validateMessage(message, emaillimits.EmailV1SmtpMaximumRecipientsPerSession); err != nil {
		return Receipt{}, err
	}
	wired, err := smtpMessage(message)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	defer clearSecret(wired)
	if uint64(len(wired)) > emaillimits.EmailV1SmtpMaximumMessageBytes {
		if len(message.CSVAttachments) > 0 {
			return Receipt{}, ErrAttachmentTooLarge
		}
		return Receipt{}, ErrUnavailable
	}
	address := net.JoinHostPort(sender.host, strconv.FormatUint(sender.port, 10))
	connection, err := sender.dial(ctx, "tcp", address, &tls.Config{ServerName: sender.host})
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	defer func() { _ = connection.Close() }()
	if err := connection.SetDeadline(time.Now().Add(time.Duration(emaillimits.EmailV1SmtpAuthenticationTimeoutSeconds) * time.Second)); err != nil {
		return Receipt{}, ErrUnavailable
	}
	client, err := smtp.NewClient(connection, sender.host)
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	defer func() { _ = client.Quit() }()
	password := sender.password.bytes()
	defer clearSecret(password)
	if err := client.Auth(smtp.PlainAuth("", sender.username, string(password), sender.host)); err != nil {
		return Receipt{}, ErrUnavailable
	}
	if err := connection.SetDeadline(time.Now().Add(time.Duration(emaillimits.EmailV1SmtpDataTimeoutSeconds) * time.Second)); err != nil {
		return Receipt{}, ErrUnavailable
	}
	if err := client.Mail(message.From.Address); err != nil {
		return Receipt{}, ErrUnavailable
	}
	for _, recipient := range message.To {
		if err := client.Rcpt(recipient); err != nil {
			return Receipt{}, ErrUnavailable
		}
	}
	writer, err := client.Data()
	if err != nil {
		return Receipt{}, ErrUnavailable
	}
	if _, err := writer.Write(wired); err != nil {
		_ = writer.Close()
		return Receipt{}, ErrUnavailable
	}
	if err := writer.Close(); err != nil {
		return Receipt{}, ErrUnavailable
	}
	return Receipt{Transport: TransportSMTP, Queued: append([]string(nil), message.To...)}, nil
}

func smtpMessage(message Message) ([]byte, error) {
	var output bytes.Buffer
	if _, err := fmt.Fprintf(&output, "From: %s\r\n", mailAddress(message.From)); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(&output, "To: %s\r\n", strings.Join(message.To, ", ")); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(&output, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", message.Subject)); err != nil {
		return nil, err
	}
	if message.ReplyTo != nil {
		if _, err := fmt.Fprintf(&output, "Reply-To: %s\r\n", mailAddress(*message.ReplyTo)); err != nil {
			return nil, err
		}
	}
	for name, value := range message.Headers {
		if _, err := fmt.Fprintf(&output, "%s: %s\r\n", name, value); err != nil {
			return nil, err
		}
	}
	outer := multipart.NewWriter(&output)
	if len(message.CSVAttachments) == 0 {
		if _, err := fmt.Fprintf(&output, "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%q\r\n\r\n", outer.Boundary()); err != nil {
			return nil, err
		}
		if err := writeAlternative(outer, message); err != nil {
			return nil, err
		}
		return output.Bytes(), nil
	}
	if _, err := fmt.Fprintf(&output, "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=%q\r\n\r\n", outer.Boundary()); err != nil {
		return nil, err
	}
	var bodies bytes.Buffer
	alternative := multipart.NewWriter(&bodies)
	if err := writeAlternative(alternative, message); err != nil {
		return nil, err
	}
	defer clearSecret(bodies.Bytes())
	body, err := outer.CreatePart(textproto.MIMEHeader{"Content-Type": {mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": alternative.Boundary()})}})
	if err != nil {
		return nil, err
	}
	if _, err := body.Write(bodies.Bytes()); err != nil {
		return nil, err
	}
	for _, file := range message.CSVAttachments {
		part, err := outer.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {"text/csv"},
			"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": file.Filename})},
			"Content-Transfer-Encoding": {"base64"},
		})
		if err != nil {
			return nil, err
		}
		if err := writeMIMEBase64(part, file.Content); err != nil {
			return nil, err
		}
	}
	if err := outer.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func writeAlternative(boundary *multipart.Writer, message Message) error {
	textPart, err := boundary.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"8bit"}})
	if err != nil {
		return err
	}
	if _, err := textPart.Write([]byte(message.Text)); err != nil {
		return err
	}
	htmlPart, err := boundary.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}, "Content-Transfer-Encoding": {"8bit"}})
	if err != nil {
		return err
	}
	if _, err := htmlPart.Write([]byte(message.HTML)); err != nil {
		return err
	}
	return boundary.Close()
}

func writeMIMEBase64(part io.Writer, content []byte) error {
	// RFC 2045 limits base64 to 76 characters per line (57 decoded bytes).
	const lineBytes = 57
	var line [76 + len("\r\n")]byte
	defer clearSecret(line[:])
	copy(line[76:], "\r\n")
	for len(content) > lineBytes {
		base64.StdEncoding.Encode(line[:76], content[:lineBytes])
		if _, err := part.Write(line[:]); err != nil {
			return err
		}
		content = content[lineBytes:]
	}
	last := line[:base64.StdEncoding.EncodedLen(len(content))]
	base64.StdEncoding.Encode(last, content)
	_, err := part.Write(last)
	return err
}

func mailAddress(address Address) string {
	return (&mail.Address{Name: address.Name, Address: address.Address}).String()
}

func dialImplicitTLS(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error) {
	dialer := &tls.Dialer{Config: config}
	return dialer.DialContext(ctx, network, address)
}

var _ Sender = (*smtpSender)(nil)
