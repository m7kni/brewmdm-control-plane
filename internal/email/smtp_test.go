package email

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

func TestSMTPSenderUsesImplicitTLSAndNeverStartsTLS(t *testing.T) {
	t.Parallel()
	certificateServer := httptest.NewUnstartedServer(nil)
	certificateServer.StartTLS()
	defer certificateServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	serverErr := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			serverErr <- acceptErr
			return
		}
		defer func() { _ = connection.Close() }()
		tlsConnection := tls.Server(connection, certificateServer.TLS)
		if handshakeErr := tlsConnection.Handshake(); handshakeErr != nil {
			serverErr <- handshakeErr
			return
		}
		reader := bufio.NewReader(tlsConnection)
		if _, writeErr := tlsConnection.Write([]byte("220 smtp.example.test ready\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if line, readErr := reader.ReadString('\n'); readErr != nil || !strings.HasPrefix(line, "EHLO ") {
			serverErr <- errors.New("missing EHLO over implicit TLS")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("250-smtp.example.test\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		line, readErr := reader.ReadString('\n')
		if readErr != nil || strings.HasPrefix(line, "STARTTLS") || !strings.HasPrefix(line, "AUTH PLAIN ") {
			serverErr <- errors.New("client attempted STARTTLS or skipped AUTH PLAIN")
			return
		}
		encoded := strings.TrimSpace(strings.TrimPrefix(line, "AUTH PLAIN "))
		auth, decodeErr := base64.StdEncoding.DecodeString(encoded)
		if decodeErr != nil || string(auth) != "\x00api_token\x00token" {
			serverErr <- errors.New("AUTH PLAIN credentials are invalid")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("235 authenticated\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if line, readErr = reader.ReadString('\n'); readErr != nil || line != "MAIL FROM:<sender@example.test>\r\n" {
			serverErr <- errors.New("MAIL FROM is invalid")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("250 sender accepted\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if line, readErr = reader.ReadString('\n'); readErr != nil || line != "RCPT TO:<recipient@example.test>\r\n" {
			serverErr <- errors.New("RCPT TO is invalid")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("250 recipient accepted\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if line, readErr = reader.ReadString('\n'); readErr != nil || line != "DATA\r\n" {
			serverErr <- errors.New("DATA is missing")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("354 continue\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		var data strings.Builder
		for {
			line, dataErr := reader.ReadString('\n')
			if dataErr != nil {
				serverErr <- dataErr
				return
			}
			if line == ".\r\n" {
				break
			}
			data.WriteString(line)
		}
		if !strings.Contains(data.String(), "Content-Type: multipart/alternative") || !strings.Contains(data.String(), "correlation") {
			serverErr <- errors.New("multipart alternative message is missing")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("250 message accepted\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		if line, readErr = reader.ReadString('\n'); readErr != nil || line != "QUIT\r\n" {
			serverErr <- errors.New("QUIT is missing")
			return
		}
		if _, writeErr := tlsConnection.Write([]byte("221 goodbye\r\n")); writeErr != nil {
			serverErr <- writeErr
			return
		}
		serverErr <- nil
	}()

	port := uint64(listener.Addr().(*net.TCPAddr).Port) // #nosec G115 -- TCP test listener ports are positive and bounded.
	sender := &smtpSender{host: "127.0.0.1", port: port, username: "api_token", password: newSecret("token"), from: Address{Address: "sender@example.test", Name: "BrewMDM"}, dial: func(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error) {
		clone := config.Clone()
		clone.InsecureSkipVerify = true //nolint:gosec // local TLS test server
		return (&tls.Dialer{Config: clone}).DialContext(ctx, network, address)
	}}
	if receipt, sendErr := sender.Send(context.Background(), validMessage()); sendErr != nil || receipt.Transport != TransportSMTP || len(receipt.Queued) != 1 {
		t.Fatalf("Send() = %#v, %v", receipt, sendErr)
	}
	if result := <-serverErr; result != nil {
		t.Fatalf("SMTP server: %v", result)
	}
}

func TestSMTPSenderStopsWhenContextEnds(t *testing.T) {
	for _, phase := range []string{"read", "write"} {
		t.Run(phase, func(t *testing.T) {
			client, peer := net.Pipe()
			defer func() { _ = peer.Close() }()
			sender := &smtpSender{host: "smtp.example.test", from: validMessage().From, dial: func(context.Context, string, string, *tls.Config) (net.Conn, error) { return client, nil }}
			if phase == "write" {
				go func() { _, _ = peer.Write([]byte("220 ready\r\n")) }()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := sender.Send(ctx, validMessage()); result <- err }()
			select {
			case err := <-result:
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("Send() error = %v", err)
				}
			case <-time.After(2 * time.Second):
				_ = client.Close()
				t.Fatal("Send() did not stop on cancellation")
			}
		})
	}
}

func TestSMTPSenderRejectsRecipientCountOverProtocolLimit(t *testing.T) {
	t.Parallel()
	recipients := make([]string, int(emaillimits.EmailV1SmtpMaximumRecipientsPerSession)+1)
	for index := range recipients {
		recipients[index] = "recipient@example.test"
	}
	sender := &smtpSender{from: Address{Address: "sender@example.test"}, dial: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		t.Fatal("dial called for rejected message")
		return nil, nil
	}}
	message := validMessage()
	message.To = recipients
	if _, err := sender.Send(context.Background(), message); err == nil {
		t.Fatal("Send() accepted too many SMTP recipients")
	}
}
