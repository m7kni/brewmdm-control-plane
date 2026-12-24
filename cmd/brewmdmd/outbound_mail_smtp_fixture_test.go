package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"mime"
	"net"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/email"
	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

type outboundSMTPDelivery struct {
	recipient string
	refused   bool
}

// The network edge redirects only the fixed relay to a private pipe. The real
// adapter must authenticate over TLS, issue SMTP commands and receive a receipt.
func fixtureOutboundSMTP(t *testing.T, sender, senderName, credential string, want []outboundSMTPDelivery) (func(email.Config) (email.Sender, error), func()) {
	t.Helper()
	const host = "smtp.mx.cloudflare.net"
	address := net.JoinHostPort(host, strconv.FormatUint(emaillimits.EmailV1SmtpImplicitTlsPort, 10))
	now := time.Now()
	root := newCatalogueTLSCertificate(t, nil, 1, "fixture mail CA", "", now.Add(-time.Hour), now.Add(time.Hour), true)
	leaf := newCatalogueTLSCertificate(t, &root, 2, "fixture mail server", host, now.Add(-time.Hour), now.Add(time.Hour), false)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}},
	}
	var mu sync.Mutex
	var peers sync.WaitGroup
	t.Cleanup(peers.Wait)
	var results []<-chan error
	dial := func(ctx context.Context, network, target string, config *tls.Config) (net.Conn, error) {
		if network != "tcp" || target != address || config.ServerName != host || config.InsecureSkipVerify {
			t.Error("SMTP dial did not retain the fixed relay and verified TLS")
			return nil, errors.New("invalid fixture relay")
		}
		mu.Lock()
		if len(results) >= len(want) {
			mu.Unlock()
			t.Error("unexpected extra SMTP connection")
			return nil, errors.New("unexpected fixture mail")
		}
		delivery := want[len(results)]
		result := make(chan error, 1)
		results = append(results, result)
		mu.Unlock()
		client, peer := net.Pipe()
		t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
		peers.Add(1)
		go func() {
			defer peers.Done()
			defer func() { _ = peer.Close() }()
			if err := peer.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
				result <- err
				return
			}
			result <- serveOutboundSMTPFixture(tls.Server(peer, serverTLS), sender, senderName, credential, delivery)
		}()
		clientTLS := config.Clone()
		clientTLS.RootCAs = roots
		conn := tls.Client(client, clientTLS)
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = client.Close()
			return nil, err
		}
		return conn, nil
	}
	check := func() {
		t.Helper()
		mu.Lock()
		outcomes := append([]<-chan error(nil), results...)
		mu.Unlock()
		if len(outcomes) != len(want) {
			t.Fatalf("SMTP fixture saw %d connections, want %d", len(outcomes), len(want))
		}
		for i, result := range outcomes {
			if err := <-result; err != nil {
				t.Errorf("SMTP transaction %d: %v", i+1, err)
			}
		}
	}
	return func(config email.Config) (email.Sender, error) {
		return email.NewSenderWithSMTPDialer(config, dial)
	}, check
}

func serveOutboundSMTPFixture(conn *tls.Conn, sender, senderName, credential string, delivery outboundSMTPDelivery) error {
	wire := textproto.NewConn(conn)
	if err := wire.PrintfLine("220 fixture relay ready"); err != nil {
		return err
	}
	if line, err := wire.ReadLine(); err != nil || !strings.HasPrefix(line, "EHLO ") {
		return errors.New("missing EHLO over implicit TLS")
	}
	// Offering STARTTLS must not prompt an upgrade on the encrypted connection.
	if err := wire.PrintfLine("250-fixture relay\r\n250-STARTTLS\r\n250 AUTH PLAIN"); err != nil {
		return err
	}
	exchange := func(command, response, mismatch string) error {
		if line, err := wire.ReadLine(); err != nil || line != command {
			return errors.New(mismatch)
		}
		return wire.PrintfLine("%s", response)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("\x00api_token\x00" + credential))
	if err := exchange("AUTH PLAIN "+auth, "235 authenticated", "SMTP did not use the fixed login and saved credential"); err != nil {
		return err
	}
	if err := exchange("MAIL FROM:<"+sender+">", "250 sender accepted", "SMTP did not use the saved sender"); err != nil {
		return err
	}
	command := "RCPT TO:<" + delivery.recipient + ">"
	if delivery.refused {
		if err := exchange(command, "550 recipient refused", "SMTP addressed the refused test incorrectly"); err != nil {
			return err
		}
	} else {
		if err := exchange(command, "250 recipient accepted", "SMTP did not use the expected recipient"); err != nil {
			return err
		}
		if err := exchange("DATA", "354 continue", "SMTP did not begin delivery"); err != nil {
			return err
		}
		message, err := wire.ReadDotBytes()
		if err != nil || !strings.Contains(string(message), "Content-Type: multipart/alternative") {
			return errors.New("SMTP did not deliver a complete message")
		}
		if err := checkOutboundSMTPHeaders(message, sender, senderName, delivery.recipient); err != nil {
			return err
		}
		if err := wire.PrintfLine("250 queued"); err != nil {
			return err
		}
	}
	return exchange("QUIT", "221 goodbye", "SMTP did not close the transaction")
}

// The envelope alone does not show what a recipient sees. The message headers
// must carry the saved sender identity, exactly the one recipient and a subject.
func checkOutboundSMTPHeaders(message []byte, sender, senderName, recipient string) error {
	parsed, err := mail.ReadMessage(strings.NewReader(string(message)))
	if err != nil {
		return errors.New("SMTP message headers did not parse")
	}
	if from, err := parsed.Header.AddressList("From"); err != nil || len(from) != 1 || from[0].Address != sender || from[0].Name != senderName {
		return errors.New("SMTP From header did not carry the saved sender identity")
	}
	if to, err := parsed.Header.AddressList("To"); err != nil || len(to) != 1 || to[0].Address != recipient {
		return errors.New("SMTP To header did not name the one recipient")
	}
	if subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject")); err != nil || strings.TrimSpace(subject) == "" {
		return errors.New("SMTP message had no subject")
	}
	return nil
}
