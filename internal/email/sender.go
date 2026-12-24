package email

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
)

// NewSender selects precisely one configured transport. A disabled mailer is
// an intentional unavailable capability, not a startup failure or fallback.
func NewSender(config Config) (Sender, error) {
	return NewSenderWithSMTPDialer(config, dialImplicitTLS)
}

// SMTPTLSDialer opens an authenticated implicit-TLS connection for SMTP.
// The dialler must verify the peer using the supplied TLS configuration.
type SMTPTLSDialer func(context.Context, string, string, *tls.Config) (net.Conn, error)

// NewSenderWithSMTPDialer selects the same transports as NewSender, with a
// caller-supplied SMTP network edge. It does not change the configured relay.
func NewSenderWithSMTPDialer(config Config, dial SMTPTLSDialer) (Sender, error) {
	if !config.Enabled {
		return unavailableSender{}, nil
	}
	switch config.Transport {
	case TransportCloudflareAPI:
		return newCloudflareAPISender(http.DefaultClient, config)
	case TransportSMTP:
		return newSMTPSender(config, dial)
	default:
		return nil, ErrUnavailable
	}
}

// SendTest sends a Settings test without replaying a Cloudflare request
// after a server error, when acceptance of the original message is unknown.
func SendTest(ctx context.Context, sender Sender, message Message) (Receipt, error) {
	if api, ok := sender.(*cloudflareAPISender); ok {
		return api.send(ctx, message, false)
	}
	return sender.Send(ctx, message)
}

type unavailableSender struct{}

func (unavailableSender) Send(context.Context, Message) (Receipt, error) {
	return Receipt{}, ErrUnavailable
}

var _ Sender = unavailableSender{}
