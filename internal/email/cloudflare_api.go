package email

import (
	"context"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"time"

	cloudflare "github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/email_sending"
	"github.com/cloudflare/cloudflare-go/v7/option"
	"github.com/cloudflare/cloudflare-go/v7/shared"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	emaillimits "github.com/m7kni/brewmdm-protocol/go/email"
)

type cloudflareEmailSendingClient interface {
	Send(context.Context, email_sending.EmailSendingSendParams, ...option.RequestOption) (*email_sending.EmailSendingSendResponse, error)
}

// cloudflareAPISender uses the supported cloudflare-go/v7 Email Sending
// surface. SDK retries are disabled so this package owns retry policy.
type cloudflareAPISender struct {
	client      cloudflareEmailSendingClient
	accountID   string
	from        Address
	retryDelays []time.Duration
	sleep       func(context.Context, time.Duration) error
}

func newCloudflareAPISender(httpClient *http.Client, config Config) (*cloudflareAPISender, error) {
	if httpClient == nil || config.Transport != TransportCloudflareAPI || !validAccountID(config.cloudflareAccountID) || len(config.cloudflareAPIToken.material) == 0 || !validAddress(config.From.Address) || !validDisplayName(config.From.Name) {
		return nil, ErrUnavailable
	}
	token := config.cloudflareAPIToken.bytes()
	defer clearSecret(token)
	clientCopy := *httpClient
	clientCopy.Transport = obs.OutboundTransport(clientCopy.Transport)
	apiClient := cloudflare.NewClient(
		option.WithAPIToken(string(token)),
		option.WithHTTPClient(&clientCopy),
		option.WithMaxRetries(0),
	)
	delays := make([]time.Duration, 0, len(emaillimits.EmailV1CloudflareApiRetryDelaysSeconds))
	for _, seconds := range emaillimits.EmailV1CloudflareApiRetryDelaysSeconds {
		if seconds > uint64(math.MaxInt64/int64(time.Second)) {
			return nil, ErrUnavailable
		}
		delays = append(delays, time.Duration(seconds)*time.Second) // #nosec G115 -- checked against Duration capacity above.
	}
	return &cloudflareAPISender{client: apiClient.EmailSending, accountID: config.cloudflareAccountID, from: config.From, retryDelays: delays, sleep: sleepContext}, nil
}

func (sender *cloudflareAPISender) Send(ctx context.Context, message Message) (Receipt, error) {
	return sender.send(ctx, message, true)
}

func (sender *cloudflareAPISender) send(ctx context.Context, message Message, retryServerError bool) (Receipt, error) {
	if ctx == nil || sender == nil || sender.client == nil || !validAccountID(sender.accountID) || !sameAddress(message.From, sender.from) {
		return Receipt{}, ErrUnavailable
	}
	if err := validateMessage(message, ^uint64(0)); err != nil {
		return Receipt{}, err
	}
	parameters := cloudflareParameters(sender.accountID, message)
	if len(message.CSVAttachments) > 0 {
		// Use the SDK's own request encoder so escaping and wrapper bytes
		// count. This is our shared message ceiling, not a provider quota.
		wire, err := parameters.MarshalJSON()
		if err != nil {
			return Receipt{}, ErrUnavailable
		}
		size := uint64(len(wire))
		clearSecret(wire)
		if size > emaillimits.EmailV1SmtpMaximumMessageBytes {
			return Receipt{}, ErrAttachmentTooLarge
		}
	}
	var priorAttemptInDoubt bool
	for attempt := 0; ; attempt++ {
		result, err := sender.client.Send(ctx, parameters)
		if err == nil && result != nil {
			return Receipt{
				Transport:           TransportCloudflareAPI,
				Delivered:           append([]string(nil), result.Delivered...),
				Queued:              append([]string(nil), result.Queued...),
				PermanentBounces:    append([]string(nil), result.PermanentBounces...),
				PriorAttemptInDoubt: priorAttemptInDoubt,
			}, nil
		}
		var apiError *cloudflare.Error
		if !errors.As(err, &apiError) || attempt >= len(sender.retryDelays) {
			return Receipt{}, ErrUnavailable
		}
		switch apiError.StatusCode {
		case http.StatusTooManyRequests:
			// A rate limit does not change what we know about earlier attempts.
		case http.StatusInternalServerError:
			// A server error may follow acceptance. A Settings test stops
			// here; neither a later rate limit nor a bounce can resolve it.
			if !retryServerError {
				return Receipt{}, ErrUnavailable
			}
			priorAttemptInDoubt = true
		default:
			return Receipt{}, ErrUnavailable
		}
		if sender.sleep == nil || sender.sleep(ctx, sender.retryDelays[attempt]) != nil {
			return Receipt{}, ErrUnavailable
		}
	}
}

func cloudflareParameters(accountID string, message Message) email_sending.EmailSendingSendParams {
	recipients := make([]email_sending.EmailSendingSendParamsToArrayItemUnion, 0, len(message.To))
	for _, recipient := range message.To {
		recipients = append(recipients, shared.UnionString(recipient))
	}
	from := email_sending.EmailSendingSendParamsFromEmailSendingEmailAddressObject{Address: cloudflare.F(message.From.Address)}
	if message.From.Name != "" {
		from.Name = cloudflare.F(message.From.Name)
	}
	parameters := email_sending.EmailSendingSendParams{
		AccountID: cloudflare.F(accountID),
		From:      cloudflare.F[email_sending.EmailSendingSendParamsFromUnion](from),
		Subject:   cloudflare.F(message.Subject),
		HTML:      cloudflare.F(message.HTML),
		Text:      cloudflare.F(message.Text),
		To:        cloudflare.F[email_sending.EmailSendingSendParamsToUnion](email_sending.EmailSendingSendParamsToArray(recipients)),
	}
	if len(message.CSVAttachments) > 0 {
		files := make([]email_sending.EmailSendingSendParamsAttachmentUnion, 0, len(message.CSVAttachments))
		for _, file := range message.CSVAttachments {
			files = append(files, email_sending.EmailSendingSendParamsAttachment{
				Filename: cloudflare.F(file.Filename), Content: cloudflare.F(base64.StdEncoding.EncodeToString(file.Content)),
				Disposition: cloudflare.F(email_sending.EmailSendingSendParamsAttachmentsDispositionAttachment),
				Type:        cloudflare.F("text/csv"),
			})
		}
		parameters.Attachments = cloudflare.F(files)
	}
	if len(message.Headers) > 0 {
		parameters.Headers = cloudflare.F(message.Headers)
	}
	if message.ReplyTo != nil {
		replyTo := email_sending.EmailSendingSendParamsReplyToEmailSendingEmailAddressObject{Address: cloudflare.F(message.ReplyTo.Address)}
		if message.ReplyTo.Name != "" {
			replyTo.Name = cloudflare.F(message.ReplyTo.Name)
		}
		parameters.ReplyTo = cloudflare.F[email_sending.EmailSendingSendParamsReplyToUnion](replyTo)
	}
	return parameters
}

func sameAddress(left, right Address) bool { return left == right }

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (*cloudflareAPISender) String() string   { return "email.cloudflareAPISender([REDACTED])" }
func (*cloudflareAPISender) GoString() string { return "email.cloudflareAPISender([REDACTED])" }

var _ Sender = (*cloudflareAPISender)(nil)
