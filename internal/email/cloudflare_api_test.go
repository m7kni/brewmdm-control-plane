package email

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/email_sending"
	"github.com/cloudflare/cloudflare-go/v7/option"
)

func TestCloudflareAPISenderUsesFrozenFieldsHeadersAndRetryPolicy(t *testing.T) {
	for _, test := range []struct {
		name       string
		statuses   []int
		wantCalls  int
		wantErr    bool
		wantSleeps int
	}{
		{name: "retry 429", statuses: []int{http.StatusTooManyRequests, http.StatusOK}, wantCalls: len([]int{http.StatusTooManyRequests, http.StatusOK}), wantSleeps: 1},
		{name: "retry 500", statuses: []int{http.StatusInternalServerError, http.StatusOK}, wantCalls: len([]int{http.StatusInternalServerError, http.StatusOK}), wantSleeps: 1},
		{name: "do not retry 400", statuses: []int{http.StatusBadRequest}, wantCalls: len([]int{http.StatusBadRequest}), wantErr: true},
		{name: "do not retry 401", statuses: []int{http.StatusUnauthorized}, wantCalls: len([]int{http.StatusUnauthorized}), wantErr: true},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				calls++
				if request.Method != http.MethodPost || request.URL.Path != "/accounts/0123456789abcdef/email/sending/send" {
					t.Fatalf("request target = %s %s", request.Method, request.URL.Path)
				}
				if got := request.Header.Get("Authorization"); got != "Bearer token" {
					t.Fatalf("Authorization = %q", got)
				}
				var body map[string]any
				if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
					t.Fatalf("decode request: %v", err)
				}
				from, ok := body["from"].(map[string]any)
				if !ok || from["address"] != "sender@example.test" || from["name"] != "BrewMDM" || body["reply_to"].(map[string]any)["address"] != "reply@example.test" {
					t.Fatalf("frozen address fields = %#v", body)
				}
				if headers, ok := body["headers"].(map[string]any); !ok || headers["In-Reply-To"] != "<prior@example.test>" || headers["X-Campaign-ID"] != "correlation" {
					t.Fatalf("headers = %#v", body["headers"])
				}
				status := test.statuses[calls-1]
				writer.Header().Set("Content-Type", "application/json")
				writer.WriteHeader(status)
				if status == http.StatusOK {
					_, _ = writer.Write([]byte(`{"success":true,"errors":[],"messages":[],"result":{"delivered":["recipient@example.test"],"queued":[],"permanent_bounces":[],"message_id":"provider-only"}}`))
				}
			}))
			defer server.Close()
			sender, err := newCloudflareAPISender(server.Client(), apiTestConfig())
			if err != nil {
				t.Fatalf("newCloudflareAPISender() error = %v", err)
			}
			sender.client = email_sending.NewEmailSendingService(
				option.WithAPIToken("token"), option.WithHTTPClient(server.Client()), option.WithBaseURL(server.URL), option.WithMaxRetries(0),
			)
			sender.retryDelays = []time.Duration{0}
			sleeps := 0
			sender.sleep = func(context.Context, time.Duration) error { sleeps++; return nil }
			receipt, err := sender.Send(context.Background(), validMessage())
			if test.wantErr {
				if err == nil {
					t.Fatal("Send() error = nil")
				}
			} else if err != nil || receipt.Transport != TransportCloudflareAPI || len(receipt.Delivered) != 1 {
				t.Fatalf("Send() = %#v, %v", receipt, err)
			}
			if calls != test.wantCalls || sleeps != test.wantSleeps {
				t.Fatalf("calls/sleeps = %d/%d, want %d/%d", calls, sleeps, test.wantCalls, test.wantSleeps)
			}
		})
	}
}

func TestCloudflareAPISenderRetainsUncertaintyBeforePermanentBounce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		prior     []int
		wantDoubt bool
	}{
		{name: "bounce only"},
		{name: "rate limited then bounced", prior: []int{http.StatusTooManyRequests}},
		{name: "server error then bounced", prior: []int{http.StatusInternalServerError}, wantDoubt: true},
		{name: "server error survives later rate limit", prior: []int{http.StatusInternalServerError, http.StatusTooManyRequests}, wantDoubt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			httpClient := &http.Client{Transport: cloudflareReceiptTransport(func() (int, string) {
				calls++
				if calls <= len(tc.prior) {
					return tc.prior[calls-1], `{"success":false,"errors":[],"messages":[]}`
				}
				return http.StatusOK, `{"success":true,"errors":[],"messages":[],"result":{"permanent_bounces":["recipient@example.test"]}}`
			})}
			sender, err := newCloudflareAPISender(httpClient, apiTestConfig())
			if err != nil {
				t.Fatal(err)
			}
			sender.sleep = func(context.Context, time.Duration) error { return nil }
			message := validMessage()
			receipt, err := sender.Send(context.Background(), message)
			if err != nil || calls != len(tc.prior)+1 || !slices.Equal(receipt.PermanentBounces, message.To) {
				t.Fatalf("Send() error=%v calls=%d bounces=%v; want %d calls and the final bounce", err, calls, receipt.PermanentBounces, len(tc.prior)+1)
			}
			if receipt.PriorAttemptInDoubt != tc.wantDoubt {
				t.Fatalf("prior attempt in doubt = %t, want %t", receipt.PriorAttemptInDoubt, tc.wantDoubt)
			}
		})
	}
}

type cloudflareReceiptTransport func() (int, string)

func (reply cloudflareReceiptTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	status, body := reply()
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestCloudflareAPISenderRejectsUndocumentedOrInjectedHeaders(t *testing.T) {
	sender, err := newCloudflareAPISender(http.DefaultClient, apiTestConfig())
	if err != nil {
		t.Fatalf("newCloudflareAPISender() error = %v", err)
	}
	for _, headers := range []map[string]string{{"Bcc": "hidden@example.test"}, {"X-Campaign-ID\r\nBcc": "hidden@example.test"}, {"X-Campaign-ID": "correlation\r\nBcc: hidden@example.test"}} {
		message := validMessage()
		message.Headers = headers
		if _, err := sender.Send(context.Background(), message); err == nil {
			t.Fatalf("Send() accepted headers %#v", headers)
		}
	}
}

func apiTestConfig() Config {
	return Config{Enabled: true, Transport: TransportCloudflareAPI, From: Address{Address: "sender@example.test", Name: "BrewMDM"}, cloudflareAccountID: "0123456789abcdef", cloudflareAPIToken: newSecret("token")}
}

func validMessage() Message {
	return Message{To: []string{"recipient@example.test"}, From: Address{Address: "sender@example.test", Name: "BrewMDM"}, ReplyTo: &Address{Address: "reply@example.test"}, Subject: "Correlation", HTML: "<p>correlation</p>", Text: "correlation", Headers: map[string]string{"In-Reply-To": "<prior@example.test>", "X-Campaign-ID": "correlation"}}
}
