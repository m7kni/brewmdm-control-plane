package ade

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPublicFileTokenBoundary(t *testing.T) {
	t.Parallel()
	src, _ := NewFileTokenSource(func() time.Time { return fixtureNow })
	good := tokenJSON(strconv.Quote(fixtureNow.Add(time.Hour).Format(time.RFC3339Nano)))
	c := fixtureFile(t, good)
	token, err := src.Load(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{src, *src, token, *token, c} {
		if s := fmt.Sprintf("%#v", v); strings.Contains(s, "consumer +/") || strings.Contains(s, c.Reference) || strings.Contains(s, c.Version) {
			t.Fatal("file boundary formatting leaked")
		}
	}
	token.Clear()
	if len(token.consumerSecret) != 0 || !token.expiresAt.IsZero() || token.coordinates.Reference != "" {
		t.Fatal("Clear retained owned state")
	}
	if err := os.WriteFile(c.Reference, append(good, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = src.Load(context.Background(), c)
	errorCode(t, err, "credential-version-mismatch")
	if err := os.WriteFile(c.Reference, good, 0644); err != nil { // #nosec G306 -- synthetic test-owned fixture deliberately exercises unsafe-mode refusal.
		t.Fatal(err)
	}
	if err := os.Chmod(c.Reference, 0644); err != nil { // #nosec G302 -- synthetic test-owned fixture deliberately exercises unsafe-mode refusal.
		t.Fatal(err)
	}
	_, err = src.Load(context.Background(), c)
	errorCode(t, err, "credential-unavailable")
	if err := os.Chmod(c.Reference, 0600); err != nil {
		t.Fatal(err)
	}
	leaf := c.Reference + "-symlink"
	if err := os.Symlink(c.Reference, leaf); err != nil {
		t.Fatal(err)
	}
	_, err = src.Load(context.Background(), CredentialCoordinates{leaf, c.Version})
	errorCode(t, err, "credential-unavailable")
	alias := filepath.Dir(c.Reference) + "-symlink"
	if err := os.Symlink(filepath.Dir(c.Reference), alias); err != nil {
		t.Fatal(err)
	}
	_, err = src.Load(context.Background(), CredentialCoordinates{filepath.Join(alias, "token.json"), c.Version})
	errorCode(t, err, "credential-unavailable")
	// Descriptor owner and file-kind checks use the real OS boundary.
	fd, err := unix.Open(c.Reference, unix.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	_ = unix.Close(fd)
	if int64(st.Uid) != int64(os.Geteuid()) {
		t.Fatal("fixture owner incorrect")
	}
	t.Log("wrong-owner negative runtime proof unverified: no chown authority; effective-UID check exercised on own opened file")
	huge := fixtureFile(t, []byte(strings.Repeat(" ", 65537)))
	_, err = src.Load(context.Background(), huge)
	errorCode(t, err, "credential-invalid")
	fifo := c.Reference + "-fifo"
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = src.Load(context.Background(), CredentialCoordinates{fifo, c.Version})
	errorCode(t, err, "credential-unavailable")
	invalid := c
	invalid.Version = "sha256:" + strings.Repeat("A", 64)
	_, err = src.Load(context.Background(), invalid)
	errorCode(t, err, "credential-invalid")
	invalid = c
	invalid.Reference = filepath.Dir(c.Reference) + "/./token.json"
	_, err = src.Load(context.Background(), invalid)
	errorCode(t, err, "credential-invalid")
}
func TestPublicInvalidExpiryNeverReachesHTTP(t *testing.T) {
	t.Parallel()
	calls := 0
	source, _ := NewFileTokenSource(func() time.Time { return fixtureNow })
	c, err := NewClient(ClientConfig{UserAgent: "BrewMDM fixture", Now: func() time.Time { return fixtureNow }, Transport: checkedTransport(t, func(*http.Request) (*http.Response, error) { calls++; return response(500, "{}", ""), nil })}, source)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		expiry string
		want   ADEErrorCode
	}{{`null`, "credential-invalid"}, {`"not-a-time"`, "credential-invalid"}, {strconv.Quote(fixtureNow.Format(time.RFC3339)), "credential-expired"}} {
		coordinates := fixtureFile(t, tokenJSON(tc.expiry))
		_, loadErr := source.Load(context.Background(), coordinates)
		errorCode(t, loadErr, tc.want)
		errorCode(t, c.BindCredential(context.Background(), coordinates), tc.want)
		_, err = c.FetchDevices(context.Background(), "")
		errorCode(t, err, "credential-unavailable")
	}
	missing := strings.Replace(string(tokenJSON(`"2031-01-01T00:00:00Z"`)), `,"access_token_expiry":"2031-01-01T00:00:00Z"`, "", 1)
	dup := strings.TrimSuffix(string(tokenJSON(`"2031-01-01T00:00:00Z"`)), "}") + `,"consumer_key":"duplicate"}`
	for _, raw := range []string{missing, dup, string(tokenJSON(`"2031-01-01T00:00:00Z"`)) + "{}"} {
		errorCode(t, c.BindCredential(context.Background(), fixtureFile(t, []byte(raw))), "credential-invalid")
	}
	if calls != 0 {
		t.Fatal("invalid expiry/JSON reached HTTP")
	}
}
func TestPublicFileResolutionRace(t *testing.T) {
	t.Parallel()
	source, _ := NewFileTokenSource(func() time.Time { return fixtureNow })
	safe := fixtureFile(t, []byte(`{"not":"a-token"}`))
	redirected := fixtureFile(t, tokenJSON(`"2031-01-01T00:00:00Z"`))
	// The version intentionally describes only the forbidden symlink destination.
	// Legitimate direct opens may fail version/parse checks; NO load may succeed.
	coords := CredentialCoordinates{safe.Reference, redirected.Version}
	parent := filepath.Dir(safe.Reference)
	parked := parent + "-parked"
	linkTarget := filepath.Dir(redirected.Reference)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	failures := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for iteration := 0; ; iteration++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := os.Rename(parent, parked); err != nil {
				failures <- err
				return
			}
			if err := os.Symlink(linkTarget, parent); err != nil {
				failures <- err
				return
			}
			// Archive the test-created symlink; never discard fixture bytes.
			if err := os.Rename(parent, parent+"-link-"+strconv.Itoa(iteration)); err != nil {
				failures <- err
				return
			}
			if err := os.Rename(parked, parent); err != nil {
				failures <- err
				return
			}
		}
	}()
	succeeded := false
	for range 1000 {
		token, err := source.Load(context.Background(), coords)
		if err == nil {
			token.Clear()
			succeeded = true
			break
		}
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-failures:
		t.Fatal(err)
	default:
	}
	if succeeded {
		t.Fatal("ancestor symlink won resolution race")
	}
}
