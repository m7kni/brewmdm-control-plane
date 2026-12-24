package push

import (
	"errors"
	"net/http"

	"golang.org/x/net/http2"
)

// errServerGoAway is a server GOAWAY that closed the connection before the
// request got a reply. It is this package's own value so that nothing outside
// this file depends on which HTTP/2 implementation reported the GOAWAY.
var errServerGoAway = errors.New("push server sent GOAWAY and closed the connection")

// goAwayTransport replaces the HTTP/2 implementation's GOAWAY error with
// errServerGoAway before nanopush sees it. nanopush v0.9.0 reads the status of
// the response when it finds an http2.GoAwayError, and there is no response, so
// the process panics; later versions turn the GOAWAY into an APNs reply it never
// was. The replacement must not wrap the original, or nanopush would find it.
type goAwayTransport struct{ *http.Transport }

func (transport goAwayTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.Transport.RoundTrip(request)
	if isServerGoAway(err) {
		return nil, errServerGoAway
	}
	return response, err
}

// isServerGoAway recognises a GOAWAY for one request, replaced or not. The
// http2legacy build tag keeps x/net's own transport instead of Go 1.27's bundled
// HTTP/2 path, which preserves the typed error.
func isServerGoAway(err error) bool {
	if errors.Is(err, errServerGoAway) {
		return true
	}
	//nolint:staticcheck // SA1019: x/net exposes no supported replacement for the typed server GOAWAY error used for retry classification and telemetry.
	var goAway http2.GoAwayError
	return errors.As(err, &goAway)
}
