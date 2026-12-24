package httpapi

import (
	"crypto/rand"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Use the real browser session store, including double-submit credentials,
// on the console activation path. Only synthetic fixture credentials are used.
func removalBrowserCredentials(f *fleetApplyFixture) auth.SessionCredentials {
	f.t.Helper()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:]); err != nil {
		f.t.Fatal(err)
	}
	return credentials
}
