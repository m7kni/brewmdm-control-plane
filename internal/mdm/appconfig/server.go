package appconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The server's own keys in the management app's configuration (#4393). The app
// has no sign-in and no address field: it learns its server from these two keys,
// so the server builds them itself, with no admin step, for every iPhone and
// iPad that has the app managed.
const (
	keyServerURL        = "ServerURL"
	keyOrganisationName = "OrganisationName"
	keyBootstrap        = "Bootstrap"
)

// ServerPlaceholderPrefix starts the only body queued for a server-built
// ApplicationConfiguration. It carries the app and a digest of the values, so a
// changed origin or organisation name is a different body and is queued again.
// The configuration itself is built when the command is delivered.
const ServerPlaceholderPrefix = "BREWMDM-SERVER:ApplicationConfiguration:"

// ErrServerObsolete means a queued server-built configuration no longer
// applies: the setting was cleared, the device left, or the app moved to
// declarative management.
var ErrServerObsolete = errors.New("server app configuration no longer applies")

// ServerValues are the values the server puts in the management app's
// configuration. A zero value means there is nothing to deliver.
type ServerValues struct {
	// Bundle is the management app named in Settings.
	Bundle string
	// ServerURL is the HTTPS origin of the device-facing server.
	ServerURL string
	// OrganisationName is left empty when Settings has none.
	OrganisationName string

	// Set for one device by ForDevice; never logged or stored.
	bootstrapper Bootstrapper
	bootstrapID  uuid.UUID
	bootstrap    string
}

// Bootstrapper answers the single-use value one device's configuration carries
// for the app to exchange for a session: a zero id and empty value when there is
// none to deliver.
type Bootstrapper interface {
	Bootstrap(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) (uuid.UUID, string, error)
	// EndLost ends the session of a device that no longer qualifies for one.
	EndLost(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) error
}

// WithBootstrap makes each device's configuration carry its bootstrap (#4394).
func (v ServerValues) WithBootstrap(bootstrapper Bootstrapper) ServerValues {
	v.bootstrapper = bootstrapper
	return v
}

// ForDevice returns the values with the device's bootstrap set.
func (v ServerValues) ForDevice(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (ServerValues, error) {
	if v.bootstrapper == nil || !v.Active() {
		return v, nil
	}
	id, value, err := v.bootstrapper.Bootstrap(ctx, tx, enrolment, v.Bundle)
	if err != nil {
		return ServerValues{}, err
	}
	v.bootstrapID, v.bootstrap = id, value
	return v, nil
}

// ServerSource reads the values in tx, or through the pool when tx is nil.
type ServerSource func(ctx context.Context, tx pgx.Tx) (ServerValues, error)

// NewServerValues builds the values from the Settings bundle identifier, the
// configured device origin and the organisation name. The origin is the
// configured one, never a request header. Nothing is delivered without an
// HTTPS origin, and an organisation name that holds a placeholder marker is
// left out, so no key is ever empty or unexpanded.
func NewServerValues(bundle, origin, organisation string) ServerValues {
	address := httpsOrigin(origin)
	if !validBundle(bundle) || address == "" {
		return ServerValues{}
	}
	values := ServerValues{Bundle: bundle, ServerURL: address}
	if organisation != "" && !strings.Contains(organisation, configvariable.MarkerOpen) {
		values.OrganisationName = organisation
	}
	return values
}

// httpsOrigin returns scheme and host (with any port) of an HTTPS origin, or
// "" for anything else: a path, query, fragment or credentials.
func httpsOrigin(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return ""
	}
	return "https://" + parsed.Host
}

// Active reports whether anything is delivered.
func (v ServerValues) Active() bool { return v.Bundle != "" && v.ServerURL != "" }

func (v ServerValues) digest() string {
	input := "brewmdm.app-server-configuration.v1\x00" + v.Bundle + "\x00" + v.ServerURL + "\x00" + v.OrganisationName
	// The id, not the value: the digest is stored with the queued command.
	if v.bootstrapID != uuid.Nil {
		input += "\x00" + v.bootstrapID.String()
	}
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:16])
}

func (v ServerValues) placeholder() []byte {
	return []byte(ServerPlaceholderPrefix + v.Bundle + ":" + v.digest())
}

// IsServerPlaceholder reports whether raw is a queued server-built body.
func IsServerPlaceholder(raw []byte) bool {
	_, ok := parseServerPlaceholder(raw)
	return ok
}

func parseServerPlaceholder(raw []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(raw, []byte(ServerPlaceholderPrefix))
	if !ok {
		return "", false
	}
	text := string(rest)
	cut := strings.LastIndex(text, ":")
	if cut < 0 || len(text)-cut-1 != 32 || !validBundle(text[:cut]) {
		return "", false
	}
	return text[:cut], true
}

// mobileTarget reports an iPhone or iPad. macOS and every other device receive
// nothing from the server.
func mobileTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return false, err
	}
	return target.OS == "iOS" || target.OS == "iPadOS", nil
}

// serverOverlay answers the values to merge into a library configuration of
// bundle for this device. A settings read that fails parks the command rather
// than delivering a dictionary without the server's keys.
func serverOverlay(ctx context.Context, tx pgx.Tx, source ServerSource, enrolment uuid.UUID, bundle string) (ServerValues, bool, error) {
	if source == nil {
		return ServerValues{}, false, nil
	}
	values, err := source(ctx, tx)
	if err != nil {
		return ServerValues{}, false, ErrUndeliverable
	}
	if !values.Active() || !strings.EqualFold(values.Bundle, bundle) {
		return ServerValues{}, false, nil
	}
	mobile, err := mobileTarget(ctx, tx, enrolment)
	if err != nil || !mobile {
		return values, mobile, err
	}
	values, err = values.ForDevice(ctx, tx, enrolment)
	return values, true, err
}

// withServerKeys returns the plist dictionary of raw (nil is an empty one) with
// the server's keys set. The server's keys win a clash and every other key of
// raw is kept exactly as stored.
func withServerKeys(raw []byte, values ServerValues) ([]byte, error) {
	var out bytes.Buffer
	out.WriteString(`<plist version="1.0"><dict>`)
	if raw != nil {
		inner, ok := bytes.CutPrefix(raw, []byte(`<plist version="1.0">`))
		if ok {
			inner, ok = bytes.CutSuffix(inner, []byte(`</plist>`))
		}
		if !ok {
			return nil, ErrUndeliverable
		}
		if err := copyEntriesWithout(&out, inner, map[string]bool{keyServerURL: true, keyOrganisationName: true, keyBootstrap: true}); err != nil {
			return nil, err
		}
	}
	writeStringEntry(&out, keyServerURL, values.ServerURL)
	if values.OrganisationName != "" {
		writeStringEntry(&out, keyOrganisationName, values.OrganisationName)
	}
	if values.bootstrap != "" {
		writeStringEntry(&out, keyBootstrap, values.bootstrap)
	}
	out.WriteString("</dict></plist>")
	return out.Bytes(), nil
}

func writeStringEntry(out *bytes.Buffer, key, value string) {
	out.WriteString("<key>" + key + "</key><string>")
	_ = xml.EscapeText(out, []byte(value))
	out.WriteString("</string>")
}

// copyEntriesWithout copies the key and value pairs of the top-level dictionary
// in inner, byte for byte, except those whose key is in drop. inner was
// validated when it was saved.
func copyEntriesWithout(dst *bytes.Buffer, inner []byte, drop map[string]bool) error {
	decoder := xml.NewDecoder(bytes.NewReader(inner))
	depth, inEntry := 0, false
	var key string
	var start int64
	for {
		before := decoder.InputOffset()
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrUndeliverable
		}
		switch element := token.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 && element.Name.Local != "dict" {
				return ErrUndeliverable
			}
			if depth == 2 && !inEntry {
				if element.Name.Local != "key" {
					return ErrUndeliverable
				}
				text, ok := scalar(decoder)
				if !ok {
					return ErrUndeliverable
				}
				key, start, inEntry = text, before, true
				depth--
			}
		case xml.EndElement:
			depth--
			if depth == 1 && inEntry {
				if !drop[key] {
					dst.Write(inner[start:decoder.InputOffset()])
				}
				inEntry = false
			}
		}
	}
}

// serverManagedSQL is true when the device acknowledged the app's install. The
// declarative route and latched ownership never reach it: declarativeConflict
// has already sent those to the declarative path.
const serverManagedSQL = `SELECT EXISTS (SELECT 1 FROM mdm_apps_books_installs i JOIN mdm_apps_books_asset_bundles b USING(adam_id)
 JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.state='acknowledged'
 WHERE i.enrolment_id=$1 AND i.retired_at IS NULL AND lower(b.bundle_identifier)=lower($2))`

// serverRetryLimit and serverRetryAfter bound how often a configuration the
// device refused or never took is queued again. A later change of the values is
// a new body and is queued at once.
const (
	serverRetryLimit = 4
	serverRetryAfter = "15 minutes"
)

// ReconcileServerTx queues the server-built configuration for one iPhone or
// iPad when its values differ from the last body queued for the device. A
// device that has not yet taken the app is left alone, as is a device whose
// app is managed declaratively: the declarative path carries it.
func ReconcileServerTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, source ServerSource, expires time.Time) error {
	if source == nil {
		return nil
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	values, err := source(ctx, tx)
	if err != nil || !values.Active() {
		return err
	}
	mobile, err := mobileTarget(ctx, tx, enrolment)
	if err != nil || !mobile {
		return err
	}
	// A report that the app is gone ends its session here: the checks below
	// stop at such a device, and a removed app never calls to be refused.
	if values.bootstrapper != nil {
		if err := values.bootstrapper.EndLost(ctx, tx, enrolment, values.Bundle); err != nil {
			return err
		}
	}
	generation, eligible, err := serverTarget(ctx, tx, enrolment)
	if err != nil || !eligible || !generation.Valid {
		return err
	}
	conflict, err := declarativeConflict(ctx, tx, enrolment, values.Bundle)
	if err != nil || conflict {
		return err
	}
	var managed bool
	if err := tx.QueryRow(ctx, serverManagedSQL, enrolment, values.Bundle).Scan(&managed); err != nil || !managed {
		return err
	}
	if values, err = values.ForDevice(ctx, tx, enrolment); err != nil {
		return err
	}
	placeholder := values.placeholder()
	prefix := []byte(ServerPlaceholderPrefix + values.Bundle + ":")
	var latest []byte
	var state string
	var waited bool
	var attempts int64
	err = tx.QueryRow(ctx, `SELECT c.raw_payload,q.state,c.created_at <= clock_timestamp() - interval '`+serverRetryAfter+`',
 (SELECT count(*) FROM mdm_enrolment_queue q2 JOIN mdm_commands c2 ON c2.id=q2.command_id
  WHERE q2.enrolment_id=$1 AND c2.request_type='Settings' AND c2.raw_payload=$4 AND c2.created_at > clock_timestamp() - interval '24 hours')
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type='Settings' AND substring(c.raw_payload FROM 1 FOR $3::int)=$2
 ORDER BY q.queue_position DESC LIMIT 1`, enrolment, prefix, len(prefix), placeholder).Scan(&latest, &state, &waited, &attempts)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	case state == "queued" && values.bootstrapper != nil:
		// A command not yet sent is built from the values at delivery, so a
		// device that is away does not collect one for each new bootstrap.
		return nil
	case !bytes.Equal(latest, placeholder):
	case state == "queued" || state == "in_flight" || state == "acknowledged":
		return nil
	case (state == "failed" || state == "parked") && waited && attempts < serverRetryLimit:
	default:
		return nil
	}
	command, commandUUID, queue := uuid.New(), uuid.New(), uuid.New()
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("server app configuration"), command, commandUUID.String(), "Settings", placeholder, expires); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,COALESCE(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, enrolment, command)
	return err
}

// MaterialiseServer builds the Settings body for a queued server-built
// configuration from the values as they stand at delivery. A library
// configuration an admin gave the same app is merged in, with the server's keys
// winning a clash. It returns ErrServerObsolete when nothing applies any more.
func MaterialiseServer(ctx context.Context, tx pgx.Tx, envelope *brewcrypto.InstanceDEKManager, source ServerSource, enrolment uuid.UUID, placeholder []byte, commandUUID string) ([]byte, error) {
	bundle, ok := parseServerPlaceholder(placeholder)
	if !ok || source == nil {
		return nil, ErrServerObsolete
	}
	values, err := source(ctx, tx)
	if err != nil {
		return nil, ErrUndeliverable
	}
	if !values.Active() || values.Bundle != bundle {
		return nil, ErrServerObsolete
	}
	mobile, err := mobileTarget(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	generation, eligible, err := serverTarget(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	conflict, err := declarativeConflict(ctx, tx, enrolment, bundle)
	if err != nil {
		return nil, err
	}
	if !mobile || !eligible || !generation.Valid || conflict {
		return nil, ErrServerObsolete
	}
	if values, err = values.ForDevice(ctx, tx, enrolment); err != nil {
		return nil, err
	}
	library, err := libraryDictionary(ctx, tx, envelope, enrolment, generation, bundle)
	if err != nil {
		return nil, err
	}
	defer clear(library)
	merged, err := withServerKeys(library, values)
	if err != nil {
		return nil, err
	}
	defer clear(merged)
	return settingsBody(commandUUID, bundle, merged)
}

// libraryDictionary opens the revision an admin's assignment currently selects
// for this device, or returns nil when none does.
func libraryDictionary(ctx context.Context, tx pgx.Tx, envelope *brewcrypto.InstanceDEKManager, enrolment uuid.UUID, generation pgtype.UUID, bundle string) ([]byte, error) {
	var libraryBundle string
	var intent uuid.UUID
	var revision pgtype.Int8
	err := tx.QueryRow(ctx, `SELECT t.bundle_identifier,t.intent_id,t.desired_revision FROM mdm_app_config_targets t
 WHERE t.enrolment_id=$1 AND t.authentication_generation=$2 AND lower(t.bundle_identifier)=lower($3)
 AND NOT t.ddm_conflict AND t.desired_revision IS NOT NULL`, enrolment, generation, bundle).Scan(&libraryBundle, &intent, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	current, err := readDesired(ctx, tx, enrolment, libraryBundle)
	if err != nil {
		return nil, err
	}
	if current != revision {
		// Sending the server's keys alone would clear the admin's, so that needs
		// the same authority as a withdrawal. Otherwise the command waits.
		if !current.Valid {
			allowed, err := clearAllowed(ctx, tx, enrolment, libraryBundle, generation)
			if err != nil || allowed {
				return nil, err
			}
		}
		return nil, ErrUndeliverable
	}
	if envelope == nil {
		return nil, ErrUndeliverable
	}
	var sealed brewcrypto.SealedFileVaultSecret
	err = tx.QueryRow(ctx, `SELECT dek_generation,aad_version,nonce,ciphertext,tag FROM mdm_app_config_material($1)`, intent).
		Scan(&sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUndeliverable
	}
	if err != nil {
		return nil, err
	}
	return envelope.OpenMDMAppConfigurationInTx(ctx, tx, libraryBundle, revision.Int64, sealed)
}
