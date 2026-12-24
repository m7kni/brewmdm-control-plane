package appsbooks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// A personal iPhone or iPad under User Enrolment reports no serial number, and
// Apple installs an App Store app there only from a licence assigned to a
// person. So for the management app named in Settings, and for no other app,
// BrewMDM registers the enrolment's Managed Apple Account as a user of the Apps
// and Books library and assigns that user the licence. One person's devices share
// one user, and so one licence.
// https://developer.apple.com/documentation/devicemanagement/managing-users
const (
	getUsersKey    = "getUsers"
	createUsersKey = "createUsers"
	maxUsersKey    = "maxUsers"

	// Licence outcomes of a User Enrolment.
	managementAppOnly     = "management-app-only"
	managedAccountPending = "managed-account-pending"

	userRegistered = "Registered"
	userAssociated = "Associated"
)

// managedAccountSQL is the Managed Apple Account the User Enrolment e was issued
// to: the account BrewMDM verified at sign-in, not one a device claims.
const managedAccountSQL = `(SELECT issuance.account FROM mdm_certificate_auth_associations association
  JOIN mdm_issued_profile_identities identity USING (certificate_sha256)
  JOIN mdm_account_driven_issuances issuance USING (challenge_sha256)
  WHERE association.device_channel_id=e.device_channel_id AND issuance.mode='BYOD' ORDER BY association.created_at DESC LIMIT 1)`

// userEnrolledMobileSQL is an active iPhone or iPad User Enrolment (e, device d).
const userEnrolledMobileSQL = `(e.enrolment_type='user-enrollment-device' AND d.platform='ios' AND e.enabled AND NOT e.checked_out
  AND e.user_channel_id IS NULL AND d.authentication_generation IS NOT NULL)`

// wantedUsersSQL is each account an assignment of the management app ($1)
// currently needs registered, by library.
const wantedUsersSQL = `SELECT DISTINCT m.unit_id,` + managedAccountSQL + ` AS account
 FROM (` + currentLicenceMembers + `) m JOIN mdm_enrolments e ON e.id=m.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=m.adam_id AND lower(b.bundle_identifier)=lower($1)
 WHERE ` + userEnrolledMobileSQL

// licenceHolder answers who would hold the enrolment's licence, the platform the
// asset must support, or the outcome that stands in the way.
func licenceHolder(ctx context.Context, tx pgx.Tx, key licenceKey) (holder, platform, blocker string, err error) {
	var userEnrolled bool
	err = tx.QueryRow(ctx, `SELECT enrolment_type='user-enrollment-device' FROM mdm_enrolments WHERE id=$1`, key.enrolment).Scan(&userEnrolled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", err
	}
	if userEnrolled {
		return userLicenceHolder(ctx, tx, key.unit, key.asset.AdamID, key.enrolment)
	}
	return licenceSerial(ctx, tx, key.enrolment)
}

// userLicenceHolder is licenceSerial for an iPhone or iPad under User Enrolment.
// Apple fixes the rights of such an enrolment, so its profile states none and
// Apple's own tables decide whether the install is allowed. While the account is
// not yet associated it answers the platform with managedAccountPending.
func userLicenceHolder(ctx context.Context, tx pgx.Tx, unit uuid.UUID, adamID string, enrolment uuid.UUID) (holder, platform, blocker string, err error) {
	var channel string
	var user *uuid.UUID
	var associated *bool
	err = tx.QueryRow(ctx, `SELECT d.device_channel_id,u.id,u.state='associated'
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id AND r.rights_kind='fixed-user-enrollment'
 LEFT JOIN mdm_apps_books_users u ON u.unit_id=$2 AND u.account=`+managedAccountSQL+`
 WHERE e.id=$1 AND `+userEnrolledMobileSQL+` AND `+managedAccountSQL+` IS NOT NULL`, enrolment, unit).Scan(&channel, &user, &associated)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "device-ineligible", nil
	}
	if err != nil {
		return "", "", "", err
	}
	if err := mdm.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdm.ErrEnrolmentRetired) {
		return "", "", "device-ineligible", nil
	} else if err != nil {
		return "", "", "", err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "device-ineligible", nil
	}
	if err != nil {
		return "", "", "", err
	}
	if target.OS != "iOS" || schema.Validate(schema.FamilyCommand, string(InstallApplication), target) != nil {
		return "", "", "device-ineligible", nil
	}
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil {
		return "", "", "", err
	}
	var managementApp bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_asset_bundles WHERE adam_id=$1 AND lower(bundle_identifier)=lower($2))`, adamID, bundle).Scan(&managementApp); err != nil {
		return "", "", "", err
	}
	if !managementApp {
		return "", "", managementAppOnly, nil
	}
	if user == nil || associated == nil || !*associated {
		return "", target.OS, managedAccountPending, nil
	}
	return user.String(), target.OS, "", nil
}

type licenceUser struct {
	id, unit, version uuid.UUID
	account           string
}

// reconcileLicenceUsers registers the accounts the management app's assignments
// need and waits until Apple reports each associated. A user is claimed, with
// its next attempt set, before Apple is asked: a pass that dies cannot repeat a
// request at once, and the user's identifier makes a repeated one harmless.
func (s *OwnerSetup) reconcileLicenceUsers(ctx context.Context) error {
	var due []licenceUser
	claimCtx, cancel := s.custody.operation(ctx)
	err := s.custody.tx(claimCtx, nil, func(tx pgx.Tx, _ time.Time) error {
		bundle, err := managementAppBundleID(claimCtx, tx)
		if err != nil || bundle == "" {
			return err
		}
		if _, err := tx.Exec(claimCtx, `INSERT INTO mdm_apps_books_users(id,unit_id,account,state,next_at)
 SELECT gen_random_uuid(),unit_id,account,'pending',clock_timestamp() FROM (`+wantedUsersSQL+`) wanted
 WHERE account IS NOT NULL ON CONFLICT (unit_id,account) DO NOTHING`, bundle); err != nil {
			return err
		}
		// The wait doubles from one refresh interval to sixteen.
		rows, err := tx.Query(claimCtx, `WITH due AS (
 SELECT u.id,h.credential_version FROM mdm_apps_books_users u
 JOIN mdm_apps_books_custody_heads h ON h.unit_id=u.unit_id AND NOT h.quarantined
 JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version AND r.expires_at>clock_timestamp()
 WHERE u.state='pending' AND u.next_at<=clock_timestamp() AND (u.unit_id,u.account) IN (SELECT unit_id,account FROM (`+wantedUsersSQL+`) wanted)
 ORDER BY u.next_at,u.id LIMIT $2 FOR UPDATE OF u SKIP LOCKED
) UPDATE mdm_apps_books_users u SET attempts=u.attempts+1,next_at=clock_timestamp()+make_interval(secs => $3::float8*power(2,LEAST(u.attempts,4)))
 FROM due WHERE u.id=due.id RETURNING u.id,u.unit_id,due.credential_version,u.account`, bundle, limits.LicenceBatch, CatalogueRefreshInterval().Seconds())
		if err != nil {
			return err
		}
		due, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (licenceUser, error) {
			var user licenceUser
			err := row.Scan(&user.id, &user.unit, &user.version, &user.account)
			return user, err
		})
		return err
	})
	cancel()
	if err != nil {
		return err
	}
	client := NewClient(s.transport, nil)
	var failure error
	for _, user := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.registerLicenceUser(ctx, client, user); err != nil {
			failure = err
		}
	}
	return failure
}

// registerLicenceUser reads the user at Apple and creates it when Apple has none.
// Creation is asynchronous, so a later pass reads the outcome.
func (s *OwnerSetup) registerLicenceUser(ctx context.Context, client *Client, user licenceUser) error {
	ctx, cancel := s.custody.operation(ctx)
	defer cancel()
	var unit Unit
	if err := s.custody.tx(ctx, nil, func(tx pgx.Tx, now time.Time) error {
		head, err := s.checkCurrent(ctx, tx, user.unit, user.version, now)
		unit = head.unit
		return err
	}); err != nil {
		return err
	}
	var status string
	var providerErr error
	err := s.custody.withCurrentToken(ctx, user.unit, user.version, func(token []byte) error {
		if client.synced.IsZero() || client.now().Sub(client.synced) >= CatalogueRefreshInterval() {
			if providerErr = client.SyncConfig(ctx); providerErr != nil {
				return nil
			}
		}
		client.tokens = activeToken{token}
		defer func() { client.tokens = nil }()
		claim, err := client.readLocation(ctx, token)
		if err != nil {
			providerErr = err
			return nil
		}
		if owned, err := client.checkLocationClaim(claim, unit); err != nil || !owned {
			providerErr = ErrOwnership
			return nil
		}
		if status, providerErr = client.userStatus(ctx, unit, user.id.String()); providerErr == nil && status == "" {
			providerErr = client.createUser(ctx, unit, user.id.String(), user.account)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if providerErr != nil || status != userAssociated {
		return providerErr
	}
	return s.custody.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		_, err := tx.Exec(ctx, `UPDATE mdm_apps_books_users SET state='associated' WHERE id=$1`, user.id)
		return err
	})
}

// userStatus answers the state of the active user with this identifier: Registered
// until an Apple Account is associated, then Associated, or empty for no user.
func (c *Client) userStatus(ctx context.Context, unit Unit, clientUserID string) (string, error) {
	endpoint, err := c.endpoint(unit, getUsersKey, func(config ServiceConfig) bool { return serviceURL(config.URLs[getUsersKey]) })
	if err != nil {
		return "", err
	}
	raw, err := c.authenticated(ctx, unit, http.MethodGet, endpoint+"?"+url.Values{"clientUserId": {clientUserID}, "activeOnly": {"true"}}.Encode(), nil)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	var page struct {
		Users *[]struct {
			ClientUserID string `json:"clientUserId"`
			Status       string `json:"status"`
		} `json:"users"`
	}
	if !catalogueUniqueJSON(raw) || json.Unmarshal(raw, &page) != nil || page.Users == nil || len(*page.Users) > 1 {
		return "", ErrUpstream
	}
	if len(*page.Users) == 0 {
		return "", nil
	}
	user := (*page.Users)[0]
	if user.ClientUserID != clientUserID || user.Status != userRegistered && user.Status != userAssociated {
		return "", ErrUpstream
	}
	return user.Status, nil
}

// createUser asks Apple to register one Managed Apple Account. No email address
// is given, so there is no invitation to send.
func (c *Client) createUser(ctx context.Context, unit Unit, clientUserID, account string) error {
	endpoint, err := c.endpoint(unit, createUsersKey, func(config ServiceConfig) bool {
		return serviceURL(config.URLs[createUsersKey]) && config.Limits[maxUsersKey] >= 1
	})
	if err != nil {
		return err
	}
	type user struct {
		ClientUserID   string `json:"clientUserId"`
		ManagedAppleID string `json:"managedAppleId"`
	}
	body, err := json.Marshal(map[string][]user{"users": {{clientUserID, account}}})
	if err != nil {
		return err
	}
	raw, err := c.authenticated(ctx, unit, http.MethodPost, endpoint, body)
	clear(raw)
	return err
}

// manageUserLicence assigns or withdraws one registered user's licence.
func (c *Client) manageUserLicence(ctx context.Context, unit Unit, operation Operation, asset Asset, clientUserID string) ([]byte, error) {
	key := "associateAssets"
	if operation == Disassociate {
		key = "disassociateAssets"
	}
	endpoint, err := c.endpoint(unit, key, func(config ServiceConfig) bool { return config.Limits["maxClientUserIds"] >= 1 })
	if err != nil {
		return nil, errors.Join(err, ErrNotSent)
	}
	body, err := json.Marshal(struct {
		Assets        []Asset  `json:"assets"`
		ClientUserIDs []string `json:"clientUserIds"`
	}{[]Asset{asset}, []string{clientUserID}})
	if err != nil {
		return nil, errors.Join(ErrInvalid, ErrNotSent)
	}
	return c.authenticated(ctx, unit, http.MethodPost, endpoint, body)
}
