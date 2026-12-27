package devicemeta

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicepurchase"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
)

// Details are the operator details of one device (#1576). Custodian and Notes
// are the current custodian label and the most recent operator note that has
// not been redacted; both are edited through their own routes or an import.
type Details struct {
	DetailsInput
	Custodian *string `json:"custodian"`
	Notes     *string `json:"notes"`
	// Tags are the free-form tags of the device, changed through ChangeTags. A
	// details edit or import never writes them.
	Tags []string `json:"tags"`
}

// DetailsInput replaces the details a device record edits directly. A null
// clears the field. Dates are ISO calendar dates; price is exact decimal text.
type DetailsInput struct {
	AssetTag     *string `json:"assetTag"`
	Department   *string `json:"department"`
	Location     *string `json:"location"`
	PurchaseDate *string `json:"purchaseDate"`
	Supplier     *string `json:"supplier"`
	OrderNumber  *string `json:"orderNumber"`
	WarrantyEnd  *string `json:"warrantyEnd"`
	LeaseEnd     *string `json:"leaseEnd"`
	Price        *string `json:"price"`
}

// field points to a directly editable detail. Custodian and notes have their
// own history and are never written through this projection.
func (input *DetailsInput) field(name string) **string {
	switch name {
	case FieldAssetTag:
		return &input.AssetTag
	case FieldDepartment:
		return &input.Department
	case FieldLocation:
		return &input.Location
	case FieldPurchaseDate:
		return &input.PurchaseDate
	case FieldSupplier:
		return &input.Supplier
	case FieldOrderNumber:
		return &input.OrderNumber
	case FieldWarrantyEnd:
		return &input.WarrantyEnd
	case FieldLeaseEnd:
		return &input.LeaseEnd
	case FieldPrice:
		return &input.Price
	default:
		return nil
	}
}

func (details Details) value(name string) *string {
	switch name {
	case FieldCustodian:
		return details.Custodian
	case FieldNotes:
		return details.Notes
	default:
		if field := details.field(name); field != nil {
			return *field
		}
		return nil
	}
}

// AppleBusinessFacts is what Apple Business reports for the device. It is read
// only: no details write touches it, and no Apple Business sync writes details.
type AppleBusinessFacts struct {
	State                string     `json:"state"`
	OrgDeviceID          *string    `json:"orgDeviceId"`
	ProductFamily        *string    `json:"productFamily"`
	ListedAt             *time.Time `json:"listedAt"`
	ActivationLockLocked *bool      `json:"activationLockLocked"`
	ActivationLockType   *string    `json:"activationLockType"`
	MigrationCapable     *bool      `json:"migrationCapable"`
	MigrationStatus      *string    `json:"migrationStatus"`
	MigrationDeadline    *time.Time `json:"migrationDeadline"`
	DetailObservedAt     *time.Time `json:"detailObservedAt"`
}

// AppleBusinessNotConfigured is the state of an instance with no Apple Business
// connection. The other states are applebusiness.CorrelationState values.
const AppleBusinessNotConfigured = "not_configured"

// DeviceDetails is the details read of one device record.
type DeviceDetails struct {
	ReadOnlyFields []string           `json:"readOnlyFields,omitempty"`
	DeviceID       string             `json:"deviceId"`
	SerialNumber   *string            `json:"serialNumber"`
	Details        Details            `json:"details"`
	UpdatedAt      *time.Time         `json:"updatedAt"`
	UpdatedBy      *string            `json:"updatedByUserId"`
	AppleBusiness  AppleBusinessFacts `json:"appleBusiness"`
}

// WithAppleBusiness binds the details read to the instance's own Apple Business
// device management service. Without it the facts read not_configured.
func (service *Service) WithAppleBusiness(server applebusiness.MDMServerID) *Service {
	service.appleBusiness = server
	return service
}

// ReadDetails returns the device's operator details beside what Apple Business
// reports for it.
func (service *Service) ReadDetails(ctx context.Context, session auth.Session, deviceID string) (DeviceDetails, error) {
	if !canonicalid.Valid(deviceID) {
		return DeviceDetails{}, ErrInvalidInput
	}
	result := DeviceDetails{DeviceID: deviceID}
	err := service.readSnapshot(ctx, session, func(tx pgx.Tx) error {
		if err := service.authorizeRead(ctx, tx, session, authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireEndpointScope(ctx, tx, session, deviceID, "devicemeta.details.read", authz.FleetMetadataRead); err != nil {
			return err
		}
		if err := requireDevice(ctx, tx, deviceID, false); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT updated_at,updated_by_user_id::text FROM device_details WHERE device_id=$1::uuid`, deviceID).Scan(&result.UpdatedAt, &result.UpdatedBy); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if result.UpdatedAt != nil {
			at := result.UpdatedAt.UTC()
			result.UpdatedAt = &at
		}
		current, err := readDetails(ctx, tx, []string{deviceID})
		if err != nil {
			return err
		}
		result.Details = current[deviceID]
		result.ReadOnlyFields, err = readOnlyFields(ctx, tx, session.UserID)
		if err != nil {
			return err
		}
		serials, err := readSerials(ctx, tx, &deviceID)
		if err != nil {
			return err
		}
		held := serials.byDevice[deviceID]
		if len(held) == 1 {
			result.SerialNumber = &held[0]
		}
		result.AppleBusiness, err = service.readAppleBusiness(ctx, tx, deviceID, len(held) > 1)
		return err
	})
	if err != nil {
		return DeviceDetails{}, classify(err)
	}
	return result, nil
}

func (service *Service) readAppleBusiness(ctx context.Context, tx pgx.Tx, deviceID string, serialsDisagree bool) (AppleBusinessFacts, error) {
	if service.appleBusiness == "" {
		return AppleBusinessFacts{State: AppleBusinessNotConfigured}, nil
	}
	unknown := AppleBusinessFacts{State: string(applebusiness.CorrelationUnknown)}
	if serialsDisagree {
		// A retained correlation does not settle conflicting current serials.
		return unknown, nil
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id FROM mdm_agent_device_correlations AS correlation
JOIN mdm_enrolments AS enrolment ON enrolment.device_channel_id=correlation.device_channel_id
WHERE correlation.agent_device_id=$1::uuid AND correlation.status='verified'
  AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
ORDER BY enrolment.id LIMIT 2`, deviceID)
	if err != nil {
		return unknown, ErrUnavailable
	}
	enrolments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return unknown, ErrUnavailable
	}
	if len(enrolments) != 1 {
		return unknown, nil
	}
	observed, err := applebusiness.ObservationTx(ctx, tx, service.appleBusiness, enrolments[0])
	if err != nil {
		return unknown, ErrUnavailable
	}
	if observed.State != applebusiness.CorrelationCorrelated {
		return unknown, nil
	}
	facts := AppleBusinessFacts{
		State: string(observed.State), OrgDeviceID: textOrNil(string(observed.OrgDeviceID)), ProductFamily: textOrNil(observed.ProductFamily),
		ListedAt: utcOrNil(observed.ListedAt), MigrationCapable: observed.MigrationCapable, MigrationStatus: textOrNil(string(observed.MigrationStatus)),
		MigrationDeadline: utcOrNil(observed.MigrationDeadline), DetailObservedAt: utcOrNil(observed.DetailObservedAt),
	}
	if observed.ActivationLock != nil {
		facts.ActivationLockLocked = &observed.ActivationLock.Locked
		facts.ActivationLockType = textOrNil(string(observed.ActivationLock.Type))
	}
	return facts, nil
}

// SetDetails replaces the directly editable details. A change is audited; a
// replay or an identical request writes nothing more.
func (service *Service) SetDetails(ctx context.Context, session auth.Session, deviceID, idempotencyKey string, input DetailsInput) (MutationReceipt, error) {
	for _, name := range detailFieldNames {
		field := input.field(name)
		if field == nil || *field == nil {
			continue
		}
		value, valid := service.normalizeDetail(name, strings.TrimSpace(**field))
		if !valid {
			return MutationReceipt{}, ErrInvalidInput
		}
		*field = &value
	}
	if !canonicalid.Valid(deviceID) || !validIdempotencyKey(idempotencyKey) {
		return MutationReceipt{}, ErrInvalidInput
	}
	return service.mutate(ctx, session, mutationRequest{action: "details.set", deviceID: deviceID, idempotencyKey: idempotencyKey, fingerprint: mutationFingerprint("details.set", deviceID, input)}, authz.FleetMetadataManage, func(tx pgx.Tx, now time.Time) (mutationEffect, error) {
		if err := requireDevice(ctx, tx, deviceID, true); err != nil {
			return mutationEffect{}, err
		}
		current, err := readDetails(ctx, tx, []string{deviceID})
		if err != nil {
			return mutationEffect{}, err
		}
		held := current[deviceID]
		changed := map[string]bool{}
		for _, name := range detailFieldNames {
			if field := input.field(name); field != nil {
				changed[name] = !sameText(held.value(name), *field)
			}
		}
		effect := mutationEffect{subjectID: deviceID, recordedAt: now}
		fields := changedFields(changed)
		if len(fields) == 0 {
			return effect, nil
		}
		if err := requireEditable(ctx, tx, session.UserID, fields...); err != nil {
			return mutationEffect{}, err
		}
		if err := writeDetails(ctx, tx, deviceID, session.UserID, input, now); err != nil {
			return mutationEffect{}, err
		}
		return effect, appendDetailsAudit(ctx, tx, session, deviceID, audit.DeviceDetailsSourceConsole, uuid.Nil, fields, now)
	})
}

// writeDetails stores the directly editable details in full.
func writeDetails(ctx context.Context, tx pgx.Tx, deviceID, actorID string, input DetailsInput, now time.Time) error {
	if _, err := tx.Exec(ctx, `INSERT INTO device_details(device_id,asset_tag,department,location,purchase_date,supplier,order_number,warranty_end,lease_end,purchase_price,updated_by_user_id,updated_at)
VALUES($1::uuid,$2,$3,$4,$5::text::date,$6,$7,$8::text::date,$9::text::date,$10::text::numeric,$11::uuid,$12)
ON CONFLICT (device_id) DO UPDATE SET asset_tag=EXCLUDED.asset_tag,department=EXCLUDED.department,location=EXCLUDED.location,
    purchase_date=EXCLUDED.purchase_date,supplier=EXCLUDED.supplier,order_number=EXCLUDED.order_number,
    warranty_end=EXCLUDED.warranty_end,lease_end=EXCLUDED.lease_end,purchase_price=EXCLUDED.purchase_price,
    updated_by_user_id=EXCLUDED.updated_by_user_id,updated_at=EXCLUDED.updated_at`,
		deviceID, input.AssetTag, input.Department, input.Location, input.PurchaseDate, input.Supplier, input.OrderNumber,
		input.WarrantyEnd, input.LeaseEnd, input.Price, actorID, now); err != nil {
		return classifyMutationError(err)
	}
	return nil
}

func appendDetailsAudit(ctx context.Context, tx pgx.Tx, session auth.Session, deviceID, source string, importID uuid.UUID, fields []string, now time.Time) error {
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrForbidden
	}
	device, err := canonicalid.Read(deviceID)
	if err != nil {
		return ErrInvalidInput
	}
	entry, err := audit.NewDeviceDetails(audit.DeviceDetails{Actor: actor, Device: device, Source: source, Import: importID, Fields: fields, At: now.UTC()})
	if err != nil {
		return ErrUnavailable
	}
	if session.AgentGrant != nil {
		ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
	}
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return ErrUnavailable
	}
	return nil
}

// readDetails returns the current details of each device, keyed by device id. A
// device with none is absent, which reads as the zero Details.
func readDetails(ctx context.Context, tx pgx.Tx, deviceIDs []string) (map[string]Details, error) {
	rows, err := tx.Query(ctx, `SELECT endpoint.id::text,custodian.label,details.asset_tag,details.department,details.location,
to_char(details.purchase_date::timestamp,'YYYY-MM-DD'),details.supplier,details.order_number,to_char(details.warranty_end::timestamp,'YYYY-MM-DD'),
to_char(details.lease_end::timestamp,'YYYY-MM-DD'),trim_scale(details.purchase_price)::text,COALESCE(details.tags,'{}'::text[]),
(SELECT revision.body FROM device_operator_note_entries AS entry
 JOIN device_operator_note_revisions AS revision ON revision.entry_id=entry.id AND revision.revision_number=entry.current_revision_number
 WHERE entry.device_id=endpoint.id AND entry.redacted_at IS NULL ORDER BY entry.created_at DESC,entry.id DESC LIMIT 1)
FROM managed_endpoints AS endpoint
LEFT JOIN device_details AS details ON details.device_id=endpoint.id
LEFT JOIN device_custodian_assignments AS custodian ON custodian.device_id=endpoint.id AND custodian.effective_until IS NULL
WHERE endpoint.id=ANY($1::uuid[])`, deviceIDs)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make(map[string]Details, len(deviceIDs))
	for rows.Next() {
		var id string
		var details Details
		if err := rows.Scan(&id, &details.Custodian, &details.AssetTag, &details.Department, &details.Location,
			&details.PurchaseDate, &details.Supplier, &details.OrderNumber, &details.WarrantyEnd, &details.LeaseEnd, &details.Price, &details.Tags, &details.Notes); err != nil {
			return nil, ErrUnavailable
		}
		if details.Tags == nil {
			details.Tags = []string{}
		}
		result[id] = details
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

// deviceSerials relates the serial numbers known for active devices. A device
// can hold more than one (its agent and its MDM enrolment disagree) and a
// serial can name more than one device; both are ambiguous, never guessed.
type deviceSerials struct {
	byDevice map[string][]string
	bySerial map[string][]string
	// enrolledOnly holds serials of MDM enrolments that no active device record
	// stands for.
	enrolledOnly map[string]bool
	// unverified holds serials of MDM enrolments that no verified
	// correlation ties to an active device, where an agent also reports the serial.
	unverified map[string]bool
	names      map[string]string
}

// readSerials reads each active device's serial from its current agent facts
// and from a correlated MDM device with an active device enrolment. A device
// id narrows the read to that device.
func readSerials(ctx context.Context, tx pgx.Tx, only *string) (deviceSerials, error) {
	serials := deviceSerials{byDevice: map[string][]string{}, bySerial: map[string][]string{}, enrolledOnly: map[string]bool{}, unverified: map[string]bool{}, names: map[string]string{}}
	rows, err := tx.Query(ctx, `SELECT DISTINCT endpoint.id::text,endpoint.name,upper(btrim(known.serial)) AS serial
FROM managed_endpoints AS endpoint
CROSS JOIN LATERAL (`+devicesubject.EndpointSerials+`) AS known
WHERE endpoint.status='active' AND ($1::uuid IS NULL OR endpoint.id=$1::uuid) AND btrim(known.serial)<>''
ORDER BY endpoint.id::text,serial`, only)
	if err != nil {
		return serials, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, serial string
		if err := rows.Scan(&id, &name, &serial); err != nil {
			return serials, ErrUnavailable
		}
		serials.names[id] = name
		serials.byDevice[id] = append(serials.byDevice[id], serial)
		serials.bySerial[serial] = append(serials.bySerial[serial], id)
	}
	if rows.Err() != nil {
		return serials, ErrUnavailable
	}
	rows.Close()
	if only != nil {
		return serials, nil
	}
	enrolled, err := tx.Query(ctx, `SELECT DISTINCT upper(btrim(device.serial_number)),
 EXISTS (SELECT 1 FROM mdm_agent_device_correlations AS correlation
  JOIN managed_endpoints AS endpoint ON endpoint.id=correlation.agent_device_id AND endpoint.status='active'
  WHERE correlation.device_channel_id=device.device_channel_id AND correlation.status='verified')
FROM mdm_devices AS device
JOIN mdm_enrolments AS enrolment ON enrolment.device_channel_id=device.device_channel_id
WHERE enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL AND btrim(device.serial_number)<>''`)
	if err != nil {
		return serials, ErrUnavailable
	}
	type enrolment struct {
		Serial     string
		Correlated bool
	}
	known, err := pgx.CollectRows(enrolled, pgx.RowToStructByPos[enrolment])
	if err != nil {
		return serials, ErrUnavailable
	}
	for _, item := range known {
		switch {
		case len(serials.bySerial[item.Serial]) == 0:
			serials.enrolledOnly[item.Serial] = true
		case !item.Correlated:
			serials.unverified[item.Serial] = true
		}
	}
	return serials, nil
}

// normalizeDetail validates what a console edit or CSV import can store.
func (service *Service) normalizeDetail(name, value string) (string, bool) {
	if name == FieldNotes {
		return value, validText(value, service.limits.NoteBodyUTF8Bytes)
	}
	if !validText(value, service.limits.CustodianLabelUTF8Bytes) || strings.ContainsAny(value, "\r\n") {
		return "", false
	}
	switch name {
	case FieldPurchaseDate, FieldWarrantyEnd, FieldLeaseEnd:
		return value, devicepurchase.ValidDate(value)
	case FieldPrice:
		return devicepurchase.CanonicalPrice(value)
	default:
		return value, true
	}
}

func sameText(left, right *string) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func changedFields(changed map[string]bool) []string {
	fields := []string{}
	for field, differs := range changed {
		if differs {
			fields = append(fields, field)
		}
	}
	slices.Sort(fields)
	return fields
}

func textOrNil(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func utcOrNil(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	at := value.UTC()
	return &at
}

// lockDevices takes every device row FOR UPDATE in one order, so an import and
// a per-device edit never deadlock.
func lockDevices(ctx context.Context, tx pgx.Tx, deviceIDs []string) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, deviceIDs)
	if err != nil {
		return ErrUnavailable
	}
	if _, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return ErrUnavailable
	}
	return nil
}
