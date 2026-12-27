package command

import (
	"context"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

var osVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)

// Only an accepted in-flight device-channel reply owns these observations.
// Identity and version resolve independently under the physical row lock;
// supervision remains independent of version eligibility in this transaction.
func recordDeviceInformationTarget(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, deviceChannelID string, commandID pgtype.UUID, result Result, now time.Time) error {
	if len(result.Raw) == 0 || len(result.Raw) > 1<<20 {
		return nil
	}
	var reply struct {
		CommandUUID    string
		Status         string
		UDID           string
		EnrollmentID   string
		QueryResponses map[string]any
	}
	if err := plist.Unmarshal(result.Raw, &reply); err != nil {
		return nil
	}
	if reply.CommandUUID != result.CommandUUID || reply.Status != "Acknowledged" {
		return nil
	}
	// UDID and EnrollmentID are disjoint namespaces: a reply names its channel
	// with exactly one of them, as ResolveEnrolmentChannel requires at check-in.
	if (reply.UDID == "") == (reply.EnrollmentID == "") || reply.UDID+reply.EnrollmentID != deviceChannelID {
		return nil
	}
	identifiedByEnrollmentID := reply.EnrollmentID != ""
	facts := reply.QueryResponses
	if value, present := facts["UDID"]; present {
		udid, ok := value.(string)
		if !ok || udid != "" && udid != deviceChannelID {
			return nil
		}
	}
	productValue, productPresent := facts["ProductName"]
	modelValue, modelPresent := facts["Model"]
	versionValue, versionPresent := facts["OSVersion"]
	if productPresent || modelPresent || versionPresent {
		physical, err := queries.GetMDMPhysicalTargetForUpdate(ctx, deviceChannelID)
		if err != nil {
			return err
		}
		params := mdmdb.RecordMDMDeviceInformationTargetParams{DeviceChannelID: deviceChannelID, Platform: physical.Platform, ModelFamily: physical.ModelFamily, ModelIdentifier: physical.ModelIdentifier, OperatingSystem: physical.OperatingSystem, UpdatedAt: pgconv.Timestamptz(now.UTC())}
		p, family, known := platform.ClassifyModelFamily(physical.ModelFamily.String)
		known = known && physical.Platform.Valid && physical.Platform.String == p
		osName := platform.OperatingSystem(p)
		if physical.ModelIdentifier.Valid && physical.ModelIdentifier.String != "" {
			ip, f, _, ok := platform.ClassifyProduct(physical.ModelIdentifier.String, "")
			known = known && ok && ip == p && f == family
		}
		known = known && (!physical.OperatingSystem.Valid || physical.OperatingSystem.String == "" || physical.OperatingSystem.String == osName)
		if !known {
			params.Platform, params.ModelFamily = pgtype.Text{}, pgtype.Text{}
		} else if physical.OsVersion.Valid && len(physical.OsVersion.String) <= 128 && osVersion.MatchString(physical.OsVersion.String) {
			params.OsVersion = physical.OsVersion
		}
		identityUsable := known
		if productPresent || modelPresent {
			product, productString := productValue.(string)
			model, modelString := modelValue.(string)
			ip, f, identifier, ok := platform.ClassifyProduct(product, model)
			ok = ok && (!productPresent || productString && product != "") && (!modelPresent || modelString && len(model) <= 255)
			identityUsable = ok
			if !ok {
				params.Platform, params.ModelFamily, params.OsVersion = pgtype.Text{}, pgtype.Text{}, pgtype.Text{}
			} else {
				unchanged := known && ip == p && f == family && (!physical.ModelIdentifier.Valid || physical.ModelIdentifier.String == "" || physical.ModelIdentifier.String == identifier)
				params.Platform = pgtype.Text{String: ip, Valid: true}
				params.ModelFamily = pgtype.Text{String: f, Valid: true}
				params.ModelIdentifier = pgtype.Text{String: identifier, Valid: true}
				osName = platform.OperatingSystem(ip)
				params.OperatingSystem = pgtype.Text{String: osName, Valid: true}
				if !unchanged {
					params.OsVersion = pgtype.Text{}
				}
			}
		}
		if versionPresent {
			params.OsVersion = pgtype.Text{}
			version, ok := versionValue.(string)
			if identityUsable && ok && len(version) <= 128 && osVersion.MatchString(version) {
				params.OsVersion = pgtype.Text{String: version, Valid: true}
			}
		}
		if err := queries.RecordMDMDeviceInformationTarget(ctx, params); err != nil {
			return err
		}
		if err := validationtarget.ClearUnboundOSObservation(ctx, tx, deviceChannelID); err != nil {
			return err
		}
		if versionPresent && params.OsVersion.Valid {
			generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, deviceChannelID)
			if err != nil {
				return err
			}
			if err := validationtarget.RecordOSObservation(ctx, tx, deviceChannelID, params.OsVersion.String, uuid.UUID(generation.Bytes), "device_information", uuid.UUID(commandID.Bytes), now); err != nil {
				return err
			}
		}
	}
	// IsAppleSilicon is a macOS fact: iOS answers omit it, and an absent or
	// non-boolean value leaves the stored one unchanged.
	if appleSilicon, ok := facts["IsAppleSilicon"].(bool); ok {
		if err := queries.RecordMDMDeviceInformationAppleSilicon(ctx, mdmdb.RecordMDMDeviceInformationAppleSiliconParams{
			DeviceChannelID: deviceChannelID,
			AppleSilicon:    pgtype.Bool{Bool: appleSilicon, Valid: true},
			UpdatedAt:       pgconv.Timestamptz(now.UTC()),
		}); err != nil {
			return err
		}
	}
	// IsMultiUser reports Shared iPad mode. Only a device-channel answer
	// records it, after the physical target above, and the database marks
	// only an iPad. A new authentication generation clears the mark.
	if multiUser, ok := facts["IsMultiUser"].(bool); ok && !identifiedByEnrollmentID {
		if _, err := tx.Exec(ctx, `SELECT record_mdm_shared_ipad_mode($1,$2)`, deviceChannelID, multiUser); err != nil {
			return err
		}
	}
	// An EnrollmentID-only reply never writes supervision: the value set at
	// Authenticate stands for a User Enrollment.
	if supervised, ok := facts["IsSupervised"].(bool); ok && !identifiedByEnrollmentID {
		return queries.RecordMDMDeviceInformationSupervision(ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
			DeviceChannelID: deviceChannelID,
			Supervised:      pgtype.Bool{Bool: supervised, Valid: true},
		})
	}
	return nil
}
