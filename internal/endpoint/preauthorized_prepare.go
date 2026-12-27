package endpoint

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/endpointdb"
)

// PreauthorizedEnrollmentPrepareService admits a device that presents an
// enrolment token on the claim route (InitiatePreauthorized).
type PreauthorizedEnrollmentPrepareService struct {
	pool             *pgxpool.Pool
	lookupKeyVersion uint16
	lookupKeys       map[uint16][]byte
	databaseNow      TransactionClock
}

func NewPreauthorizedEnrollmentPrepareService(pool *pgxpool.Pool, lookupKeyVersion uint16, lookupKey []byte) (*PreauthorizedEnrollmentPrepareService, error) {
	return NewPreauthorizedEnrollmentPrepareServiceWithPrevious(pool, lookupKeyVersion, lookupKey, 0, nil)
}

func NewPreauthorizedEnrollmentPrepareServiceWithPrevious(pool *pgxpool.Pool, lookupKeyVersion uint16, lookupKey []byte, previousVersion uint16, previousKey []byte) (*PreauthorizedEnrollmentPrepareService, error) {
	if pool == nil || lookupKeyVersion == 0 || lookupKeyVersion > math.MaxInt16 || len(lookupKey) != sha256.Size || (previousVersion == 0) != (previousKey == nil) || previousVersion >= lookupKeyVersion || previousVersion > math.MaxInt16 || previousVersion != 0 && len(previousKey) != sha256.Size {
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	lookupKeys := map[uint16][]byte{lookupKeyVersion: append([]byte(nil), lookupKey...)}
	if previousVersion != 0 {
		lookupKeys[previousVersion] = append([]byte(nil), previousKey...)
	}
	return &PreauthorizedEnrollmentPrepareService{pool: pool, lookupKeyVersion: lookupKeyVersion, lookupKeys: lookupKeys, databaseNow: postgresTransactionClock}, nil
}

// WithTransactionClockForTest returns an isolated copy with a deterministic clock.
func (service *PreauthorizedEnrollmentPrepareService) WithTransactionClockForTest(clock TransactionClock) *PreauthorizedEnrollmentPrepareService {
	if service == nil || clock == nil {
		return nil
	}
	clone := *service
	clone.databaseNow = clock
	return &clone
}

// ValidateStoredLookupKeyVersions refuses to start while a stored enrolment
// token was minted under a lookup key this process does not hold.
func ValidateStoredLookupKeyVersions(ctx context.Context, pool *pgxpool.Pool, versions ...uint16) error {
	if pool == nil {
		return errors.New("database pool is required")
	}
	configured := make(map[int16]struct{}, len(versions))
	for _, version := range versions {
		if version > math.MaxInt16 {
			return errors.New("preauthorized lookup-key version exceeds the database range")
		}
		if version > 0 {
			configured[int16(version)] = struct{}{}
		}
	}
	rows, err := pool.Query(ctx, `SELECT DISTINCT lookup_key_version FROM preauthorized_enrollment_authorizations`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var version int16
		if err := rows.Scan(&version); err != nil {
			return err
		}
		if _, ok := configured[version]; !ok {
			return fmt.Errorf("stored preauthorized lookup-key version %d is not configured", version)
		}
	}
	return rows.Err()
}

func insertPrepareAudit(ctx context.Context, queries *endpointdb.Queries, authorizationID uuid.UUID, useID pgtype.UUID, eventType string, now time.Time) error {
	id, err := uuid.NewRandom()
	if err != nil {
		return err
	}
	return queries.InsertPreauthorizedEnrollmentPrepareAuditEvent(ctx, endpointdb.InsertPreauthorizedEnrollmentPrepareAuditEventParams{ID: pgconv.UUID(id), AuthorizationID: pgconv.UUID(authorizationID), AuthorizationUseID: useID, EventType: eventType, OccurredAt: pgconv.Timestamptz(now.UTC())})
}
