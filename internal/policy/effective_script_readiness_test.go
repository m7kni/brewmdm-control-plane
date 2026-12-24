package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// No reader gets a script in a policy, whatever is queued for the Mac. The fixture
// fails the test if the issuer reads a script assignment or request. A head that
// was issued with scripts before the switch is replaced once.
func TestEffectiveIssuerCarriesNoScript(t *testing.T) {
	instance, device := uuid.New(), uuid.New()
	capabilities := []string{deviceauthv2.ManagedScriptsReaderCapabilityV2}
	reader, err := newReaderProjectionV1(capabilities)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryReader, err := newReaderProjectionV1(nil)
	if err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("synthetic issuer fixture"))
	keys, err := NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	root, err := generateSigningRoot(t.Context(), keys, instance, 1)
	if err != nil {
		t.Fatal(err)
	}
	key, err := openSigningRoot(t.Context(), keys, instance, root)
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.RawURLEncoding.EncodeToString(root.PublicKey)
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	payload := protocol.EffectivePolicyPayloadV2{SchemaRevision: effectivePolicyPayloadSchema, Formulae: open, Casks: open}
	payload.Formulae.Required = []string{"homebrew/core/git"}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	baseline := policydb.PolicyBaseline{Revision: 3, SigningEpoch: 1, CanonicalPayload: canonical, CanonicalPayloadDigest: digest[:]}
	now := time.Unix(1_800_000_000, 0).UTC()

	for _, tc := range []struct {
		name   string
		reader readerProjectionV1
	}{
		{name: "ordinary reader", reader: ordinaryReader},
		{name: "script reader", reader: reader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &scriptIssuerTx{t: t, device: device, carried: map[int64]bool{}}
			service := &Service{}
			issue := func() issuedEffectiveBundle {
				t.Helper()
				issued, err := service.issueEffectiveBundle(t.Context(), tx, policydb.New(tx), instance, device, baseline, root, key, now, tc.reader)
				if err != nil {
					t.Fatalf("issue policy: %v", err)
				}
				assertOrdinaryScriptIssuerPolicy(t, issued, instance, device, publicKey, payload.Formulae.Required)
				return issued
			}
			first := issue()
			if again := issue(); again.revision != first.revision || !bytes.Equal(again.transport, first.transport) {
				t.Fatal("an unchanged policy was signed again")
			}
			if !tc.reader.managedScripts {
				return
			}
			tx.carried[first.revision] = true
			replacement := issue()
			if replacement.revision != first.revision+1 {
				t.Fatal("a head issued with scripts was reused")
			}
			if again := issue(); again.revision != replacement.revision {
				t.Fatal("the replacement was signed again")
			}
		})
	}
}

func assertOrdinaryScriptIssuerPolicy(t *testing.T, issued issuedEffectiveBundle, instance, device uuid.UUID, publicKey string, required []string) {
	t.Helper()
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(issued.transport)
	if err != nil || len(decoded.Signatures) != 1 || decoded.InstanceID != instance.String() || decoded.DeviceID != device.String() ||
		!slices.Equal(decoded.Payload.Formulae.Required, required) || decoded.Payload.Casks.Admission != protocol.EffectivePolicyAdmissionV2Open {
		t.Fatalf("expected ordinary v2 policy with unrelated terms intact: %v", err)
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{
		InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision,
		EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt,
		CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength,
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV2(publicKey, decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified {
		t.Fatalf("ordinary policy signature did not verify: %v", err)
	}
}

// A recording transaction only. There is no database; the real issuer signs and
// consumes its own recorded head. carried names the revisions that were issued
// with scripts.
type scriptIssuerTx struct {
	pgx.Tx
	t       *testing.T
	device  uuid.UUID
	head    int64
	bundle  []any
	carried map[int64]bool
}

func (tx *scriptIssuerTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "name: LockPolicyDeviceHead"):
		return scriptIssuerRow{values: []any{tx.head}}
	case strings.Contains(sql, "name: GetCurrentEffectivePolicyBundle"):
		if tx.bundle != nil {
			return scriptIssuerRow{values: tx.bundle}
		}
	case strings.Contains(sql, "FROM managed_script_issuance_sets"):
		return scriptIssuerRow{values: []any{tx.carried[args[1].(int64)]}}
	case strings.Contains(sql, "FROM version_lock_assignments"):
	case strings.Contains(sql, "platform='linux'"):
		if targets, ok := args[0].([]uuid.UUID); !ok || len(targets) != 1 || targets[0] != tx.device {
			tx.t.Fatal("the platform was read for another device")
		}
		return scriptIssuerRow{values: []any{false}}
	default:
		tx.t.Fatal("unexpected query in issuer fixture")
	}
	return scriptIssuerRow{err: pgx.ErrNoRows}
}

func (tx *scriptIssuerTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	tx.t.Fatal("unexpected rows query in issuer fixture")
	return nil, nil
}

func (tx *scriptIssuerTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	switch {
	case strings.Contains(sql, "name: EnsurePolicyDeviceHead"):
	case strings.Contains(sql, "name: InsertEffectivePolicyBundle"):
		tx.bundle = slices.Clone(args)
	case strings.Contains(sql, "name: AdvancePolicyDeviceHead"):
		tx.head = args[0].(int64)
	default:
		tx.t.Fatal("unexpected write in issuer fixture")
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

type scriptIssuerRow struct {
	values []any
	err    error
}

func (row scriptIssuerRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	for i, ptr := range dest {
		reflect.ValueOf(ptr).Elem().Set(reflect.ValueOf(row.values[i]))
	}
	return nil
}
