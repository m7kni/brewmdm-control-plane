package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/smallstep/pkcs7"
)

// mdmEnrollmentSigner uses the instance's online issuer and public chain.
// This is separate from the vendor signing service and never uses its material.
type mdmEnrollmentSigner struct{ authority *enrol.SCEPAuthority }

func (signer mdmEnrollmentSigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if signer.authority == nil {
		return nil, errors.New("MDM enrollment signer unavailable")
	}
	signed, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	// Parents in order, the issuing certificate's own signer first: any
	// intermediates of an operator's certificate authority, then the root.
	parents := append(slices.Clone(signer.authority.Intermediates), signer.authority.Root)
	if err := signed.AddSignerChain(signer.authority.Certificate, signer.authority.Key, parents, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return signed.Finish()
}

// runMDMEnrollmentProfile is a host operator command. Its output contains a
// short-lived enrollment challenge and is written only to a new private file.
func runMDMEnrollmentProfile(ctx context.Context, certificatePath, outputPath string, accessRights int) error {
	if !filepath.IsAbs(outputPath) || filepath.Clean(outputPath) != outputPath {
		return errors.New("MDM profile output requires a canonical absolute path")
	}
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	if process.MDM == nil {
		return errors.New("MDM SCEP infrastructure is not configured")
	}
	certificateFile, err := os.Open(certificatePath) // #nosec G304 G703 -- operator supplied public certificate path.
	if err != nil {
		return errors.New("MDM push public certificate unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(certificateFile, 16385))
	_ = certificateFile.Close()
	if err != nil || len(raw) > 16384 {
		return errors.New("MDM push public certificate invalid")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("MDM push public certificate invalid")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("MDM push public certificate invalid")
	}

	origin, err := url.Parse(process.MDMDeviceOrigin())
	if err != nil {
		return errors.New("MDM origin invalid")
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return err
	}
	defer closePool()
	if err := verifyDatabaseRole(ctx, pool, "brewmdm_app"); err != nil {
		return err
	}
	if err := preflightCommandWrite(ctx, pool, process); err != nil {
		return err
	}
	manager, err := mdmImportEnvelope(ctx, process, pool)
	if err != nil {
		return err
	}
	custody, err := onboarding.NewPostgresCustody(pool, manager)
	if err != nil {
		return err
	}
	active, err := custody.Load(ctx)
	if err != nil || !certificate.Equal(active.Certificate.Leaf) {
		return errors.New("MDM push public certificate does not match current instance")
	}
	identities := enrol.NewPostgresIdentityStore(pool)
	authority, err := enrol.LoadAuthority(process.MDM.SCEPCASecretReference, process.MDM.SCEPCASecretVersion, identities)
	if err != nil {
		return err
	}
	// A profile issued here follows the active enrolment issuer, as one issued
	// in the console does.
	if _, err := bindExternalEnrolmentIssuer(process, pool, manager, identities); err != nil {
		return err
	}
	if _, err := os.Lstat(outputPath); !errors.Is(err, os.ErrNotExist) { // #nosec G703 -- inspect the canonical operator output path without following its leaf.
		return errors.New("MDM profile output must not exist")
	}
	endpoint := func(path string) *url.URL { return origin.ResolveReference(&url.URL{Path: path}) }
	signed, err := identities.IssueHostProfile(ctx, enrol.Config{
		Variant:         enrol.VariantOTAMacOS,
		Organization:    enrolmentOrganisationSource(runtimeSettingsSource(pool))(ctx, nil),
		CheckInURL:      endpoint("/mdm/v1/checkin"),
		ServerURL:       endpoint("/mdm/v1/connect"),
		SCEPURL:         endpoint("/mdm/v1/scep"),
		PushCertificate: certificate,
		SigningChain:    authority.SigningChain(),
		Identifier:      enrol.ProfileIdentifier,
		ProfileUUID:     uuid.NewSHA1(uuid.NameSpaceURL, []byte(process.PublicOrigin+"/mdm/profile")).String(),
		MDMUUID:         uuid.NewSHA1(uuid.NameSpaceURL, []byte(process.PublicOrigin+"/mdm/payload")).String(),
		SCEPUUID:        uuid.NewSHA1(uuid.NameSpaceURL, []byte(process.PublicOrigin+"/mdm/identity")).String(),
	}, accessRights, mdmEnrollmentSigner{authority})
	if err != nil {
		return errors.New("MDM profile issuance unavailable")
	}
	defer clear(signed)
	return publishMDMEnrollmentProfile(outputPath, signed)
}

// Publish only after database commit. Stage a private file in the destination
// directory and link the complete file without replacing an existing path.
func publishMDMEnrollmentProfile(outputPath string, signed []byte) error {
	incomplete := errors.New("MDM profile output incomplete")
	file, err := os.CreateTemp(filepath.Dir(outputPath), ".brewmdm-profile-*") // #nosec G703 -- canonical operator path; temporary file is exclusive and private.
	if err != nil {
		return incomplete
	}
	defer func() { _ = os.Remove(file.Name()) }() // #nosec G703 -- remove only this invocation's exclusively created temporary file.
	defer func() { _ = file.Close() }()
	if _, err := file.Write(signed); err != nil {
		return incomplete
	}
	if err := file.Sync(); err != nil {
		return incomplete
	}
	if err := file.Close(); err != nil {
		return incomplete
	}
	if err := os.Link(file.Name(), outputPath); err != nil { // #nosec G703 -- link private temporary output exclusively to the canonical operator path.
		if errors.Is(err, os.ErrExist) {
			return errors.New("MDM profile output must not exist")
		}
		return incomplete
	}
	return nil
}

// runMDMRestoreRenewalProfile recovers only the non-secret template. It does
// not load signing keys, release the channel or issue a renewal itself.
func runMDMRestoreRenewalProfile(ctx context.Context, path string) error {
	// The original archive contains the enrolment challenge, even after use.
	refused := errors.New("archived MDM profile requires a bounded regular file owned by the process user with owner-only permissions at a canonical absolute path")
	archive, err := readMDMOperatorFile(path, enrolmentlife.MaxProfileBytes, true, refused)
	if err != nil {
		return err
	}
	defer clear(archive)

	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return err
	}
	defer closePool()
	if err := verifyDatabaseRole(ctx, pool, "brewmdm_app"); err != nil {
		return err
	}
	if err := preflightCommandWrite(ctx, pool, process); err != nil {
		return err
	}
	if err := enrol.NewPostgresIdentityStore(pool).RestoreRenewalProfile(ctx, archive); err != nil {
		if errors.Is(err, enrol.ErrReplacementRefused) {
			return errors.New("archived MDM profile does not match an active eligible enrolment")
		}
		return errors.New("MDM renewal profile restoration unavailable")
	}
	return nil
}

func parseMDMEnrollmentRights(raw string) (int, error) {
	rights, err := strconv.Atoi(raw)
	if err != nil || rights < 1 || rights > enrol.AccessRights || strconv.Itoa(rights) != raw {
		return 0, errors.New("invalid MDM profile access rights")
	}
	return rights, nil
}
