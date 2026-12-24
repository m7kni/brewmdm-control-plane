package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func runMDMPushImport(ctx context.Context, keyPath, certificatePath, accountHint string) error {
	if accountHint == "" || strings.TrimSpace(accountHint) != accountHint {
		return errors.New("MDM import requires a nonempty account hint without surrounding whitespace")
	}
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	key, err := readMDMImportFile(keyPath, true)
	if err != nil {
		return err
	}
	defer clear(key)
	keyDER, err := parseMDMImportKey(key)
	if err != nil {
		return err
	}
	defer clear(keyDER)
	certificate, err := readMDMImportFile(certificatePath, false)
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
		return errors.New("MDM import database unavailable")
	}
	defer closePool()
	if err := verifyDatabaseRole(ctx, pool, "brewmdm_app"); err != nil {
		return errors.New("MDM import database authority invalid")
	}
	if err := preflightCommandWrite(ctx, pool, process); err != nil {
		return err
	}
	custody, err := mdmImportCustody(ctx, process, pool)
	if err != nil {
		return errors.New("MDM import envelope unavailable")
	}
	if err := custody.ImportExisting(ctx, keyDER, certificate, "", accountHint); err != nil {
		return err
	}
	// Successful import is deliberately silent. No material or account hint is
	// returned to stdout, and no provider call is part of this host operation.
	return nil
}

func mdmImportCustody(ctx context.Context, process config.Config, pool *pgxpool.Pool) (*onboarding.PostgresCustody, error) {
	manager, err := mdmImportEnvelope(ctx, process, pool)
	if err != nil {
		return nil, err
	}
	return onboarding.NewPostgresCustody(pool, manager)
}

func mdmImportEnvelope(ctx context.Context, process config.Config, pool *pgxpool.Pool) (*brewcrypto.InstanceDEKManager, error) {
	manager, _, err := mdmImportCrypto(ctx, process, pool)
	return manager, err
}

func mdmImportCrypto(ctx context.Context, process config.Config, pool *pgxpool.Pool) (*brewcrypto.InstanceDEKManager, *brewcrypto.TxCipherFactory, error) {
	manager, factory, err := storedInstanceCrypto(ctx, process, pool)
	if err != nil {
		return nil, nil, err
	}
	if _, err := prepareInstanceEnvelope(ctx, manager); err != nil {
		return nil, nil, err
	}
	return manager, factory, nil
}

// storedInstanceCrypto opens the instance's key custody as it is stored. It
// writes nothing.
func storedInstanceCrypto(ctx context.Context, process config.Config, pool *pgxpool.Pool) (*brewcrypto.InstanceDEKManager, *brewcrypto.TxCipherFactory, error) {
	var instanceID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || instanceID == uuid.Nil {
		return nil, nil, onboarding.ErrUnavailable
	}
	current := process.DEKWrappingKey()
	defer clear(current)
	version, previous, hasPrevious := process.PreviousDEKWrappingKey()
	defer clear(previous)
	var history []brewcrypto.WrappingKey
	if hasPrevious {
		history = append(history, brewcrypto.WrappingKey{Version: version, Material: previous})
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: current}, history...)
	if err != nil {
		return nil, nil, err
	}
	factory, err := brewcrypto.NewTxCipherFactory(instanceID.String(), keys)
	if err != nil {
		return nil, nil, err
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instanceID.String(), brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return manager, factory, nil
}

func readMDMImportFile(path string, private bool) ([]byte, error) {
	refused := errors.New("MDM import requires a bounded regular file; private keys must be owned by the process user with owner-only permissions")
	return readMDMOperatorFile(path, onboarding.MaxCSRBytes, private, refused)
}

// readMDMOperatorFile reads an explicit host operator input. Callers supply a
// redacted refusal that does not include the path or underlying OS error.
func readMDMOperatorFile(path string, maximum int64, private bool, refused error) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, refused
	}
	before, err := os.Lstat(path) // #nosec G703 -- canonical operator input, inspected before opening; this does not grant HTTP path access.
	if err != nil || !before.Mode().IsRegular() || before.Size() > maximum {
		return nil, refused
	}
	// Nonblocking open avoids hanging if a racing path replacement is a FIFO.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- operator path checked before and after open, no symlink leaf, bounded regular input.
	if err != nil {
		return nil, refused
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > maximum {
		return nil, refused
	}
	if private {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
			return nil, refused
		} // #nosec G115 -- OS effective UID is nonnegative and represented by uid_t.
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > maximum {
		clear(raw)
		return nil, refused
	}
	return raw, nil
}

func parseMDMImportKey(raw []byte) ([]byte, error) {
	refused := errors.New("MDM import requires one valid RSA private key of at least 2048 bits")
	der := raw
	if bytes.HasPrefix(raw, []byte("-----BEGIN ")) {
		block, rest := pem.Decode(raw)
		if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || (block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY") {
			return nil, refused
		}
		der = block.Bytes
		defer clear(der)
	}
	var envelope asn1.RawValue
	remaining, err := asn1.Unmarshal(der, &envelope)
	if err != nil || len(remaining) != 0 {
		return nil, refused
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		parsed, err = x509.ParsePKCS1PrivateKey(der)
	}
	if err != nil {
		return nil, refused
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, refused
	}
	result, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, refused
	}
	return result, nil
}
