package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func runADECommand(ctx context.Context, arguments []string, output io.Writer) (result error) {
	if len(arguments) == 0 {
		return errors.New("ADE command invalid")
	}
	command := arguments[0]
	options := ade.ImportOptions{}
	if command == "mdm-import-ade" {
		if len(arguments) < 2 || len(arguments) > 4 {
			return errors.New("ADE import requires a token file path")
		}
		confirmed, acknowledged := false, false
		for _, flag := range arguments[2:] {
			switch {
			case strings.HasPrefix(flag, "--confirm-server-change=") && !confirmed:
				options.ConfirmServerChange = strings.TrimPrefix(flag, "--confirm-server-change=")
				if !ade.ValidServerIdentifier(options.ConfirmServerChange) {
					return errors.New("ADE import confirmation invalid")
				}
				confirmed = true
			case flag == "--acknowledge-account-hint-change" && !acknowledged:
				options.AcknowledgeAccountHintChange = true
				acknowledged = true
			default:
				return errors.New("ADE import confirmation invalid")
			}
		}
	} else if command != "mdm-ade-account" || len(arguments) != 1 {
		return errors.New("ADE read command accepts no arguments")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return errADEConfiguration
	}
	// A server without Apple MDM is refused before file access, custody or any
	// provider activity.
	if process.MDM == nil {
		return errADEDisabled
	}
	ctx, finishTelemetry, err := startADECommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer finishTelemetry()
	defer func() {
		if result != nil {
			recordADECommandFailure(ctx, result)
		}
	}()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	defer closePool()
	if verifyDatabaseRole(ctx, pool, "brewmdm_app") != nil {
		return ade.ErrCustodyUnavailable
	}
	// Both commands prepare custody, which can initialise or rewrap the DEK.
	if err := preflightCommandWrite(ctx, pool, process); err != nil {
		return err
	}
	if command == "mdm-import-ade" {
		if err := ade.CheckImportState(ctx, pool); err != nil {
			return err
		}
	}
	custody, err := adeOperatorCustody(ctx, process, pool)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	cfg := ade.ClientConfig{UserAgent: "BrewMDM ADE host operator/1", Timeout: 30 * time.Second}
	if command == "mdm-import-ade" {
		// Deliberately silent. All errors are closed classifications, never paths,
		// tokens, account hints, OAuth headers, upstream bodies or SQL causes.
		return custody.ImportFile(ctx, arguments[1], options, cfg)
	}
	return readADEOperator(ctx, custody, cfg, output)
}

func adeOperatorCustody(ctx context.Context, process config.Config, pool *pgxpool.Pool) (*ade.PostgresTokenCustody, error) {
	_, factory, err := mdmImportCrypto(ctx, process, pool)
	if err != nil {
		return nil, err
	}
	preparation, err := ade.NewCredentialPreparation(pool, factory, factory.InstanceID())
	if err != nil {
		return nil, err
	}
	return ade.NewPreparedTokenCustody(pool, preparation)
}

type adeOperatorSource interface {
	ade.TokenSource
	Coordinates(context.Context) (ade.CredentialCoordinates, error)
	AccountMetadata(context.Context, ade.CredentialCoordinates) (ade.AccountIdentity, time.Time, error)
}

func readADEOperator(ctx context.Context, source adeOperatorSource, cfg ade.ClientConfig, output io.Writer) error {
	coordinates, err := source.Coordinates(ctx)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	bound, expiry, err := source.AccountMetadata(ctx, coordinates)
	if err != nil {
		return ade.ErrCustodyUnavailable
	}
	client, err := ade.NewClient(cfg, source)
	if err != nil {
		return err
	}
	defer client.ClearCredential()
	if err = client.BindCredential(ctx, coordinates); err != nil {
		return err
	}
	account, err := client.Account(ctx)
	if err != nil {
		return err
	}
	current, err := source.Coordinates(ctx)
	if err != nil || current != coordinates || account.ServerUUID != bound.ServerUUID {
		return ade.ErrCustodyUnavailable
	}
	// Account name can change without changing server identity. Never encode the
	// upstream document or renewal hint. Expiry comes from authenticated custody.
	return json.NewEncoder(output).Encode(struct {
		ServerUUID string    `json:"server_uuid"`
		ServerName string    `json:"server_name"`
		ExpiresAt  time.Time `json:"expires_at"`
	}{account.ServerUUID, account.ServerName, expiry})
}
