// brewmdm-mdm-assets serves authenticated declarative asset bytes.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery/deliveryorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/serverlimits"
)

func main() {
	if err := run(); err != nil {
		_, _ = os.Stderr.WriteString("brewmdm-mdm-assets: " + err.Error() + "\n")
		os.Exit(1)
	}
}

func run() error {
	configuration, err := loadConfiguration(os.LookupEnv)
	if err != nil {
		return err
	}
	assetKeys, err := brewcrypto.LoadMDMAssetKeys(configuration.assetKeyReference)
	if err != nil {
		return errors.New("BREWMDM_MDM_ASSET_KEY_REFERENCE is unavailable")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := obs.NewLogger(slog.LevelInfo)
	telemetry, err := newServiceTelemetry(ctx, logger, os.Getenv("BREWMDM_DEPLOYMENT_ENVIRONMENT"), os.Getenv("BREWMDM_RELEASE_VERSION"))
	if err != nil {
		return err
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = telemetry.Shutdown(shutdownCtx)
	}()
	poolConfig, err := pgxpool.ParseConfig(configuration.databaseURL)
	if err != nil {
		return errors.New("create asset database pool")
	}
	pool, closePool, err := obs.OpenDatabasePool(ctx, poolConfig, obs.DatabaseApplication, telemetry.TracerProvider, telemetry.MeterProvider)
	if err != nil {
		return errors.New("create asset database pool")
	}
	defer closePool()
	pingCtx, cancelPing := context.WithTimeout(ctx, 10*time.Second)
	err = pool.Ping(pingCtx)
	if err != nil {
		cancelPing()
		return errors.New("asset database is unavailable")
	}
	assetCipher, err := assetdelivery.LoadHostedAssetCipher(pingCtx, pool, assetKeys)
	cancelPing()
	if err != nil {
		return errors.New("asset installation identity is unavailable")
	}
	gateway, err := obs.NewGateway(logger, telemetry.GatewayResource())
	if err != nil {
		return err
	}
	handlerTelemetry, err := assetdelivery.NewTelemetry(logger, os.Getenv("BREWMDM_RELEASE_VERSION"), telemetry.MeterProvider, telemetry.TracerProvider)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: configuration.address, ErrorLog: obs.HTTPErrorLog(logger), Handler: trustedMDMContentHandler{
		gateway:   gateway,
		logger:    logger,
		authority: strings.TrimPrefix(configuration.assetOrigin, "https://"),
		assets:    assetdelivery.NewHandlerWithTelemetry(assetdelivery.NewPostgresRepository(pool).WithHostedAssetCipher(assetCipher), handlerTelemetry),
		profiles:  profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(pool, configuration.assetOrigin)),
	}, MaxHeaderBytes: serverlimits.HeaderBytes, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	}()
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return errors.New("serve asset requests")
	}
	return nil
}

type trustedMDMContentHandler struct {
	gateway   *obs.Gateway
	logger    *slog.Logger
	authority string
	assets    http.Handler
	profiles  http.Handler
}

type serviceConfiguration struct {
	address           string
	databaseURL       string
	assetOrigin       string
	assetKeyReference string
}

func loadConfiguration(lookup func(string) (string, bool)) (serviceConfiguration, error) {
	address, ok := lookup("BREWMDM_MDM_ASSET_ADDR")
	if !ok || !validListenAddress(address) {
		return serviceConfiguration{}, errors.New("BREWMDM_MDM_ASSET_ADDR is invalid")
	}
	databaseURL, ok := lookup("BREWMDM_DATABASE_URL")
	if !ok || !validDatabaseURL(databaseURL) {
		return serviceConfiguration{}, errors.New("BREWMDM_DATABASE_URL is invalid")
	}
	assetOrigin, ok := lookup("BREWMDM_MDM_ASSET_ORIGIN")
	if !ok {
		return serviceConfiguration{}, errors.New("BREWMDM_MDM_ASSET_ORIGIN is invalid")
	}
	if _, _, err := deliveryorigin.Validate(assetOrigin); err != nil {
		return serviceConfiguration{}, errors.New("BREWMDM_MDM_ASSET_ORIGIN is invalid")
	}
	for _, key := range []string{"BREWMDM_DEPLOYMENT_ENVIRONMENT", "BREWMDM_RELEASE_VERSION"} {
		value, found := lookup(key)
		if !found || value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t") {
			return serviceConfiguration{}, errors.New(key + " is invalid")
		}
	}
	keyReference, ok := lookup("BREWMDM_MDM_ASSET_KEY_REFERENCE")
	if !ok || keyReference != brewcrypto.MDMAssetKeyPath {
		return serviceConfiguration{}, errors.New("BREWMDM_MDM_ASSET_KEY_REFERENCE is invalid")
	}
	return serviceConfiguration{address: address, databaseURL: databaseURL, assetOrigin: assetOrigin, assetKeyReference: keyReference}, nil
}

func validListenAddress(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || net.ParseIP(host) == nil {
		return false
	}
	parsedPort, err := strconv.ParseUint(port, 10, 16)
	return err == nil && parsedPort > 0
}

func validDatabaseURL(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" || parsed.User == nil || parsed.User.Username() != "brewmdm_mdm_assets" {
		return false
	}
	query := parsed.Query()
	sslmode, hasSSLMode := query["sslmode"]
	// pgx accepts URL query keys that override the userinfo role or load a
	// service file. The asset service accepts only verify-full, so every other
	// query key is refused before its connection pool is constructed.
	return hasSSLMode && len(sslmode) == 1 && sslmode[0] == "verify-full" && len(query) == 1
}
