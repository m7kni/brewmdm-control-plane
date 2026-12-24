package main

import (
	"context"
	"errors"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
)

// openPool snapshots the providers published by the enclosing runtime before
// construction. Server and non-ADE commands start their runtime first. ADE
// commands use OUTBOUND's startADECommandTelemetry seam at composition; this
// constructor does not start a second lifecycle or infer labels from authority.
func openPool(ctx context.Context, authority string, role obs.DatabasePoolRole) (*pgxpool.Pool, func(), error) {
	return openPoolWithHealth(ctx, authority, role, new(nodes.LocalHealth))
}

func openPoolWithHealth(ctx context.Context, authority string, role obs.DatabasePoolRole, health *nodes.LocalHealth) (*pgxpool.Pool, func(), error) {
	cfg, err := pgxpool.ParseConfig(authority)
	if err != nil {
		return nil, nil, closedStartupFailure(obs.StepPool, obs.CausePoolParse, "PostgreSQL authority is invalid", err)
	}
	cfg.MaxConns = poolSize(cfg, authority, role)
	// Observe ErrorResponse before a service maps it to "unavailable". Even
	// the registry write may be failing. Never log SQL or the server's detail.
	logger := obs.Logger(ctx)
	previous := cfg.ConnConfig.OnPgError
	cfg.ConnConfig.OnPgError = func(conn *pgconn.PgConn, failure *pgconn.PgError) bool {
		if failure.Code == "53100" && health.DatabaseFull.CompareAndSwap(false, true) {
			logger.Error("PostgreSQL reported a full disk. Check data and WAL volumes and tablespaces. Free space or extend storage, then verify writes.")
		}
		return previous == nil || previous(conn, failure)
	}
	pool, closePool, err := obs.OpenDatabasePool(ctx, cfg, role, otel.GetTracerProvider(), otel.GetMeterProvider())
	if err != nil {
		return nil, nil, closedStartupFailure(obs.StepPool, obs.CausePoolStart, "PostgreSQL pool could not start", err)
	}
	return pool, closePool, nil
}

// poolSize is the size a role's pool is opened with: the one its connection
// string names, otherwise the role's default.
func poolSize(cfg *pgxpool.Config, authority string, role obs.DatabasePoolRole) int32 {
	if authorityNamesPoolSize(authority) {
		return cfg.MaxConns
	}
	return defaultPoolSize(role, runtime.NumCPU())
}

// configuredPoolSize is poolSize for a connection string that is not opened
// here. It reports zero for a string that does not parse; opening that pool
// refuses it with its own failure.
func configuredPoolSize(authority string, role obs.DatabasePoolRole) int32 {
	cfg, err := pgxpool.ParseConfig(authority)
	if err != nil {
		return 0
	}
	return poolSize(cfg, authority, role)
}

// poolSizeKey is the connection string parameter pgx reads for the pool size.
const poolSizeKey = "pool_max_conns"

// authorityNamesPoolSize reports whether the connection string carries the
// pool size key, in URL or keyword form. It inspects key names only; the
// string, which holds a credential, is never logged or returned.
func authorityNamesPoolSize(authority string) bool {
	trimmed := strings.TrimSpace(authority)
	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return false
		}
		_, named := parsed.Query()[poolSizeKey]
		return named
	}
	// Keyword form: key=value pairs split on whitespace; a value may be
	// single-quoted, with a backslash escaping the next character.
	rest := trimmed
	for rest != "" {
		rest = strings.TrimLeft(rest, " \t\r\n")
		equals := strings.IndexByte(rest, '=')
		if equals < 0 {
			return false
		}
		if strings.TrimSpace(rest[:equals]) == poolSizeKey {
			return true
		}
		rest = strings.TrimLeft(rest[equals+1:], " \t\r\n")
		if strings.HasPrefix(rest, "'") {
			rest = rest[1:]
			for rest != "" && rest[0] != '\'' {
				if rest[0] == '\\' && len(rest) > 1 {
					rest = rest[1:]
				}
				rest = rest[1:]
			}
			if rest != "" {
				rest = rest[1:]
			}
			continue
		}
		for rest != "" && !strings.ContainsRune(" \t\r\n", rune(rest[0])) {
			if rest[0] == '\\' && len(rest) > 1 {
				rest = rest[1:]
			}
			rest = rest[1:]
		}
	}
	return false
}

// defaultPoolSize is the pool size a role gets when the connection string does
// not name one. The application pool carries every request and agent poll, so it
// scales with the CPU count inside 16 to 32; every other role does a few
// statements a minute. One server then holds at most 32 + 4 + 4 connections,
// so two overlapping during a rolling restart stay under PostgreSQL's default
// max_connections of 100 with room for the migration pool and an administrator.
func defaultPoolSize(role obs.DatabasePoolRole, cpus int) int32 {
	if role != obs.DatabaseApplication {
		return 4
	}
	return int32(min(max(4*cpus, 16), 32)) // #nosec G115 -- clamped to 16..32.
}

// startDatabaseCommandTelemetry is only for existing non-ADE commands with a
// validated process config. Shutdown cannot change a committed business result
// or stdout and has its own bounded context. ADE owns its separate existing
// helper; daemon startup ordering is unchanged.
//
// The command's work runs under one root span, ended just before telemetry
// shuts down: a database span exists only inside a recorded trace, so without
// it the command's queries would export nothing.
func startDatabaseCommandTelemetry(ctx context.Context, process config.Config) (context.Context, func(), error) {
	logger := obs.NewLogger(process.LogLevel)
	telemetry, err := obs.NewTelemetry(obs.Resource{
		ReleaseVersion:        process.ReleaseVersion,
		DeploymentEnvironment: obs.Environment(process.Environment),
		TelemetryEnvironment:  process.TelemetryEnvironment,
		RuntimeName:           obs.RuntimeGo,
	}, logger)
	if err != nil {
		return ctx, nil, errors.New("database command telemetry unavailable")
	}
	ctx, root := telemetry.TracerProvider.Tracer("brewmdm-control-plane/command").Start(ctx, "brewmdm.command", trace.WithSpanKind(trace.SpanKindInternal))
	return obs.WithLogger(ctx, logger), func() {
		root.End()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = telemetry.Shutdown(shutdownCtx)
	}, nil
}
