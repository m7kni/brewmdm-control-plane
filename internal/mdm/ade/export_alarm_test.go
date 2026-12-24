package ade

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// AlarmCustodyFixture exposes real prepared ADE custody, holding one token
// imported through the production custody path, to the external alarm test.
type AlarmCustodyFixture struct {
	Application *pgxpool.Pool
	Migration   *pgxpool.Pool
	Admin       *pgxpool.Pool
	Custody     *PostgresTokenCustody
}

func NewAlarmCustodyFixtureForTest(t *testing.T, expiresAt time.Time) AlarmCustodyFixture {
	t.Helper()
	f := newOnboardFixture(t)
	raw := constructedADEToken(t, expiresAt)
	defer clear(raw)
	if err := f.service.custody.Import(t.Context(), raw, "", custodyAccountFixture(t, f.account.ServerUUID, time.Now, nil)); err != nil {
		t.Fatal(err)
	}
	return AlarmCustodyFixture{Application: f.h.ApplicationPool(), Migration: f.h.MigrationPool(), Admin: f.h.AdminPool(), Custody: f.service.custody}
}
