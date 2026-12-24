// Package adebridge implements provisional, non-bearer ADE lineage operations.
// A successful operation neither owns an outer transaction nor permits delivery.
package adebridge

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

var errRefused = errors.New("ADE bridge authority unavailable")

type AuthDisposition string

const (
	AuthNew             AuthDisposition = "new"
	AuthRetryNoop       AuthDisposition = "retryNoop"
	AuthRenewalAttached AuthDisposition = "renewalAttached"
)

// Maintenance is provisional SQL operation state, never an actor, outer-commit
// receipt or delivery grant. Copies, foreign transactions and closed contexts
// cannot recheck it. Only the actual pool-owned adapter may publish output.
type Maintenance struct {
	owner                   *Maintenance
	core                    *BridgeCore
	ctx                     context.Context
	tx                      pgx.Tx
	closed                  atomic.Bool
	kind                    string
	origin                  origin
	before                  projection
	expected                []projection
	detail                  eventDetail
	signer                  [32]byte
	successor               [32]byte
	signerDER, successorDER []byte
	enrolment               *uuid.UUID
	lineages                [][32]byte
	receipt                 string
	// external marks a successor from an operator's own CA, whose clock may run
	// ahead of this server within what the relay accepts.
	external bool
}

// Reservation is one-use provisional state, not a challenge or delivery grant.
// Its exact context and transaction must outlive RecordReservation and the tail.
type Reservation struct {
	owner    *Reservation
	core     *BridgeCore
	ctx      context.Context
	tx       pgx.Tx
	prepared *ade.PreparedCredential
	claims   machineinfo.VerifiedClaims
	profile  string
	used     atomic.Bool
	cleanup  []projection
}

type BridgeCore struct {
	owner       *BridgeCore
	preparation *ade.CredentialPreparation
	verifier    *machineinfo.Verifier
	mu          sync.Mutex
	initial     map[initialKey]*initialOperation
}

type initialKey struct {
	ctx       context.Context
	tx        pgx.Tx
	challenge [32]byte
}

type initialOperation struct {
	prepared          *ade.PreparedCredential
	origin            origin
	expected          projection
	claims            *machineinfo.VerifiedClaims
	other             []projection
	priorGeneration   *uuid.UUID
	replaced          []replacement
	newAuthentication bool
}

type replacement struct {
	origin   origin
	before   projection
	issuedAt time.Time
}

type origin struct {
	challenge                                         [32]byte
	server, reference, version, profile, serial, udid string
	rights                                            int
	reserved, deadline                                time.Time
}

type projection struct {
	challenge        [32]byte
	revision         int64
	state            string
	initial, current []byte
	channel          *string
	actual           *uuid.UUID
	updated          time.Time
}

type eventDetail struct {
	handoff    *uuid.UUID
	renewal    []byte
	successor  []byte
	retirement *uuid.UUID
	reason     *string
}

type assignmentEvidence struct {
	observation      adesync.BridgeAssignment
	envelope         int64
	readback, intent string
	receipt          int64
}

func comparableValue(value any) bool {
	v := reflect.ValueOf(value)
	if !v.IsValid() || !v.Comparable() {
		return false
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	}
	return true
}

func validOperation(ctx context.Context, tx pgx.Tx) bool {
	if !comparableValue(ctx) || !comparableValue(tx) || ctx.Err() != nil {
		return false
	}
	_, bounded := ctx.Deadline()
	return bounded
}

func exactASCII(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum {
		return false
	}
	for _, b := range []byte(value) {
		if b < '!' || b > '~' {
			return false
		}
	}
	return true
}

func (c *BridgeCore) configured() bool {
	return c != nil && c.owner == c && c.preparation != nil && c.preparation.InstanceID() != "" && c.verifier != nil && c.verifier.PolicyID() == "brewmdm.ade.machineinfo.signed-claim-lineage.v1"
}

func (c *BridgeCore) enter(ctx context.Context, tx pgx.Tx) error {
	if !c.configured() || !validOperation(ctx, tx) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	var isolation string
	if tx.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&isolation) != nil || isolation != string(pgx.ReadCommitted) {
		return refused(obs.CauseADEEnrolBridgePrecondition)
	}
	return nil
}

func (c *BridgeCore) remember(ctx context.Context, tx pgx.Tx, op *initialOperation) error {
	key := initialKey{ctx, tx, op.origin.challenge}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.initial[key]; exists {
		return refused(obs.CauseADEEnrolBridgeOperationDuplicated)
	}
	c.initial[key] = op
	// This is operation cleanup, never evidence that a lock survived rollback.
	// Production callers must own a real outer transaction and roll back on error.
	context.AfterFunc(ctx, func() {
		c.mu.Lock()
		delete(c.initial, key)
		c.mu.Unlock()
	})
	return nil
}
