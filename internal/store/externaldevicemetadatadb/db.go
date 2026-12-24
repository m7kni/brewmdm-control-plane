// Package externaldevicemetadatadb is the storage adapter for the
// external-device-metadata seam.  Its SQL is deliberately local to this new
// namespace so it can be integrated without changing the fenced sqlc config.
package externaldevicemetadatadb

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type DBTX interface {
	Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error)
	Query(context.Context, string, ...interface{}) (pgx.Rows, error)
	QueryRow(context.Context, string, ...interface{}) pgx.Row
}

type txBeginner interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}

type Store struct{ db DBTX }

func New(db DBTX) *Store {
	if db == nil {
		return nil
	}
	return &Store{db: db}
}

func (store *Store) WithTx(tx pgx.Tx) *Store {
	if store == nil || tx == nil {
		return nil
	}
	return &Store{db: tx}
}

func (store *Store) transaction(ctx context.Context, operation func(*Store) error) error {
	if store == nil || store.db == nil || operation == nil || ctx == nil {
		return errors.New("external device metadata store is unavailable")
	}
	beginner, ok := store.db.(txBeginner)
	if !ok {
		return errors.New("external device metadata store cannot begin a transaction")
	}
	tx, err := beginner.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := operation(store.WithTx(tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
