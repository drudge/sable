package store

import (
	"context"
	"database/sql"
	"fmt"
)

// withTx runs fn in a transaction and commits it when fn returns nil. Any
// error from fn, or a panic, rolls the transaction back. what names the work
// for the begin and commit errors, as in "begin <what>" and "commit <what>";
// fn wraps its own errors.
func (store *Store) withTx(ctx context.Context, what string, fn func(*sql.Tx) error) error {
	return store.runTx(ctx, nil, writeNormal, what, fn)
}

// withUrgentTx is withTx for a transaction that goes ahead of every other
// waiting for the SQLite writer; see writeUrgent.
func (store *Store) withUrgentTx(ctx context.Context, what string, fn func(*sql.Tx) error) error {
	return store.runTx(ctx, nil, writeUrgent, what, fn)
}

// withTxOptions is withTx with transaction options, such as a serializable
// isolation level.
func (store *Store) withTxOptions(ctx context.Context, options *sql.TxOptions, what string, fn func(*sql.Tx) error) error {
	return store.runTx(ctx, options, writeNormal, what, fn)
}

// runTx runs fn in a transaction with options.
//
// On SQLite every transaction begins IMMEDIATE and so takes the one write
// lock. Writers that miss it poll under busy_timeout with growing sleeps, and
// the poll is not fair: under load one writer can lose every round for the
// whole timeout and fail with SQLITE_BUSY while the others commit. This
// process's transactions wait their turn on store.writer instead, by priority
// and then in order, for as long as ctx allows and at most writerWaitLimit,
// so busy_timeout is left to cover other processes.
func (store *Store) runTx(ctx context.Context, options *sql.TxOptions, priority writePriority, what string, fn func(*sql.Tx) error) error {
	release, err := store.takeWriter(ctx, priority)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	defer release()
	transaction, err := store.database.BeginTx(ctx, options)
	if err != nil {
		return fmt.Errorf("begin %s: %w", what, err)
	}
	// Rollback after a successful Commit is a no-op that returns sql.ErrTxDone.
	defer transaction.Rollback()
	if err := fn(transaction); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit %s: %w", what, err)
	}
	return nil
}

// takeWriter waits for this process's SQLite writer by priority, for as long
// as ctx allows and at most writerWaitLimit, and returns the function that
// hands it on. PostgreSQL has no single writer, so there it returns at once.
func (store *Store) takeWriter(ctx context.Context, priority writePriority) (func(), error) {
	if store.writer == nil {
		return func() {}, nil
	}
	limit := store.writerWait
	if limit <= 0 {
		limit = writerWaitLimit
	}
	if err := store.writer.acquire(ctx, priority, limit); err != nil {
		return nil, err
	}
	return store.writer.release, nil
}

// exec runs one write statement outside a transaction. It waits its turn on
// the SQLite writer like a transaction does: a statement run straight on the
// pool skipped the queue, so a 5,000-row prune chunk or a token's last-used
// stamp competed with urgent DHCP lease saves under busy_timeout's unfair
// polling instead of waiting behind them.
func (store *Store) exec(ctx context.Context, query string, arguments ...any) (sql.Result, error) {
	release, err := store.takeWriter(ctx, writeNormal)
	if err != nil {
		return nil, err
	}
	defer release()
	return store.database.ExecContext(ctx, query, arguments...)
}
