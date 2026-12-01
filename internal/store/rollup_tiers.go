package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Minute rollups make any window exact, but a month of them is millions of
// rows, and Insights and the dashboard total weeks at a time. Two coarser
// tiers hold the same counts summed by hour and by day. A background pass
// fills them from the minute rollups once each hour has settled, and reads
// take whole days and hours from them, leaving only a window's ragged edges
// to the minute rollups and the raw log.

// rollupTier is one coarser resolution of the query log rollups. Its buckets
// are sums of the finer table's buckets, keyed dimension first so a read of
// one dimension stays inside its own rows.
type rollupTier struct {
	table string
	size  time.Duration
	// source is the finer table the tier's buckets are summed from.
	source string
	// fromKey and untilKey bound the buckets the tier holds complete sums for.
	fromKey, untilKey string
	// floorKey is the first bucket retention has not pruned. Compaction never
	// writes a bucket or moves fromKey below it.
	floorKey string
}

const minuteRollupTable = "sable_query_log_rollup"

var (
	hourRollupTier = rollupTier{
		table: "sable_query_log_rollup_hour", size: time.Hour, source: minuteRollupTable,
		fromKey: "query_log_rollup_hour_from", untilKey: "query_log_rollup_hour_until",
		floorKey: "query_log_rollup_hour_floor",
	}
	dayRollupTier = rollupTier{
		table: "sable_query_log_rollup_day", size: 24 * time.Hour, source: "sable_query_log_rollup_hour",
		fromKey: "query_log_rollup_day_from", untilKey: "query_log_rollup_day_until",
		floorKey: "query_log_rollup_day_floor",
	}
	// rollupTiers lists the tiers finest first, the order they are filled in:
	// days are summed from hours.
	rollupTiers = []rollupTier{hourRollupTier, dayRollupTier}
)

// queryLogRollupDimensions are every dimension the rollups carry.
var queryLogRollupDimensions = []string{
	queryLogRollupClient, queryLogRollupDomain, queryLogRollupBlocked, queryLogRollupBlockedClient,
	queryLogRollupBlockedSource, queryLogRollupBlockedSoleSource, queryLogRollupRecordType,
	queryLogRollupSource, queryLogRollupResponseCode, queryLogRollupFailed, queryLogRollupAppClient,
	queryLogRollupAppClientFailed, queryLogRollupAppClientBlocked,
}

const (
	// rollupSettle is how long after a bucket ends before it is summed, so
	// queries still being written land in its minutes first.
	rollupSettle = 10 * time.Minute
	// rollupCompactChunk bounds how much history one transaction sums, so the
	// query log writer never waits long behind the compactor.
	rollupCompactChunk = 6 * time.Hour
)

func rollupTierTables() []string {
	statements := make([]string, 0, len(rollupTiers))
	for _, tier := range rollupTiers {
		statements = append(statements, `
CREATE TABLE IF NOT EXISTS `+tier.table+` (
    dimension TEXT NOT NULL,
    bucket_start TIMESTAMP NOT NULL,
    value TEXT NOT NULL,
    hits BIGINT NOT NULL,
    PRIMARY KEY (dimension, bucket_start, value)
)`)
	}
	return statements
}

// tierCoverage is the span of buckets a tier holds complete sums for.
type tierCoverage struct {
	rollupTier
	from, until time.Time
}

func (store *Store) tierCoverage(ctx context.Context, tier rollupTier) (tierCoverage, bool, error) {
	from, foundFrom, err := store.rollupMarker(ctx, tier.fromKey)
	if err != nil {
		return tierCoverage{}, false, err
	}
	until, foundUntil, err := store.rollupMarker(ctx, tier.untilKey)
	if err != nil {
		return tierCoverage{}, false, err
	}
	coverage := tierCoverage{rollupTier: tier, from: from.UTC(), until: until.UTC()}
	return coverage, foundFrom && foundUntil, nil
}

// rollupSpan is one stretch of a window and the rollup table that counts it.
type rollupSpan struct {
	table      string
	start, end time.Time
}

// rollupSpans covers [start, end), which falls on whole minutes, with the
// coarsest complete rollups no wider than coarsest: whole days in the middle,
// whole hours around them, and minutes at the edges.
func (store *Store) rollupSpans(ctx context.Context, start, end time.Time, coarsest time.Duration) ([]rollupSpan, error) {
	if !start.Before(end) {
		return nil, nil
	}
	tiers := make([]tierCoverage, 0, len(rollupTiers))
	for index := len(rollupTiers) - 1; index >= 0; index-- {
		if rollupTiers[index].size > coarsest {
			continue
		}
		coverage, found, err := store.tierCoverage(ctx, rollupTiers[index])
		if err != nil {
			return nil, err
		}
		if found {
			tiers = append(tiers, coverage)
		}
	}
	return splitRollupSpans(start.UTC(), end.UTC(), tiers), nil
}

// splitRollupSpans takes the widest whole buckets of the first tier that fit
// inside both [start, end) and what the tier holds, then fills either side
// from the finer tiers and finally the minutes.
func splitRollupSpans(start, end time.Time, tiers []tierCoverage) []rollupSpan {
	if !start.Before(end) {
		return nil
	}
	for index, tier := range tiers {
		inner := rollupSpan{
			table: tier.table,
			start: ceilTime(maxTime(start, tier.from), tier.size),
			end:   minTime(end, tier.until).Truncate(tier.size),
		}
		if inner.start.Before(inner.end) {
			spans := splitRollupSpans(start, inner.start, tiers[index+1:])
			spans = append(spans, inner)
			return append(spans, splitRollupSpans(inner.end, end, tiers[index+1:])...)
		}
	}
	return []rollupSpan{{table: minuteRollupTable, start: start, end: end}}
}

// dimensionCondition matches the given dimensions. The coarser tiers lead
// their keys with the dimension, so naming them lets a read range over each.
func (store *Store) dimensionCondition(dimensions []string, bind func(any) string) string {
	placeholders := make([]string, 0, len(dimensions))
	for _, dimension := range dimensions {
		placeholders = append(placeholders, bind(dimension))
	}
	return "dimension IN (" + strings.Join(placeholders, ", ") + ")"
}

// CompactQueryLogRollups sums settled minute rollups into hours and settled
// hours into days. Each tier first catches up to the settled present, summing
// its newest bucket again to take in anything written late, then works back
// through older history until it reaches the oldest minute. It replaces each
// bucket it sums rather than adding to it, so it is safe to run at any time.
// It waits for blocked-client history to be counted, because hours summed
// before then would miss it.
func (store *Store) CompactQueryLogRollups(ctx context.Context, now time.Time) error {
	if _, done, err := store.rollupMarker(ctx, blockedClientBackfilledKey); err != nil || !done {
		return err
	}
	start, found, err := store.queryLogRollupStart(ctx)
	if err != nil || !found {
		return err
	}
	// The first rolled-up minute can hold rows written before rollups existed,
	// and reads count it from the raw log, so sums begin after it.
	sourceFrom, sourceUntil := start.Add(time.Minute), now.UTC().Add(-rollupSettle)
	for _, tier := range rollupTiers {
		coverage, err := store.compactTier(ctx, tier, sourceFrom, sourceUntil)
		if err != nil {
			return err
		}
		sourceFrom, sourceUntil = coverage.from, coverage.until
	}
	return nil
}

// compactTier sums the tier's whole buckets inside [sourceFrom, sourceUntil),
// the span its source holds complete, and reports what the tier then holds.
func (store *Store) compactTier(ctx context.Context, tier rollupTier, sourceFrom, sourceUntil time.Time) (tierCoverage, error) {
	first, last := ceilTime(sourceFrom.UTC(), tier.size), sourceUntil.UTC().Truncate(tier.size)
	coverage, found, err := store.tierCoverage(ctx, tier)
	if err != nil || !first.Before(last) {
		return tierCoverage{}, err
	}
	if !found || coverage.until.After(last) || coverage.from.Before(first) && !coverage.until.After(first) {
		// Nothing yet, or nothing that still lines up with the source: start
		// over from the present and work back.
		coverage.from, coverage.until = last, last
	}
	// Forward: the newest bucket again, then everything since.
	for begin := maxTime(first, maxTime(coverage.from, coverage.until.Add(-tier.size))); begin.Before(last); {
		end := minTime(last, begin.Add(max(rollupCompactChunk, tier.size)))
		floor, err := store.compactBuckets(ctx, tier, begin, end, minTime(coverage.from, begin), end)
		if err != nil {
			return tierCoverage{}, err
		}
		coverage.from, coverage.until, begin = minTime(coverage.from, begin), end, end
		first, coverage = raiseToFloor(first, coverage, floor)
	}
	// Backward: older history, newest first, so recent windows speed up first.
	for coverage.from.After(first) {
		if err := ctx.Err(); err != nil {
			return tierCoverage{}, err
		}
		begin := maxTime(first, coverage.from.Add(-max(rollupCompactChunk, tier.size)))
		floor, err := store.compactBuckets(ctx, tier, begin, coverage.from, begin, coverage.until)
		if err != nil {
			return tierCoverage{}, err
		}
		coverage.from = begin
		first, coverage = raiseToFloor(first, coverage, floor)
	}
	if coverage.from.Before(first) {
		// Older buckets were pruned along with the minutes they summed.
		coverage.from = first
	}
	return coverage, nil
}

// raiseToFloor moves a compaction pass that retention overtook up to the
// tier's floor, so it stops working back into pruned history.
func raiseToFloor(first time.Time, coverage tierCoverage, floor time.Time) (time.Time, tierCoverage) {
	if !floor.After(first) {
		return first, coverage
	}
	coverage.from = maxTime(coverage.from, floor)
	coverage.until = maxTime(coverage.until, coverage.from)
	return floor, coverage
}

// compactBuckets sums every bucket of the tier in [start, end) from its source
// and records that the tier then holds [from, until). It reports the tier's
// floor as its transaction found it.
//
// The sums are read before the transaction, and a prune can land in between:
// it moves the floor, deletes the minutes, and deletes the tier's buckets
// below the floor. Writing those sums then would bring back buckets counted
// from minutes that are now gone, and moving from back below the floor would
// have reads trust them. So the transaction reads the floor again and leaves
// everything below it alone.
func (store *Store) compactBuckets(ctx context.Context, tier rollupTier, start, end, from, until time.Time) (time.Time, error) {
	rollups := make([]queryLogRollup, 0)
	for bucket := start; bucket.Before(end); bucket = bucket.Add(tier.size) {
		summed, err := store.sumRollups(ctx, tier.source, queryLogRollupDimensions, bucket, bucket.Add(tier.size))
		if err != nil {
			return time.Time{}, err
		}
		rollups = append(rollups, summed...)
	}
	if store.compactionSummed != nil {
		store.compactionSummed(tier, start, end)
	}
	var floor time.Time
	err := store.withTx(ctx, tier.table+" compaction", func(transaction *sql.Tx) error {
		var err error
		if floor, err = store.lockTierFloor(ctx, transaction, tier.floorKey); err != nil {
			return err
		}
		if floor.After(start) {
			start = minTime(floor, end)
			rollups = slices.DeleteFunc(rollups, func(rollup queryLogRollup) bool { return rollup.bucket.Before(floor) })
		}
		// Forward compaction works near the present while from sits at the
		// oldest covered bucket, so floor can pass from without passing start.
		if floor.After(from) {
			from = floor
			until = maxTime(until, from)
		}
		builder := store.newSQLBuilder()
		statement := "DELETE FROM " + tier.table + " WHERE " + store.dimensionCondition(queryLogRollupDimensions, builder.Bind) +
			" AND bucket_start >= " + builder.Bind(start) + " AND bucket_start < " + builder.Bind(end)
		if _, err := transaction.ExecContext(ctx, statement, builder.Args()...); err != nil {
			return fmt.Errorf("clear %s: %w", tier.table, err)
		}
		for index := 0; index < len(rollups); index += queryLogRollupInsertRows {
			if err := store.insertTierRows(ctx, transaction, tier.table, rollups[index:min(index+queryLogRollupInsertRows, len(rollups))]); err != nil {
				return err
			}
		}
		for _, marker := range []struct {
			key    string
			moment time.Time
		}{{tier.fromKey, from}, {tier.untilKey, until}} {
			if err := store.setMeta(ctx, transaction, marker.key, metaTime(marker.moment)); err != nil {
				return fmt.Errorf("record %s: %w", marker.key, err)
			}
		}
		return nil
	})
	return floor, err
}

// lockTierFloor reads a tier's prune floor inside a transaction. On PostgreSQL
// it locks the floor row with FOR UPDATE so READ COMMITTED compaction, resum,
// and prune transactions cannot overlap and resurrect pruned buckets.
func (store *Store) lockTierFloor(ctx context.Context, transaction *sql.Tx, key string) (time.Time, error) {
	if store.driver != "postgres" {
		return store.metaMoment(ctx, transaction, key)
	}
	if _, err := store.setMetaIfAbsent(ctx, transaction, key, ""); err != nil {
		return time.Time{}, fmt.Errorf("initialize %s: %w", key, err)
	}
	var raw string
	err := transaction.QueryRowContext(ctx,
		"SELECT value FROM sable_metadata WHERE key = "+store.placeholder(1)+" FOR UPDATE", key,
	).Scan(&raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("lock %s: %w", key, err)
	}
	if raw == "" {
		return time.Time{}, nil
	}
	moment, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("read %s: %w", key, err)
	}
	return moment.UTC(), nil
}

// metaMoment reads a time kept in sable_metadata, the zero time when unset.
func (store *Store) metaMoment(ctx context.Context, executor metadataExecutor, key string) (time.Time, error) {
	raw, found, err := store.getMeta(ctx, executor, key)
	if err != nil {
		return time.Time{}, fmt.Errorf("read %s: %w", key, err)
	}
	if !found || raw == "" {
		return time.Time{}, nil
	}
	moment, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("read %s: %w", key, err)
	}
	return moment.UTC(), nil
}

// sumRollups totals one bucket's worth of a finer table by dimension and value.
func (store *Store) sumRollups(ctx context.Context, table string, dimensions []string, start, end time.Time) ([]queryLogRollup, error) {
	builder := store.newSQLBuilder()
	statement := "SELECT dimension, value, CAST(SUM(hits) AS BIGINT) FROM " + table +
		" WHERE " + store.dimensionCondition(dimensions, builder.Bind) +
		" AND bucket_start >= " + builder.Bind(start) + " AND bucket_start < " + builder.Bind(end) +
		" GROUP BY dimension, value"
	rows, err := store.database.QueryContext(ctx, statement, builder.Args()...)
	if err != nil {
		return nil, fmt.Errorf("sum %s: %w", table, err)
	}
	defer rows.Close()
	summed := make([]queryLogRollup, 0)
	for rows.Next() {
		rollup := queryLogRollup{queryLogRollupKey: queryLogRollupKey{bucket: start}}
		if err := rows.Scan(&rollup.dimension, &rollup.value, &rollup.hits); err != nil {
			return nil, fmt.Errorf("scan %s sum: %w", table, err)
		}
		summed = append(summed, rollup)
	}
	return summed, rows.Err()
}

// resumTierDimensions sums the given dimensions again into every hour and day
// the tiers hold that overlaps [start, end), after those minutes gained counts
// the tiers summed without. Finer tiers go first, since each sums the one
// before it.
func (store *Store) resumTierDimensions(ctx context.Context, dimensions []string, start, end time.Time) error {
	for _, tier := range rollupTiers {
		coverage, found, err := store.tierCoverage(ctx, tier)
		if err != nil {
			return err
		}
		first := maxTime(start.UTC().Truncate(tier.size), coverage.from)
		last := minTime(ceilTime(end.UTC(), tier.size), coverage.until)
		if !found || !first.Before(last) {
			continue
		}
		rollups := make([]queryLogRollup, 0)
		for bucket := first; bucket.Before(last); bucket = bucket.Add(tier.size) {
			summed, err := store.sumRollups(ctx, tier.source, dimensions, bucket, bucket.Add(tier.size))
			if err != nil {
				return err
			}
			rollups = append(rollups, summed...)
		}
		if err := store.withTx(ctx, tier.table+" resum", func(transaction *sql.Tx) error {
			floor, err := store.lockTierFloor(ctx, transaction, tier.floorKey)
			if err != nil {
				return err
			}
			if floor.After(first) {
				first = minTime(floor, last)
				rollups = slices.DeleteFunc(rollups, func(rollup queryLogRollup) bool { return rollup.bucket.Before(floor) })
			}
			if !first.Before(last) {
				return nil
			}
			builder := store.newSQLBuilder()
			statement := "DELETE FROM " + tier.table + " WHERE " + store.dimensionCondition(dimensions, builder.Bind) +
				" AND bucket_start >= " + builder.Bind(first) + " AND bucket_start < " + builder.Bind(last)
			if _, err := transaction.ExecContext(ctx, statement, builder.Args()...); err != nil {
				return fmt.Errorf("clear %s: %w", tier.table, err)
			}
			for index := 0; index < len(rollups); index += queryLogRollupInsertRows {
				if err := store.insertTierRows(ctx, transaction, tier.table, rollups[index:min(index+queryLogRollupInsertRows, len(rollups))]); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (store *Store) insertTierRows(ctx context.Context, transaction interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, table string, rollups []queryLogRollup) error {
	if len(rollups) == 0 {
		return nil
	}
	builder := store.newSQLBuilder()
	values := make([]string, 0, len(rollups))
	for _, rollup := range rollups {
		values = append(values, builder.Values(rollup.dimension, rollup.bucket, rollup.value, rollup.hits))
	}
	if _, err := transaction.ExecContext(ctx, "INSERT INTO "+table+" (dimension, bucket_start, value, hits) VALUES "+strings.Join(values, ", "), builder.Args()...); err != nil {
		return fmt.Errorf("write %s: %w", table, err)
	}
	return nil
}

// pruneRollupTiers drops every coarser bucket that summed a pruned minute, so
// what survives of a bucket cut in two is counted from its remaining minutes.
// raiseTierFloors has already moved each tier's start past them.
func (store *Store) pruneRollupTiers(ctx context.Context, through time.Time) error {
	for _, tier := range rollupTiers {
		builder := store.newSQLBuilder()
		condition := store.dimensionCondition(queryLogRollupDimensions, builder.Bind) + " AND bucket_start <= " + builder.Bind(through)
		if _, err := store.deleteInChunks(ctx, tier.table, condition, builder.Args()...); err != nil {
			return fmt.Errorf("prune %s: %w", tier.table, err)
		}
	}
	return nil
}

// raiseTierFloors moves every tier's floor and coverage start past the
// buckets a prune through the given minute is about to delete. It runs before
// any deleting starts, the minutes included, so neither a read nor a
// compaction pass in between ever relies on a bucket that is half gone.
func (store *Store) raiseTierFloors(ctx context.Context, through time.Time) error {
	for _, tier := range rollupTiers {
		if err := store.moveTierStart(ctx, tier, through.UTC().Truncate(tier.size).Add(tier.size)); err != nil {
			return err
		}
	}
	return nil
}

// moveTierStart raises a tier's floor to first, and its coverage bounds up to
// first where they sit before it.
func (store *Store) moveTierStart(ctx context.Context, tier rollupTier, first time.Time) error {
	return store.withTx(ctx, tier.table+" prune", func(transaction *sql.Tx) error {
		floor, err := store.lockTierFloor(ctx, transaction, tier.floorKey)
		if err != nil {
			return err
		}
		if floor.Before(first) {
			if err := store.setMeta(ctx, transaction, tier.floorKey, metaTime(first)); err != nil {
				return fmt.Errorf("record %s: %w", tier.floorKey, err)
			}
		}
		for _, key := range []string{tier.fromKey, tier.untilKey} {
			raw, found, err := store.getMeta(ctx, transaction, key)
			if err != nil {
				return fmt.Errorf("read %s: %w", key, err)
			}
			if !found {
				continue
			}
			if moment, err := time.Parse(time.RFC3339Nano, raw); err == nil && !moment.Before(first) {
				continue
			}
			if err := store.updateMeta(ctx, transaction, key, first.Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("move %s: %w", key, err)
			}
		}
		return nil
	})
}

func ceilTime(value time.Time, size time.Duration) time.Time {
	truncated := value.Truncate(size)
	if truncated.Equal(value) {
		return truncated
	}
	return truncated.Add(size)
}

func minTime(left, right time.Time) time.Time {
	if left.Before(right) {
		return left
	}
	return right
}
