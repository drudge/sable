package store

import (
	"context"
	"os"
	"sync"
	"testing"
)

// Nodes sharing one PostgreSQL database each add their own query counts to
// the lifetime totals.
func TestQueryStatsTotalsAddUpOnPostgres(t *testing.T) {
	dsn := os.Getenv("SABLE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SABLE_TEST_POSTGRES_DSN is not set")
	}
	ctx := context.Background()
	shared := postgresTestSchema(t, dsn)
	for range 2 {
		node, err := Open(ctx, "postgres", shared)
		if err != nil {
			t.Fatal(err)
		}
		if err := node.RecordQueryStats(ctx, nil, QueryStatsTotals{Queries: 10, Blocked: 3}); err != nil {
			t.Fatal(err)
		}
		node.Close()
	}
	reader := openPostgresStoreAt(t, shared)
	totals, err := reader.QueryStatsTotals(ctx)
	if err != nil || totals.Queries != 20 || totals.Blocked != 6 {
		t.Fatalf("totals = %+v, %v; want both nodes' counts", totals, err)
	}
}

// After an upgrade every node sharing the database finds the built-in roles
// out of date and starts at once. They reseed them one at a time: every start
// succeeds and no grant is doubled.
func TestNodesStartingTogetherSyncBuiltInRolesOnce(t *testing.T) {
	dsn := os.Getenv("SABLE_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SABLE_TEST_POSTGRES_DSN is not set")
	}
	ctx := context.Background()
	shared := postgresTestSchema(t, dsn)
	first := openPostgresStoreAt(t, shared)
	if _, err := first.database.ExecContext(ctx, "DELETE FROM sable_metadata WHERE key = $1", builtInRolesKey); err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			node, err := Open(ctx, "postgres", shared)
			if err != nil {
				errs <- err
				return
			}
			node.Close()
		}()
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("start failed: %v", err)
	}
	var doubled int
	if err := first.database.QueryRowContext(ctx, `
SELECT COUNT(*) FROM (
  SELECT role_id FROM sable_role_grants
  GROUP BY role_id, permission, surface, resource_type, resource_id HAVING COUNT(*) > 1
) AS duplicates`).Scan(&doubled); err != nil {
		t.Fatal(err)
	}
	if doubled != 0 {
		t.Fatalf("%d grants were seeded more than once", doubled)
	}
}

func openPostgresStoreAt(t *testing.T, dsn string) *Store {
	t.Helper()
	opened, err := Open(context.Background(), "postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { opened.Close() })
	return opened
}
