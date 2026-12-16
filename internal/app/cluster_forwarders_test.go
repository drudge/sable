package app

import (
	"testing"
	"time"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/dnsserver"
)

type stubForwarderStatsSource struct {
	stats []dnsserver.ForwarderStats
}

func (source stubForwarderStatsSource) ForwarderStats() []dnsserver.ForwarderStats {
	return source.stats
}

func TestLocalClusterForwarders(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	t.Run("nil source returns nil", func(t *testing.T) {
		t.Parallel()
		if got := localClusterForwarders(nil); got != nil {
			t.Fatalf("expected nil, got %#v", got)
		}
	})

	t.Run("empty stats returns non-nil empty slice", func(t *testing.T) {
		t.Parallel()
		gather := localClusterForwarders(stubForwarderStatsSource{})
		got := gather(now)
		if got == nil {
			t.Fatal("expected a non-nil slice")
		}
		if len(got) != 0 {
			t.Fatalf("expected an empty slice, got %d entries", len(got))
		}
	})

	t.Run("preserves forwarder order", func(t *testing.T) {
		t.Parallel()
		source := stubForwarderStatsSource{stats: []dnsserver.ForwarderStats{
			{Forwarder: "ns1.example.net."},
			{Forwarder: "ns2.example.net.", Route: "corp.example."},
			{Forwarder: "ns3.example.net.", Route: "home.example."},
		}}
		got := localClusterForwarders(source)(now)
		if len(got) != 3 {
			t.Fatalf("expected 3 summaries, got %d", len(got))
		}
		want := []cluster.ForwarderSummary{
			{Forwarder: "ns1.example.net."},
			{Forwarder: "ns2.example.net.", Route: "corp.example."},
			{Forwarder: "ns3.example.net.", Route: "home.example."},
		}
		for i, summary := range got {
			if summary.Forwarder != want[i].Forwarder || summary.Route != want[i].Route {
				t.Fatalf("entry %d = %+v, want forwarder %q route %q", i, summary, want[i].Forwarder, want[i].Route)
			}
		}
	})
}

func TestForwarderSummaryStatusesAndFields(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	past := now.Add(-time.Hour)

	tests := []struct {
		name   string
		stats  dnsserver.ForwarderStats
		status string
	}{
		{"idle before first attempt", dnsserver.ForwarderStats{Forwarder: "a."}, "idle"},
		{"idle even while cooling", dnsserver.ForwarderStats{Forwarder: "a.", CoolingUntil: later}, "idle"},
		{"cooling after failing", dnsserver.ForwarderStats{Forwarder: "a.", Attempts: 2, CoolingUntil: later}, "cooling"},
		{"ok when answered", dnsserver.ForwarderStats{Forwarder: "a.", Attempts: 3, Answers: 2}, "ok"},
		{"ok when cooling expired", dnsserver.ForwarderStats{Forwarder: "a.", Attempts: 3, Answers: 2, CoolingUntil: past}, "ok"},
		{"failing without answers", dnsserver.ForwarderStats{Forwarder: "a.", Attempts: 4, Timeouts: 4}, "failing"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := forwarderSummary(test.stats, now).Status; got != test.status {
				t.Fatalf("status = %q, want %q", got, test.status)
			}
		})
	}

	t.Run("latency fields copy when samples exist", func(t *testing.T) {
		t.Parallel()
		stats := dnsserver.ForwarderStats{
			Forwarder: "ns1.example.net.", Route: "corp.example.",
			Attempts: 5, Answers: 3, Timeouts: 1, Errors: 1,
			Median: 12 * time.Millisecond, P95: 40 * time.Millisecond, Samples: 3,
			LastError: "connection refused", LastErrorAt: past,
		}
		got := forwarderSummary(stats, now)
		if got.Forwarder != stats.Forwarder || got.Route != stats.Route {
			t.Fatalf("forwarder/route = %q/%q, want %q/%q", got.Forwarder, got.Route, stats.Forwarder, stats.Route)
		}
		if got.Answered != stats.Answers || got.Timeouts != stats.Timeouts || got.Errors != stats.Errors {
			t.Fatalf("counters = answered %d timeouts %d errors %d, want %d/%d/%d", got.Answered, got.Timeouts, got.Errors, stats.Answers, stats.Timeouts, stats.Errors)
		}
		if got.Median != stats.Median || got.P95 != stats.P95 || got.Samples != stats.Samples {
			t.Fatalf("latency = median %v p95 %v samples %d, want %v/%v/%d", got.Median, got.P95, got.Samples, stats.Median, stats.P95, stats.Samples)
		}
		if got.LastError != stats.LastError || !got.LastErrorAt.Equal(stats.LastErrorAt) {
			t.Fatalf("last error = %q at %v, want %q at %v", got.LastError, got.LastErrorAt, stats.LastError, stats.LastErrorAt)
		}
	})

	t.Run("latency fields zero without samples", func(t *testing.T) {
		t.Parallel()
		stats := dnsserver.ForwarderStats{
			Forwarder: "ns1.example.net.", Attempts: 1, Answers: 1,
			Median: 99 * time.Second, P95: 99 * time.Second, Samples: 0,
		}
		got := forwarderSummary(stats, now)
		if got.Median != 0 || got.P95 != 0 || got.Samples != 0 {
			t.Fatalf("latency = median %v p95 %v samples %d, want all zero", got.Median, got.P95, got.Samples)
		}
	})
}
