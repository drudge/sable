package app

import (
	"time"

	"github.com/drudge/sable/internal/cluster"
	"github.com/drudge/sable/internal/dnsserver"
)

// forwarderStatsSource is the part of the DNS handler that reports forwarder
// stats, so the cluster wiring depends on a read-only view rather than the
// whole handler.
type forwarderStatsSource interface {
	ForwarderStats() []dnsserver.ForwarderStats
}

var _ forwarderStatsSource = (*dnsserver.Handler)(nil)

// localClusterForwarders turns this node's live forwarder stats into the
// compact summaries the cluster heartbeat carries to the primary. A nil
// source yields nil, so a node without stats never reports.
func localClusterForwarders(source forwarderStatsSource) cluster.LocalForwarders {
	if source == nil {
		return nil
	}
	return func(now time.Time) []cluster.ForwarderSummary {
		stats := source.ForwarderStats()
		summaries := make([]cluster.ForwarderSummary, 0, len(stats))
		for _, entry := range stats {
			summaries = append(summaries, forwarderSummary(entry, now))
		}
		return summaries
	}
}

// forwarderSummary converts one forwarder's stats into the cluster's compact
// form, using the same status mapping the web UI shows. Latency fields only
// make sense once answers have been timed, so they stay zero without samples.
func forwarderSummary(stats dnsserver.ForwarderStats, now time.Time) cluster.ForwarderSummary {
	status := "ok"
	switch {
	case stats.Attempts == 0:
		status = "idle"
	case !stats.CoolingUntil.IsZero() && stats.CoolingUntil.After(now):
		status = "cooling"
	case stats.Answers == 0:
		status = "failing"
	}
	summary := cluster.ForwarderSummary{
		Forwarder:   stats.Forwarder,
		Route:       stats.Route,
		Status:      status,
		Answered:    stats.Answers,
		Timeouts:    stats.Timeouts,
		Errors:      stats.Errors,
		LastError:   stats.LastError,
		LastErrorAt: stats.LastErrorAt,
	}
	if stats.Samples > 0 {
		summary.Median, summary.P95, summary.Samples = stats.Median, stats.P95, stats.Samples
	}
	return summary
}
