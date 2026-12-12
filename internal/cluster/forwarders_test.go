package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestForwarderReporterRateLimitsRepeatsAndSwitchesPrimary(t *testing.T) {
	var reporter forwarderReporter
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	first := []ForwarderSummary{{
		Forwarder:   "1.1.1.1:53",
		Status:      "ok",
		Answered:    42,
		Median:      8500 * time.Microsecond,
		P95:         19 * time.Millisecond,
		Samples:     20,
		Timeouts:    1,
		Errors:      2,
		LastError:   "i/o timeout",
		LastErrorAt: base.Add(-10 * time.Second),
	}}
	if left := reporter.record(first, base); left != 0 {
		t.Fatalf("record left out %d entries, want 0", left)
	}

	raw, rev := reporter.pending("primary-1", base)
	if raw == nil || rev != 1 {
		t.Fatalf("first pending = (%s, %d), want payload at rev 1", string(raw), rev)
	}
	var decoded []ForwarderSummary
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal pending payload: %v", err)
	}
	if len(decoded) != 1 || decoded[0].Forwarder != "1.1.1.1:53" || decoded[0].Median != 8500*time.Microsecond || decoded[0].P95 != 19*time.Millisecond {
		t.Fatalf("decoded = %+v, want round-tripped forwarder summary", decoded)
	}
	reporter.delivered("primary-1", rev, base)

	// Unchanged summary is suppressed until forwarderRepeatInterval.
	if raw, _ := reporter.pending("primary-1", base.Add(forwarderRepeatInterval-time.Second)); raw != nil {
		t.Fatalf("expected unchanged summary to wait until repeat interval, got %s", string(raw))
	}
	if raw, gotRev := reporter.pending("primary-1", base.Add(forwarderRepeatInterval)); raw == nil || gotRev != rev {
		t.Fatalf("expected unchanged summary repeat at interval, got (%v, %d)", raw != nil, gotRev)
	}

	// Changed summary is rate-limited to forwarderReportInterval.
	updated := append([]ForwarderSummary(nil), first...)
	updated[0].Answered = 50
	reporter.record(updated, base.Add(2*time.Second))
	if raw, _ := reporter.pending("primary-1", base.Add(forwarderReportInterval-time.Second)); raw != nil {
		t.Fatalf("expected changed summary to be rate-limited within %v", forwarderReportInterval)
	}
	raw, rev2 := reporter.pending("primary-1", base.Add(forwarderReportInterval))
	if raw == nil || rev2 != 2 {
		t.Fatalf("expected changed summary at %v, got (%v, %d)", forwarderReportInterval, raw != nil, rev2)
	}
	reporter.delivered("primary-1", rev2, base.Add(forwarderReportInterval))

	// Switching primaries sends immediately without waiting for the interval.
	if raw, gotRev := reporter.pending("primary-2", base.Add(forwarderReportInterval+time.Second)); raw == nil || gotRev != rev2 {
		t.Fatalf("expected immediate send on new primary, got (%v, %d)", raw != nil, gotRev)
	}

	// Stale gathered snapshot is not sent.
	if raw, _ := reporter.pending("primary-2", base.Add(2*time.Second+forwarderReportFreshness)); raw != nil {
		t.Fatalf("expected stale summary to be omitted, got %s", string(raw))
	}

	// Reset drops state while preserving monotonic revision numbers.
	reporter.reset()
	if raw, _ := reporter.pending("primary-2", base.Add(forwarderReportInterval)); raw != nil {
		t.Fatalf("expected empty pending after reset, got %s", string(raw))
	}
	reporter.record(updated, base.Add(10*time.Second))
	if _, rev3 := reporter.pending("primary-2", base.Add(10*time.Second)); rev3 <= rev2 {
		t.Fatalf("expected revision after reset (%d) > prior (%d)", rev3, rev2)
	}
}

func TestForwarderEncodeCapsSizeAndSanitizes(t *testing.T) {
	longErr := strings.Repeat("é", maximumForwarderErrorLength)
	entries := make([]ForwarderSummary, 0, 500)
	entries = append(entries, ForwarderSummary{Forwarder: "   ", Status: "ok"})
	entries = append(entries, ForwarderSummary{
		Forwarder: " 9.9.9.9:53 ",
		Route:     " corp.internal ",
		Status:    "bogus",
		Median:    -time.Millisecond,
		P95:       -time.Millisecond,
		Samples:   -3,
		LastError: longErr,
	})
	for i := range 450 {
		entries = append(entries, ForwarderSummary{
			Forwarder: fmt.Sprintf("198.51.100.%d:%d", i%250+1, 5300+i),
			Route:     fmt.Sprintf("zone-%03d.example.internal", i),
			Status:    "ok",
			Answered:  uint64(i + 1),
			Median:    5 * time.Millisecond,
			P95:       12 * time.Millisecond,
			Samples:   10,
			LastError: strings.Repeat("x", 100),
		})
	}

	encoded, left := encodeForwarderReport(entries)
	if len(encoded) > maximumForwarderReportBytes {
		t.Fatalf("encoded report size %d exceeds limit %d", len(encoded), maximumForwarderReportBytes)
	}
	if left == 0 {
		t.Fatalf("expected oversized report to drop trailing entries")
	}

	var decoded []ForwarderSummary
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal encoded report: %v", err)
	}
	if len(decoded) == 0 {
		t.Fatalf("expected at least one kept entry")
	}
	got := decoded[0]
	if got.Forwarder != "9.9.9.9:53" || got.Route != "corp.internal" || got.Status != "idle" {
		t.Fatalf("sanitized entry = %+v, want trimmed fields and idle status", got)
	}
	if got.Median != 0 || got.P95 != 0 || got.Samples != 0 {
		t.Fatalf("expected negative metrics clamped to 0, got %+v", got)
	}
	if len(got.LastError) > maximumForwarderErrorLength {
		t.Fatalf("LastError length %d exceeds %d", len(got.LastError), maximumForwarderErrorLength)
	}
}

func TestReportedForwardersByNodeFreshnessEmptyAndLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)
	primary := &Service{
		nodeID: "primary-1",
		manifest: &manifest{
			PrimaryID: "primary-1",
			Nodes: []member{
				{ID: "primary-1", Name: "ns1", Role: RolePrimary},
				{ID: "replica-1", Name: "ns2", Role: RoleReplica},
				{ID: "replica-2", Name: "ns3", Role: RoleReplica},
			},
		},
		reportedForwarders: make(map[string]reportedForwarders),
	}

	raw, err := json.Marshal([]ForwarderSummary{
		{Forwarder: "1.1.1.1:53", Status: "ok", Answered: 12},
		{Forwarder: "   ", Status: "ok"},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	primary.recordReportedForwarders("replica-1", raw, now)
	primary.recordReportedForwarders("replica-2", json.RawMessage(`[]`), now)
	// Malformed payload must not overwrite an existing valid report.
	primary.recordReportedForwarders("replica-1", json.RawMessage(`{not-a-list`), now.Add(time.Second))
	// Oversized payload must not overwrite an existing valid report.
	oversized := json.RawMessage(`[{"forwarder":"` + strings.Repeat("a", maximumForwarderReportBytes) + `","status":"ok"}]`)
	primary.recordReportedForwarders("replica-1", oversized, now.Add(2*time.Second))

	byNode := primary.ReportedForwardersByNode(now.Add(5 * time.Second))
	if len(byNode) != 2 {
		t.Fatalf("ReportedForwardersByNode count = %d, want 2", len(byNode))
	}
	if len(byNode["replica-1"]) != 1 || byNode["replica-1"][0].Forwarder != "1.1.1.1:53" {
		t.Fatalf("replica-1 summaries = %+v, want 1 sanitized entry", byNode["replica-1"])
	}
	if empty, ok := byNode["replica-2"]; !ok || len(empty) != 0 {
		t.Fatalf("replica-2 = (%+v, %v), want present empty slice", empty, ok)
	}

	// Mutating returned slice must not affect stored state.
	byNode["replica-1"][0].Status = "failing"
	if again := primary.ReportedForwardersByNode(now.Add(6 * time.Second)); again["replica-1"][0].Status != "ok" {
		t.Fatalf("caller mutation leaked into stored summary: %+v", again["replica-1"][0])
	}

	// Stale entries expire at forwarderReportFreshness.
	if stale := primary.ReportedForwardersByNode(now.Add(forwarderReportFreshness)); len(stale) != 0 {
		t.Fatalf("expected stale reports excluded, got %+v", stale)
	}

	// Non-primary returns empty map.
	primary.manifest.PrimaryID = "replica-1"
	if nonPrimary := primary.ReportedForwardersByNode(now.Add(time.Second)); len(nonPrimary) != 0 {
		t.Fatalf("non-primary returned %+v, want empty", nonPrimary)
	}
}

func TestGatherLocalForwardersOnceOnlyOnReplica(t *testing.T) {
	now := time.Date(2026, 12, 11, 14, 0, 0, 0, time.UTC)
	replica := &Service{
		nodeID: "replica-1",
		manifest: &manifest{
			PrimaryID: "primary-1",
			Nodes: []member{
				{ID: "primary-1", Name: "ns1", Role: RolePrimary},
				{ID: "replica-1", Name: "ns2", Role: RoleReplica},
			},
		},
		reportedForwarders: make(map[string]reportedForwarders),
	}
	replica.SetLocalForwarders(func(time.Time) []ForwarderSummary {
		return []ForwarderSummary{{Forwarder: "8.8.8.8:53", Status: "ok", Answered: 7}}
	})

	replica.gatherLocalForwardersOnce(context.Background(), now)
	if raw, rev := replica.forwarderReport.pending("primary-1", now); raw == nil || rev != 1 {
		t.Fatalf("replica gather pending = (%v, %d), want payload rev 1", raw != nil, rev)
	}

	// Stepping up to primary resets gathered replica state.
	replica.manifest.PrimaryID = "replica-1"
	replica.gatherLocalForwardersOnce(context.Background(), now.Add(time.Second))
	if raw, _ := replica.forwarderReport.pending("primary-1", now.Add(time.Second)); raw != nil {
		t.Fatalf("expected primary gather to reset replica report, got %s", string(raw))
	}
}
