package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// forwarderProtocolVersion is what a primary advertises when it takes a
	// replica's forwarder summary in the heartbeat. A replica sends none to a
	// primary that does not advertise it, since an older primary refuses a
	// heartbeat with a field it does not know.
	forwarderProtocolVersion = 1
	// forwarderReportInterval bounds how often a replica gathers and sends
	// changed forwarder stats so heartbeats stay compact even under steady load.
	forwarderReportInterval = 5 * time.Second
	// forwarderRepeatInterval is how often a replica repeats an unchanged
	// forwarder summary so the primary keeps knowing the replica is reporting.
	forwarderRepeatInterval = 15 * time.Second
	// forwarderReportFreshness is how long a summary is trusted on the primary
	// from arrival and on the replica from gathering.
	forwarderReportFreshness = 30 * time.Second
	// maximumForwarderReportBytes keeps a forwarder summary well inside what
	// the primary accepts for a whole heartbeat.
	maximumForwarderReportBytes = 32 << 10
	// maximumForwarderErrorLength keeps one verbose upstream error from
	// crowding other forwarders out of a heartbeat summary.
	maximumForwarderErrorLength = 240
)

// ForwarderSummary is a compact per-forwarder snapshot a replica sends to the
// primary in its heartbeat, carrying the status, answer counts, latency
// percentiles, and failures shown in the cluster node drawer.
type ForwarderSummary struct {
	Forwarder   string        `json:"forwarder"`
	Route       string        `json:"route,omitempty"`
	Status      string        `json:"status"`
	Answered    uint64        `json:"answered,omitempty"`
	Median      time.Duration `json:"median_ns,omitempty"`
	P95         time.Duration `json:"p95_ns,omitempty"`
	Samples     int           `json:"samples,omitempty"`
	Timeouts    uint64        `json:"timeouts,omitempty"`
	Errors      uint64        `json:"errors,omitempty"`
	LastError   string        `json:"last_error,omitempty"`
	LastErrorAt time.Time     `json:"last_error_at,omitzero"`
}

// LocalForwarders reads this node's compact per-forwarder stats for the
// cluster heartbeat. It is handed in so this package does not import dnsserver.
type LocalForwarders func(time.Time) []ForwarderSummary

// reportedForwarders is a replica's latest forwarder summary as the primary
// keeps it.
type reportedForwarders struct {
	list     []ForwarderSummary
	received time.Time
}

// forwarderReporter holds what a replica last gathered about its forwarders
// and what it last delivered to the primary.
type forwarderReporter struct {
	mu           sync.Mutex
	encoded      json.RawMessage
	gatheredAt   time.Time
	revision     uint64
	sentTo       string
	sentAt       time.Time
	sentRevision uint64
}

// SetLocalForwarders has this node, whenever it is a replica, gather its
// forwarder stats and hand them to the primary in its heartbeat.
func (service *Service) SetLocalForwarders(local LocalForwarders) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.localForwarders = local
}

// ReportedForwardersByNode returns the forwarder summaries each replica last
// reported, keyed by replica node ID. A replica that reported an empty list is
// present with an empty slice; one that has not reported or whose report went
// stale is absent. A node that does not lead returns an empty map.
func (service *Service) ReportedForwardersByNode(now time.Time) map[string][]ForwarderSummary {
	service.mu.RLock()
	defer service.mu.RUnlock()
	found := make(map[string][]ForwarderSummary)
	if service.manifest == nil || service.manifest.PrimaryID != service.nodeID {
		return found
	}
	for _, node := range service.manifest.Nodes {
		report, reported := service.reportedForwarders[node.ID]
		if node.ID == service.nodeID || !reported || now.Sub(report.received) >= forwarderReportFreshness {
			continue
		}
		if len(report.list) == 0 {
			found[node.ID] = []ForwarderSummary{}
			continue
		}
		found[node.ID] = slices.Clone(report.list)
	}
	return found
}

// recordReportedForwarders keeps what a replica said about its forwarders. It
// is called with service.mu held. Unknown fields are ignored leniently so newer
// replicas still talk to an older primary; malformed JSON leaves any earlier
// report in place until it goes stale.
func (service *Service) recordReportedForwarders(nodeID string, encoded json.RawMessage, now time.Time) {
	if len(encoded) > maximumForwarderReportBytes {
		if service.logger != nil {
			service.logger.Warn("ignore oversized cluster member forwarder stats", "node_id", nodeID, "bytes", len(encoded))
		}
		return
	}
	var list []ForwarderSummary
	if err := json.Unmarshal(encoded, &list); err != nil {
		if service.logger != nil {
			service.logger.Warn("read cluster member forwarder stats", "node_id", nodeID, "error", err)
		}
		return
	}
	kept := make([]ForwarderSummary, 0, len(list))
	for _, entry := range list {
		if cleaned, ok := sanitizeForwarderSummary(entry); ok {
			kept = append(kept, cleaned)
		}
	}
	service.reportedForwarders[nodeID] = reportedForwarders{list: kept, received: now}
}

// gatherLocalForwarders samples this node's forwarder stats every few seconds
// while it is a replica, apart from the heartbeat loop.
func (service *Service) gatherLocalForwarders(ctx context.Context) {
	ticker := time.NewTicker(forwarderReportInterval)
	defer ticker.Stop()
	for {
		service.gatherLocalForwardersOnce(ctx, service.clock())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (service *Service) gatherLocalForwardersOnce(ctx context.Context, now time.Time) {
	service.mu.RLock()
	local := service.localForwarders
	replica := service.manifest != nil && service.manifest.PrimaryID != service.nodeID
	service.mu.RUnlock()
	if local == nil || !replica {
		// A node that leads reads its own forwarders directly. Dropping what it
		// gathered as a replica prevents stale numbers after stepping down.
		service.forwarderReport.reset()
		return
	}
	if ctx.Err() != nil {
		return
	}
	found := local(now)
	if left := service.forwarderReport.record(found, now); left > 0 && service.logger != nil {
		service.logger.Warn("cluster forwarder report is too large to carry whole", "left_out", left)
	}
}

// record encodes a newly gathered forwarder summary and bumps the revision
// when its wire bytes change, returning how many entries were left out to stay
// within maximumForwarderReportBytes.
func (reporter *forwarderReporter) record(found []ForwarderSummary, now time.Time) int {
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	encoded, left := encodeForwarderReport(found)
	reporter.gatheredAt = now
	if reporter.encoded != nil && bytes.Equal(encoded, reporter.encoded) {
		return 0
	}
	reporter.encoded = encoded
	reporter.revision++
	return left
}

// pending returns the forwarder summary for the next heartbeat when due: the
// primary changed, the summary changed and at least forwarderReportInterval has
// passed since the last send, or forwarderRepeatInterval has passed since the
// primary last heard an unchanged summary.
func (reporter *forwarderReporter) pending(primaryID string, now time.Time) (json.RawMessage, uint64) {
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	if reporter.encoded == nil || now.Sub(reporter.gatheredAt) >= forwarderReportFreshness {
		return nil, 0
	}
	if reporter.sentTo != primaryID {
		return slices.Clone(reporter.encoded), reporter.revision
	}
	if reporter.sentRevision != reporter.revision {
		if !reporter.sentAt.IsZero() && now.Sub(reporter.sentAt) < forwarderReportInterval {
			return nil, 0
		}
		return slices.Clone(reporter.encoded), reporter.revision
	}
	if now.Sub(reporter.sentAt) < forwarderRepeatInterval {
		return nil, 0
	}
	return slices.Clone(reporter.encoded), reporter.revision
}

// delivered notes that a primary accepted a heartbeat carrying a summary.
func (reporter *forwarderReporter) delivered(primaryID string, revision uint64, at time.Time) {
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	reporter.sentTo, reporter.sentRevision, reporter.sentAt = primaryID, revision, at
}

// reset forgets what was gathered and sent. The revision keeps counting so a
// later summary never looks like one already delivered.
func (reporter *forwarderReporter) reset() {
	reporter.mu.Lock()
	defer reporter.mu.Unlock()
	reporter.encoded, reporter.gatheredAt = nil, time.Time{}
	reporter.sentTo, reporter.sentAt = "", time.Time{}
}

// encodeForwarderReport encodes as many sanitized summaries as fit in
// maximumForwarderReportBytes, preserving caller order.
func encodeForwarderReport(found []ForwarderSummary) (json.RawMessage, int) {
	kept := make([]ForwarderSummary, 0, len(found))
	size, left := len("[]"), 0
	for _, entry := range found {
		cleaned, ok := sanitizeForwarderSummary(entry)
		if !ok {
			continue
		}
		encoded, err := json.Marshal(cleaned)
		if err != nil || size+len(encoded)+len(",") > maximumForwarderReportBytes {
			left++
			continue
		}
		size += len(encoded) + len(",")
		kept = append(kept, cleaned)
	}
	encoded, err := json.Marshal(kept)
	if err != nil {
		return json.RawMessage("[]"), len(found)
	}
	return encoded, left
}

func sanitizeForwarderSummary(entry ForwarderSummary) (ForwarderSummary, bool) {
	entry.Forwarder = strings.TrimSpace(entry.Forwarder)
	if entry.Forwarder == "" {
		return ForwarderSummary{}, false
	}
	entry.Route = strings.TrimSpace(entry.Route)
	switch strings.TrimSpace(entry.Status) {
	case "ok", "idle", "cooling", "failing":
		entry.Status = strings.TrimSpace(entry.Status)
	default:
		entry.Status = "idle"
	}
	if entry.Median < 0 {
		entry.Median = 0
	}
	if entry.P95 < 0 {
		entry.P95 = 0
	}
	if entry.Samples < 0 {
		entry.Samples = 0
	}
	entry.LastError = truncateUTF8(strings.TrimSpace(entry.LastError), maximumForwarderErrorLength)
	if entry.LastError == "" {
		entry.LastErrorAt = time.Time{}
	}
	return entry, true
}

func truncateUTF8(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}
