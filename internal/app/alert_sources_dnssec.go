package app

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/drudge/sable/internal/alerts"
	"github.com/drudge/sable/internal/config"
	zonemodel "github.com/drudge/sable/internal/zone"
)

// dnssecReplicaWarning is how close a replica's copy of a zone's signatures
// may get to expiring before it warns. The primary re-signs two days out and
// the new records replicate within minutes, so a replica that sees less than
// this has not heard from a working primary for half a day.
const dnssecReplicaWarning = dnssecResignBefore - 12*time.Hour

// dnssecReplicaAlertSource runs on replicas. They never sign: they serve the
// signatures the primary replicates. If the primary stops replicating, those
// run out, and validating resolvers then refuse every answer from the zone.
// The fix is to bring the primary back or promote a replica, which signs with
// the keys it already holds.
type dnssecReplicaAlertSource struct {
	node  func() alertNode
	zones func() []zonemodel.Zone
}

func (source dnssecReplicaAlertSource) Alerts(_ context.Context, now time.Time) ([]alerts.Alert, error) {
	var news []alerts.Alert
	for _, zone := range source.zones() {
		if !zone.DNSSEC || zone.Type != "primary" || zone.Disabled {
			continue
		}
		expires, signed := earliestSignatureExpiry(zone)
		if !signed || expires.Sub(now) >= dnssecReplicaWarning {
			continue
		}
		node := source.node()
		headline := zone.Name + " signatures expire " + alertIn(expires, now)
		summary := fmt.Sprintf("%s serves %s with the signatures the primary last replicated, and they expire %s. "+
			"Replicas never sign, so bring the primary back or promote a replica before then; validating resolvers refuse the zone once they lapse.",
			node.Name, zone.Name, alertIn(expires, now))
		reasons := []string{"Expires " + alertIn(expires, now)}
		id := "cluster.dnssec-expiring:" + node.key() + ":" + zone.Name
		if !now.Before(expires) {
			// Its own ID: destinations get each alert once, so the
			// escalation would never go out under the warning's.
			id = "cluster.dnssec-expired:" + node.key() + ":" + zone.Name
			headline = zone.Name + " signatures expired"
			summary = fmt.Sprintf("The signatures %s serves for %s expired %s, so validating resolvers refuse the zone. "+
				"Bring the primary back or promote a replica, which re-signs it.", node.Name, zone.Name, alertAgo(expires, now))
			reasons = []string{"Expired " + alertAgo(expires, now)}
		}
		news = append(news, alerts.Alert{
			ID:    id,
			Group: config.AlertGroupCluster, Kind: "cluster.dnssec-expiring", Problem: true, Tone: alerts.ToneAttention,
			Title: "DNSSEC signatures expiring", Subject: zone.Name, Headline: headline, Summary: summary, Reasons: reasons,
			Path: clusterPath, PathLabel: clusterPathLabel, ObservedAt: now,
		})
	}
	return news, nil
}

// earliestSignatureExpiry finds when the first of a zone's managed signatures
// runs out.
func earliestSignatureExpiry(zone zonemodel.Zone) (time.Time, bool) {
	var expirations []time.Time
	for _, record := range zone.Records {
		if record.Comments != dnssecGeneratedComment || record.Type != "RRSIG" {
			continue
		}
		rr, err := configuredRecordRR(zone, record)
		if err != nil {
			continue
		}
		if signature, ok := rr.(*dns.RRSIG); ok {
			expirations = append(expirations, time.Unix(int64(signature.Expiration), 0))
		}
	}
	if len(expirations) == 0 {
		return time.Time{}, false
	}
	return slices.MinFunc(expirations, func(left, right time.Time) int { return left.Compare(right) }), true
}
