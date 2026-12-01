package app

import (
	"context"

	"github.com/drudge/sable/internal/zone"
)

// recoverySerialGap is how far a recovery promotion moves every SOA serial
// Sable issues. The failed primary may have handed out serials for changes no
// replica received, about a second of changes. Jumping past them keeps
// secondaries from seeing a serial reused for different content, and keeps
// the former primary's serial from going backward when it steps down.
const recoverySerialGap = 100

// PrepareRecovery advances the serial of every zone whose serial Sable owns
// before this replica takes over for an unavailable primary, and signs the
// zones with the replicated keys so each new serial carries its signature.
// A signed zone whose keys have not arrived yet keeps its existing SOA so its
// replicated RRSIG(SOA) stays valid rather than turning bogus.
func (replicator *clusterStateReplicator) PrepareRecovery(ctx context.Context) error {
	return replicator.zones.UpdateZones(withRecoverySigning(ctx), func(candidate *[]zone.Zone) error {
		for index := range *candidate {
			current := (*candidate)[index]
			if !zone.OwnsSerial(current) {
				continue
			}
			if current.DNSSEC && hasManagedDNSSECRecords(current.Records) && !replicator.hasDNSSECKeyState(ctx, current) {
				continue
			}
			zone.AdvanceSerialBy(&(*candidate)[index], recoverySerialGap)
		}
		return nil
	})
}

func (replicator *clusterStateReplicator) hasDNSSECKeyState(ctx context.Context, current zone.Zone) bool {
	if replicator.dnssecKeys == nil {
		return false
	}
	_, err := replicator.dnssecKeys.Get(ctx, dnssecStateSecretName(current.Name, current.DNSSECAlgorithm))
	return err == nil
}
