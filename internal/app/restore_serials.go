package app

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/drudge/sable/internal/zone"
)

// advanceRestoredSerials moves the serial of every restored zone Sable
// issues past the serial of the zone it displaces. A restore brings back
// content, not history: secondaries only transfer a zone whose serial has
// gone up (RFC 1034 §4.3.5), and serving the backup's older serial would
// leave them on the displaced content and reuse serials already served for
// it. Zones the node did not hold keep the backup's serial.
func advanceRestoredSerials(restored, displaced []zone.Zone, now time.Time) {
	served := make(map[string]uint32, len(displaced))
	for _, current := range displaced {
		if serial, ok := zone.Serial(current); ok {
			served[strings.ToLower(current.Name)] = serial
		}
	}
	for index := range restored {
		floor, ok := served[strings.ToLower(restored[index].Name)]
		if ok && zone.OwnsSerial(restored[index]) {
			zone.AdvanceSerialPast(&restored[index], floor, now)
		}
	}
}

type clusterManifestFloor struct {
	ClusterID   string `json:"cluster_id"`
	PrimaryID   string `json:"primary_id"`
	Term        uint64 `json:"term"`
	Generation  uint64 `json:"generation"`
	StateDigest string `json:"state_digest"`
}

// advanceRestoredClusterManifest moves a restored cluster manifest's generation
// past the manifest it displaces when both belong to the same cluster, term,
// and primary. Replicas ignore manifests from the same term at a lower
// generation, and reusing a published (term, generation) pair would serve
// different content under the same version. Term is never raised, so a primary
// restored from an earlier term is still fenced by a newer primary.
func advanceRestoredClusterManifest(restored, displaced []byte) []byte {
	if len(restored) == 0 || len(displaced) == 0 {
		return restored
	}
	var current, incoming clusterManifestFloor
	if err := json.Unmarshal(displaced, &current); err != nil {
		return restored
	}
	if err := json.Unmarshal(restored, &incoming); err != nil {
		return restored
	}
	if current.ClusterID == "" || current.PrimaryID == "" || current.Generation == 0 || incoming.Generation == 0 {
		return restored
	}
	if current.ClusterID != incoming.ClusterID || current.Term != incoming.Term || current.PrimaryID != incoming.PrimaryID {
		return restored
	}
	if incoming.Generation > current.Generation {
		return restored
	}
	if incoming.Generation == current.Generation && incoming.StateDigest == current.StateDigest {
		return restored
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(restored, &raw); err != nil {
		return restored
	}
	nextGeneration, err := json.Marshal(current.Generation + 1)
	if err != nil {
		return restored
	}
	raw["generation"] = nextGeneration
	encoded, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return restored
	}
	return append(encoded, '\n')
}
