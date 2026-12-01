package cluster

import "encoding/json"

// AdvanceRestoredManifest moves a restored cluster manifest's generation past
// the manifest it displaces when both belong to the same cluster, term, and
// primary. Replicas ignore manifests from the same term at a lower generation,
// and reusing a published (term, generation) pair would serve different content
// under the same version. Term is never raised, so a primary restored from an
// earlier term is still fenced by a newer primary.
func AdvanceRestoredManifest(restored, displaced []byte) []byte {
	if len(restored) == 0 || len(displaced) == 0 {
		return restored
	}
	var current, incoming manifest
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
