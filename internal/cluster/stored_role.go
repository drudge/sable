package cluster

import (
	"os"
	"path/filepath"
	"strings"
)

// StoredReplica reports whether the manifest in dataDirectory names this node
// a replica. It reads the files Open would and changes nothing, so the process
// can tell, before the cluster service is up, that jobs only the primary runs
// (generating DNSSEC keys, for one) must wait. A missing or unreadable
// manifest is no replica: Open reports any problem with it.
func StoredReplica(dataDirectory string) bool {
	contents, err := os.ReadFile(filepath.Join(dataDirectory, identityFileName))
	if err != nil {
		return false
	}
	nodeID := strings.TrimSpace(string(contents))
	loaded, err := loadManifest(filepath.Join(dataDirectory, manifestFileName))
	if err != nil || loaded == nil {
		return false
	}
	for _, node := range loaded.Nodes {
		if node.ID == nodeID {
			return node.Role == RoleReplica
		}
	}
	return false
}
