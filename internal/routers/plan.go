package routers

import "github.com/drudge/sable/internal/jobstatus"

// Status is the synchronizer state the console renders. It lives here rather
// than beside the reconciler so the web layer can read it without depending on
// the application wiring.
type Status struct {
	jobstatus.Attempts
	Enabled bool
	// Replica marks a node that leaves synchronization to the cluster's
	// writable node and receives its records through replication.
	Replica bool
	Hosts   int
	// HostsByNetwork counts the hosts the router reported on each mapped
	// network, keyed by network ID, so the console can show a per-network total
	// without reading the router on every page load.
	HostsByNetwork map[string]int
	ZonesCreated   int
	Added          int
	Updated        int
	Removed        int
	// Skipped is the last successful run's explanation for each host or
	// network that produced no record, so the console can show it after setup
	// as well as in the wizard's preview.
	Skipped []string
	// MissingNetworks lists the mapped network IDs the router did not
	// report on the last successful run, so the mapping table can say so
	// instead of calling them Active.
	MissingNetworks []string
}

// Plan is the difference one synchronization would make. The setup wizard
// renders it as a preview and the reconciler applies it, so the review screen
// and the result cannot drift apart.
type Plan struct {
	CreatedZones []string
	Added        []PlanRecord
	Updated      []PlanRecord
	Removed      []PlanRecord
	// Publishing is the complete record set the mapping produces, whether or not
	// it differs from what is already there. Without it a review of an
	// already-synchronized setup would show nothing at all.
	Publishing []PlanRecord
	// Skipped explains every host or network that produced no record, so an
	// operator can tell "nothing to do" apart from "something went wrong".
	Skipped []string
	Hosts   int
	// HostsByNetwork counts the hosts on each network the router reported,
	// keyed by network ID.
	HostsByNetwork map[string]int
	// MissingNetworks lists the IDs of active mappings whose network the
	// controller no longer reports.
	MissingNetworks []string
}

// PlanRecord is one record a plan would add, change, or remove.
type PlanRecord struct {
	Zone  string
	Name  string
	Type  string
	Value string
}

// Empty reports whether applying the plan would change anything.
func (plan Plan) Empty() bool {
	return len(plan.CreatedZones) == 0 && len(plan.Added) == 0 && len(plan.Updated) == 0 && len(plan.Removed) == 0
}

// Changes totals the record mutations in the plan.
func (plan Plan) Changes() int {
	return len(plan.Added) + len(plan.Updated) + len(plan.Removed)
}
