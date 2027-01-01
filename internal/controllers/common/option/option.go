package option

import (
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/controller"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"k8s.io/client-go/util/workqueue"

	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/audit"
)

// ControllerOptions extends the provider-runtime controller options with
// the per-reconcile timeout.
type ControllerOptions struct {
	controller.Options

	// Timeout for each reconcile.
	Timeout time.Duration

	// MinErrorRetryInterval and MaxErrorRetryInterval bound the pause after a pass that failed.
	MinErrorRetryInterval time.Duration
	MaxErrorRetryInterval time.Duration
}

// GlobalLimit starts at most perSecond passes a second over all objects, with bursts of ten times that; what is more
// waits its turn. It never grows with how often one object was reconciled.
func GlobalLimit(perSecond int) workqueue.RateLimiter {
	return ratelimiter.NewGlobal(perSecond)
}

// SetupOptions are passed to every controller Setup function.
type SetupOptions struct {
	Controller ControllerOptions

	// Audit is the canonical OTLP audit-event emitter. It is the
	// system of record for every campaign transition. A nil Emitter is a
	// safe no-op (OTel disabled), so the off-path is unaffected.
	Audit *audit.Emitter

	// Excluded counts the writes the excluded-writes predicate keeps out of the
	// trail. A nil counter counts nothing.
	Excluded *auditing.Excluded

	// Courier sends the stored audit records and says whether they were accepted. nil: audit records are off.
	Courier *auditing.Courier

	// Lost counts the audit records that are not sent again.
	Lost *auditing.Lost

	// Unstored counts the steps that could not be stored before the change they are about.
	Unstored *auditing.Unstored

	// RebindableClusterRoles: names of the ClusterRoles the controller holds
	// RBAC `bind` on (chart values rbac.rebindableClusterRoles). Removing one
	// subject from a binding that keeps other subjects is an update of the
	// binding, which the apiserver allows only if the controller may bind the
	// referenced role; for any other role the revocation is reported as a
	// manual action instead of being attempted.
	RebindableClusterRoles []string

	// RebindableRoles: namespaced Roles the controller holds `bind` on, as
	// "<namespace>/<name>" (chart values rbac.rebindableRoles).
	RebindableRoles []string

	// ConfirmAfter: how long after the last revocation the revoked grants are looked at a second time, before the report.
	ConfirmAfter time.Duration

	// LaterLookPeriod: how long after its close a campaign's revoked grants are looked at, every hour. 0: never.
	LaterLookPeriod time.Duration

	// ManagedByDetailKeys: labels and annotations of a binding that say what in the managing tool made it.
	ManagedByDetailKeys []string
}
