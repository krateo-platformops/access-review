package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/otel"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"

	"github.com/go-logr/logr"
	"github.com/krateo-platformops/plumbing/env"
	"github.com/krateo-platformops/plumbing/ptr"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/krateo-platformops/access-review/apis"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/controllers"
	"github.com/krateo-platformops/access-review/internal/controllers/common/option"
	otellogging "github.com/krateo-platformops/access-review/internal/logging"
	"github.com/krateo-platformops/access-review/internal/tracing"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/controller"
)

const (
	providerName = "Access Review"
	envVarPrefix = "ACCESS_REVIEW"
)

// build is the version: --version prints it, and it is the service.version of
// every audit record and span. The Dockerfile sets it from its VERSION argument
// (-ldflags "-X main.build=..."); "dev" is a build without one.
var build = "dev"

// The time the controller has to stop, inside the pod's grace period (the chart's terminationGracePeriodSeconds): first
// the manager waits for what is running, then the OTel pipelines send what they still hold.
const (
	managerStopLimit = 15 * time.Second
	flushLimit       = 10 * time.Second
)

// main holds the only os.Exit of the program: it would skip the deferred calls of any function that made it.
func main() { os.Exit(run()) }

// run is the whole program; its result is the exit code. Every way out is a return, so what is waiting in the OTel
// pipelines is sent before the program ends, also when the manager ends with an error (a lost lease, for one).
func run() int {
	version := flag.Bool("version", false, "Print the version and exit.")
	debug := flag.Bool("debug", env.Bool(fmt.Sprintf("%s_DEBUG", envVarPrefix), false), "Run with debug logging.")
	syncPeriod := flag.Duration("sync", env.Duration(fmt.Sprintf("%s_SYNC_PERIOD", envVarPrefix), time.Hour), "Controller manager sync period such as 300ms, 1.5h, or 2h45m")
	pollInterval := flag.Duration("poll", env.Duration(fmt.Sprintf("%s_POLL_INTERVAL", envVarPrefix), 2*time.Minute), "Poll interval controls how often an individual campaign is checked: reviewer decisions are applied and deadlines evaluated within this interval.")
	maxReconcileRate := flag.Int("max-reconcile-rate", env.Int(fmt.Sprintf("%s_MAX_RECONCILE_RATE", envVarPrefix), 5), "The number of campaigns reconciled at the same time, and the number of passes started per second over all campaigns, with bursts of ten times that. When more are due at once, they wait their turn.")
	leaderElection := flag.Bool("leader-election", env.Bool(fmt.Sprintf("%s_LEADER_ELECTION", envVarPrefix), false), "Use leader election for the controller manager.")
	maxErrorRetryInterval := flag.Duration("max-error-retry-interval", env.Duration(fmt.Sprintf("%s_MAX_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Minute), "The maximum interval between retries when an error occurs. This should be less than the half of the poll interval.")
	minErrorRetryInterval := flag.Duration("min-error-retry-interval", env.Duration(fmt.Sprintf("%s_MIN_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Second), "The minimum interval between retries when an error occurs. This should be less than max-error-retry-interval.")
	rebindableClusterRoles := flag.String("rebindable-cluster-roles", env.String(fmt.Sprintf("%s_REBINDABLE_CLUSTER_ROLES", envVarPrefix), ""), "Comma-separated ClusterRoles the controller may bind (it must hold RBAC bind on them): a revocation that keeps other subjects in a binding referencing any other role is reported as a manual action.")
	rebindableRoles := flag.String("rebindable-roles", env.String(fmt.Sprintf("%s_REBINDABLE_ROLES", envVarPrefix), ""), "Comma-separated namespaced Roles the controller may bind, as <namespace>/<name>.")
	confirmAfter := flag.Duration("confirm-after", env.Duration(fmt.Sprintf("%s_CONFIRM_AFTER", envVarPrefix), 5*time.Minute), "How long after the last revocation the revoked grants are looked at a second time, before the report is written.")
	laterLookPeriod := flag.Duration("later-look-period", env.Duration(fmt.Sprintf("%s_LATER_LOOK_PERIOD", envVarPrefix), 30*24*time.Hour), "How long after its close the revoked grants of a campaign are looked at, every hour, to say in its status which are held again. 0 switches it off.")
	managedByDetailKeys := flag.String("managed-by-detail-keys", env.String(fmt.Sprintf("%s_MANAGED_BY_DETAIL_KEYS", envVarPrefix), ""), "Comma-separated labels or annotations of a binding that name what made it (a policy, a release). The first one that is set is shown beside the app.kubernetes.io/managed-by label.")
	timeout := flag.Duration("timeout", env.Duration(fmt.Sprintf("%s_TIMEOUT", envVarPrefix), 4*time.Minute), "The timeout for each reconcile.")

	flag.Parse()

	if *version {
		fmt.Println(build)
		return 0
	}

	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}

	// One OTel-shaped JSON line per record on stderr (the collector parses it).
	lh := logging.NewOTelHandler(logLevel, os.Stderr, providerName)

	logrlog := logr.FromSlogHandler(slog.New(lh).Handler())
	log := logging.NewLogrLogger(logrlog)

	log.WithValues("version", build).
		WithValues("sync-period", syncPeriod.String()).
		WithValues("poll-interval", pollInterval.String()).
		WithValues("max-reconcile-rate", *maxReconcileRate).
		WithValues("leader-election", *leaderElection).
		WithValues("min-error-retry-interval", minErrorRetryInterval.String()).
		WithValues("max-error-retry-interval", maxErrorRetryInterval.String()).
		WithValues("timeout", timeout.String()).
		WithValues("rebindable-cluster-roles", *rebindableClusterRoles).
		WithValues("rebindable-roles", *rebindableRoles).
		WithValues("confirm-after", confirmAfter.String()).
		WithValues("later-look-period", laterLookPeriod.String()).
		WithValues("managed-by-detail-keys", *managedByDetailKeys).
		Info(fmt.Sprintf("Starting %s Controller", providerName))

	cfg, err := ctrl.GetConfig()
	if err != nil {
		log.Error(err, "Cannot get API server rest config, trying in-cluster config")
		return 1
	}

	ctrl.SetLogger(logrlog)

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		LeaderElection:   *leaderElection,
		LeaderElectionID: "leader-election-access-review-controller",
		Cache: cache.Options{
			SyncPeriod: syncPeriod,
		},
		Metrics: metricsserver.Options{
			BindAddress: ":8080",
		},
		GracefulShutdownTimeout: ptr.To(managerStopLimit),
	})
	if err != nil {
		log.Error(err, "Cannot create controller manager")
		return 1
	}

	o := controller.Options{
		Logger:                  log,
		MaxConcurrentReconciles: *maxReconcileRate,
		PollInterval:            *pollInterval,
		GlobalRateLimiter:       option.GlobalLimit(*maxReconcileRate),
	}

	// OTel bootstrap: the campaign audit event is the system of record,
	// emitted as a trace-correlated OTLP LogRecord on the shared
	// Collector -> ClickHouse otel_logs plane. Both pipelines are default-off
	// (gated on OTEL_ENABLED); with the gate unset Setup registers nothing and
	// the audit Emitter is nil (its Emit is a no-op).
	otelCtx := context.Background()

	// Ended on every way out, the audit records first: they share one time limit.
	pipelines := []pipeline{{name: "audit records"}, {name: "audit metrics"}, {name: "traces"}}
	defer func() { endPipelines(log, flushLimit, pipelines) }()

	traceShutdown, err := tracing.Setup(otelCtx, build)
	if err != nil {
		log.Error(err, "Cannot setup OTel trace pipeline")
		return 1
	}
	pipelines[2].end = traceShutdown

	// The audit counters (excluded writes, incomplete records, unattached
	// recorded markers) are served with the controller metrics on :8080.
	mp, err := auditing.MeterProvider(metrics.Registry)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		return 1
	}
	pipelines[1].end = mp.Shutdown

	excluded, err := auditing.NewExcluded(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		return 1
	}

	lost, err := auditing.NewLost(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		return 1
	}

	unstored, err := auditing.NewUnstored(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		return 1
	}

	lp, logShutdown, err := otellogging.Setup(otelCtx, build, otellogging.NewReporter(
		func(m string) { log.Info(m) }, 10*time.Minute, time.Now,
		func(n int, why otellogging.Failure) { lost.Add(context.Background(), why.Code, n) }))
	if err != nil {
		log.Error(err, "Cannot setup OTel logs pipeline")
		return 1
	}
	pipelines[0].end = logShutdown

	// Schema v1, writer class controller: every record names this
	// controller's ServiceAccount (downward API) as its actor.
	var auditEmitter *audit.Emitter
	var courier *auditing.Courier
	if lp != nil {
		actor := audit.ControllerActor()
		if actor == "" {
			log.Info("Audit actor unknown: " + audit.EnvPodNamespace + " or " + audit.EnvPodServiceAccount +
				" is unset, so every audit record is marked krateo.audit.incomplete=actor")
		}
		auditEmitter = auditing.NewProviderEmitter(lp, actor, mp)
		exp, res, err := otellogging.Direct(otelCtx, build)
		if err != nil {
			log.Error(err, "Cannot setup the sender of the audit records")
			return 1
		}
		courier = auditing.NewCourier(exp, res, lp, actor, mp)
		otel.SetErrorHandler(otellogging.ExportErrorHandler(func(m string) { log.Info(m) }, 10*time.Minute, time.Now))
	}

	if err := apis.AddToScheme(mgr.GetScheme()); err != nil {
		log.Error(err, "Cannot add APIs to scheme")
		return 1
	}
	if err := controllers.Setup(mgr, option.SetupOptions{
		Controller: option.ControllerOptions{
			Options:               o,
			Timeout:               *timeout,
			MinErrorRetryInterval: *minErrorRetryInterval,
			MaxErrorRetryInterval: *maxErrorRetryInterval,
		},
		Audit:                  auditEmitter,
		Courier:                courier,
		Lost:                   lost,
		Unstored:               unstored,
		Excluded:               excluded,
		RebindableClusterRoles: splitList(*rebindableClusterRoles),
		RebindableRoles:        splitList(*rebindableRoles),
		ConfirmAfter:           *confirmAfter,
		LaterLookPeriod:        *laterLookPeriod,
		ManagedByDetailKeys:    splitList(*managedByDetailKeys),
	}); err != nil {
		log.Error(err, "Cannot setup controllers")
		return 1
	}
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Error(err, "Controller manager ended with an error")
		return 1
	}
	return 0
}

// pipeline is one OTel pipeline to end; end is nil when it was never set up.
type pipeline struct {
	name string
	end  func(context.Context) error
}

// endPipelines ends the pipelines in the order given, all of them within limit, and says what could not be sent.
func endPipelines(log logging.Logger, limit time.Duration, pipelines []pipeline) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	for _, p := range pipelines {
		if p.end == nil {
			continue
		}
		err := p.end(ctx)
		var unsent *otellogging.Unsent
		switch {
		case errors.As(err, &unsent):
			log.Warn(unsent.Error(), "records", unsent.Records)
		case err != nil:
			// The reason only: the error's text can carry the endpoint and its answer.
			log.Warn("the "+p.name+" pipeline did not end cleanly", "reason", otellogging.Classify(err).Text)
		}
	}
}

// splitList splits a comma-separated flag value, trimming blanks and dropping
// empty items. Validation (no wildcards, <namespace>/<name> for Roles) is done
// by the campaign controller Setup.
func splitList(v string) []string {
	out := []string{}
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
