package main

import (
	"context"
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
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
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

// build is the service.version reported on OTLP audit records/spans. Set via
// -ldflags "-X main.build=...".
var build = "dev"

func main() {
	debug := flag.Bool("debug", env.Bool(fmt.Sprintf("%s_DEBUG", envVarPrefix), false), "Run with debug logging.")
	syncPeriod := flag.Duration("sync", env.Duration(fmt.Sprintf("%s_SYNC_PERIOD", envVarPrefix), time.Hour), "Controller manager sync period such as 300ms, 1.5h, or 2h45m")
	pollInterval := flag.Duration("poll", env.Duration(fmt.Sprintf("%s_POLL_INTERVAL", envVarPrefix), 2*time.Minute), "Poll interval controls how often an individual campaign is checked: reviewer decisions are applied and deadlines evaluated within this interval.")
	maxReconcileRate := flag.Int("max-reconcile-rate", env.Int(fmt.Sprintf("%s_MAX_RECONCILE_RATE", envVarPrefix), 5), "The number of concurrent reconciles for each controller. This is the maximum number of resources that can be reconciled at the same time.")
	leaderElection := flag.Bool("leader-election", env.Bool(fmt.Sprintf("%s_LEADER_ELECTION", envVarPrefix), false), "Use leader election for the controller manager.")
	maxErrorRetryInterval := flag.Duration("max-error-retry-interval", env.Duration(fmt.Sprintf("%s_MAX_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Minute), "The maximum interval between retries when an error occurs. This should be less than the half of the poll interval.")
	minErrorRetryInterval := flag.Duration("min-error-retry-interval", env.Duration(fmt.Sprintf("%s_MIN_ERROR_RETRY_INTERVAL", envVarPrefix), 1*time.Second), "The minimum interval between retries when an error occurs. This should be less than max-error-retry-interval.")
	rebindableClusterRoles := flag.String("rebindable-cluster-roles", env.String(fmt.Sprintf("%s_REBINDABLE_CLUSTER_ROLES", envVarPrefix), ""), "Comma-separated ClusterRoles the controller may bind (it must hold RBAC bind on them): a revocation that keeps other subjects in a binding referencing any other role is reported as a manual action.")
	rebindableRoles := flag.String("rebindable-roles", env.String(fmt.Sprintf("%s_REBINDABLE_ROLES", envVarPrefix), ""), "Comma-separated namespaced Roles the controller may bind, as <namespace>/<name>.")
	timeout := flag.Duration("timeout", env.Duration(fmt.Sprintf("%s_TIMEOUT", envVarPrefix), 4*time.Minute), "The timeout for each reconcile.")

	flag.Parse()

	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}

	// One OTel-shaped JSON line per record on stderr (the collector parses it).
	lh := logging.NewOTelHandler(logLevel, os.Stderr, providerName)

	logrlog := logr.FromSlogHandler(slog.New(lh).Handler())
	log := logging.NewLogrLogger(logrlog)

	log.WithValues("sync-period", syncPeriod.String()).
		WithValues("poll-interval", pollInterval.String()).
		WithValues("max-reconcile-rate", *maxReconcileRate).
		WithValues("leader-election", *leaderElection).
		WithValues("min-error-retry-interval", minErrorRetryInterval.String()).
		WithValues("max-error-retry-interval", maxErrorRetryInterval.String()).
		WithValues("timeout", timeout.String()).
		WithValues("rebindable-cluster-roles", *rebindableClusterRoles).
		WithValues("rebindable-roles", *rebindableRoles).
		Info(fmt.Sprintf("Starting %s Controller", providerName))

	cfg, err := ctrl.GetConfig()
	if err != nil {
		log.Error(err, "Cannot get API server rest config, trying in-cluster config")
		os.Exit(1)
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
	})
	if err != nil {
		log.Error(err, "Cannot create controller manager")
		os.Exit(1)
	}

	o := controller.Options{
		Logger:                  log,
		MaxConcurrentReconciles: *maxReconcileRate,
		PollInterval:            *pollInterval,
		GlobalRateLimiter:       ratelimiter.NewGlobalExponential(*minErrorRetryInterval, *maxErrorRetryInterval),
	}

	// OTel bootstrap: the campaign audit event is the system of record,
	// emitted as a trace-correlated OTLP LogRecord on the shared
	// Collector -> ClickHouse otel_logs plane. Both pipelines are default-off
	// (gated on OTEL_ENABLED); with the gate unset Setup registers nothing and
	// the audit Emitter is nil (its Emit is a no-op).
	otelCtx := context.Background()

	traceShutdown, err := tracing.Setup(otelCtx, build)
	if err != nil {
		log.Error(err, "Cannot setup OTel trace pipeline")
		os.Exit(1)
	}
	defer func() { _ = traceShutdown(context.Background()) }()

	// The audit counters (excluded writes, incomplete records, unattached
	// recorded markers) are served with the controller metrics on :8080.
	mp, err := auditing.MeterProvider(metrics.Registry)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		os.Exit(1)
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()

	excluded, err := auditing.NewExcluded(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		os.Exit(1)
	}

	lost, err := auditing.NewLost(mp)
	if err != nil {
		log.Error(err, "Cannot setup the audit metrics")
		os.Exit(1)
	}

	lp, logShutdown, err := otellogging.Setup(otelCtx, build, otellogging.NewReporter(
		func(m string) { log.Info(m) }, 10*time.Minute, time.Now,
		func(n int, why otellogging.Failure) { lost.Add(context.Background(), why.Code, n) }))
	if err != nil {
		log.Error(err, "Cannot setup OTel logs pipeline")
		os.Exit(1)
	}
	defer func() { _ = logShutdown(context.Background()) }()

	// Schema v1, writer class controller: every record names this
	// controller's ServiceAccount (downward API) as its actor.
	var auditEmitter *audit.Emitter
	if lp != nil {
		actor := audit.ControllerActor()
		if actor == "" {
			log.Info("Audit actor unknown: " + audit.EnvPodNamespace + " or " + audit.EnvPodServiceAccount +
				" is unset, so every audit record is marked krateo.audit.incomplete=actor")
		}
		auditEmitter = auditing.NewProviderEmitter(lp, actor, mp)
		otel.SetErrorHandler(otellogging.ExportErrorHandler(func(m string) { log.Info(m) }, 10*time.Minute, time.Now))
	}

	if err := apis.AddToScheme(mgr.GetScheme()); err != nil {
		log.Error(err, "Cannot add APIs to scheme")
		os.Exit(1)
	}
	if err := controllers.Setup(mgr, option.SetupOptions{
		Controller: option.ControllerOptions{
			Options: o,
			Timeout: *timeout,
		},
		Audit:                  auditEmitter,
		Excluded:               excluded,
		RebindableClusterRoles: splitList(*rebindableClusterRoles),
		RebindableRoles:        splitList(*rebindableRoles),
	}); err != nil {
		log.Error(err, "Cannot setup controllers")
		os.Exit(1)
	}
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		log.Error(err, "Cannot start controller manager")
		os.Exit(1)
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
