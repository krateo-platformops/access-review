// Package auditing holds what every emit site of this controller shares on top
// of github.com/krateo-platformops/audit (schema v1, writer class controller):
// the controller's own principal, the excluded-writes counter, the
// preview lookup and the status code an apiserver error carries.
package auditing

import (
	"context"
	"errors"
	"fmt"

	"github.com/krateo-platformops/audit"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelprom "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Scope is the instrumentation scope name of this controller's audit logger:
// the population the live krateo_audit queries select (audit schema v1,
// writer class controller). One per component, the "<module>/audit"
// convention of the audit library's docs/schema.md.
const Scope = "github.com/krateo-platformops/access-review/audit"

// NewProviderEmitter builds the controller's Emitter on lp's logger for
// Scope: the one place the scope is chosen.
func NewProviderEmitter(lp log.LoggerProvider, actor string, mp metric.MeterProvider) *audit.Emitter {
	return NewEmitter(lp.Logger(Scope), actor, mp)
}

// NewEmitter builds the controller's Emitter: writer class controller, the
// controller's ServiceAccount as the actor (when known).
func NewEmitter(logger log.Logger, actor string, mp metric.MeterProvider) *audit.Emitter {
	opts := []audit.Option{audit.WithWriter(audit.WriterController)}
	if actor != "" {
		opts = append(opts, audit.WithActor(actor, audit.ClassController))
	}
	if mp != nil {
		opts = append(opts, audit.WithMeterProvider(mp))
	}
	return audit.New(logger, opts...)
}

// MetricExcluded counts the writes the excluded-writes predicate
// keeps out of the trail, by action and
// reason, never by identity: a reconcile that changes nothing, or a planned
// write that is already in effect. It is what tells "nothing changed" apart
// from "the trail missed it".
const MetricExcluded = "krateo.audit.writes.excluded"

// MetricRecordsLost counts audit records that are not sent again, by reason code: dropped (they were waiting when audit
// records were switched off, or when their campaign had to go), rejected and http_<status> (the endpoint refused them), and,
// for a record sent without being stored, connection_refused, timeout, name_not_resolved, temporary_status, other.
const MetricRecordsLost = "krateo.audit.records.lost"

// Reasons a write is excluded.
const (
	// ReasonUnchanged: the reconcile found the desired state in effect and
	// wrote nothing (status-only).
	ReasonUnchanged = "unchanged"
	// ReasonAlreadyApplied: a planned write found its effect already there
	// (the binding or the subject gone, the object already created), so it
	// changed nothing.
	ReasonAlreadyApplied = "already_applied"
)

// ActionReconcile is the krateo.action label of a whole reconcile that wrote
// nothing.
const ActionReconcile = "reconcile"

// Excluded is the excluded-writes counter. A nil *Excluded counts nothing.
type Excluded struct{ c metric.Int64Counter }

// NewExcluded registers the counter on mp (the global MeterProvider when nil).
// It fails when the counter cannot be registered: a controller that cannot
// count its exclusions must not run as if it could.
func NewExcluded(mp metric.MeterProvider) (*Excluded, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	c, err := mp.Meter("github.com/krateo-platformops/access-review/auditing").Int64Counter(MetricExcluded,
		metric.WithDescription("Writes the excluded-writes predicate keeps out of the audit trail, by krateo.action and reason."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricExcluded, err)
	}
	return &Excluded{c: c}, nil
}

// Lost is the lost-records counter. A nil *Lost counts nothing.
type Lost struct{ c metric.Int64Counter }

// NewLost registers the counter on mp (the global MeterProvider when nil).
func NewLost(mp metric.MeterProvider) (*Lost, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	c, err := mp.Meter("github.com/krateo-platformops/access-review/auditing").Int64Counter(MetricRecordsLost,
		metric.WithDescription("Audit records the OTLP exporter gave up on after its retries, by reason."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricRecordsLost, err)
	}
	return &Lost{c: c}, nil
}

// Add counts n lost records for the reason code.
func (l *Lost) Add(ctx context.Context, reason string, n int) {
	if l == nil || n <= 0 {
		return
	}
	l.c.Add(ctx, int64(n), metric.WithAttributes(attribute.String("reason", reason)))
}

// MetricStepsUnstored counts the audit steps the controller could not store before it made the change they are about.
const MetricStepsUnstored = "krateo.audit.steps.unstored"

// Unstored is the counter of steps that could not be stored. A nil *Unstored counts nothing.
type Unstored struct{ c metric.Int64Counter }

// NewUnstored registers the counter on mp (the global MeterProvider when nil).
func NewUnstored(mp metric.MeterProvider) (*Unstored, error) {
	if mp == nil {
		mp = otel.GetMeterProvider()
	}
	c, err := mp.Meter("github.com/krateo-platformops/access-review/auditing").Int64Counter(MetricStepsUnstored,
		metric.WithDescription("Audit steps that could not be stored before the change they are about was made."))
	if err != nil {
		return nil, fmt.Errorf("cannot register %s: %w", MetricStepsUnstored, err)
	}
	return &Unstored{c: c}, nil
}

// Add counts n steps.
func (u *Unstored) Add(ctx context.Context, n int) {
	if u == nil || n <= 0 {
		return
	}
	u.c.Add(ctx, int64(n))
}

// Add counts n excluded writes of action for reason.
func (x *Excluded) Add(ctx context.Context, action, reason string, n int) {
	if x == nil || n <= 0 {
		return
	}
	x.c.Add(ctx, int64(n), metric.WithAttributes(
		attribute.String(audit.KeyAction, action),
		attribute.String("reason", reason)))
}

// PreviewLabel is the Namespace label that marks the preview sandbox.
const (
	PreviewLabel      = "krateo.io/purpose"
	PreviewLabelValue = "preview-sandbox"
)

// Preview reads, from apiserver state, whether namespace is the preview
// sandbox: false for a cluster-scoped target (""), unknown when the
// Namespace cannot be read (the record is then marked preview). Never read
// from the object itself, whose labels its creator writes.
func Preview(ctx context.Context, r client.Reader, namespace string) audit.Preview {
	if namespace == "" {
		return audit.PreviewFalse
	}
	if r == nil {
		return audit.PreviewUnknown
	}
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
		return audit.PreviewUnknown
	}
	return audit.PreviewOf(ns.Labels[PreviewLabel] == PreviewLabelValue)
}

// StatusCode is the status the apiserver answered with, when err carries one
// (0 otherwise: a transport error, or no answer).
func StatusCode(err error) int {
	var s apierrors.APIStatus
	if errors.As(err, &s) {
		return int(s.Status().Code)
	}
	return 0
}

// MeterProvider exports the audit counters (this package's
// MetricExcluded, and the library's krateo.audit.records.incomplete and
// krateo.audit.recorded_marker.unattached) on reg, the controller-runtime
// metrics registry served at :8080/metrics. Each counter is then a
// krateo_audit_*_total Prometheus series.
func MeterProvider(reg prometheus.Registerer) (*sdkmetric.MeterProvider, error) {
	exp, err := otelprom.New(otelprom.WithRegisterer(reg), otelprom.WithoutScopeInfo(), otelprom.WithoutTargetInfo())
	if err != nil {
		return nil, err
	}
	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(exp)), nil
}
