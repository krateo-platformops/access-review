package auditing

import (
	"context"
	"sort"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/prometheus/client_golang/prometheus"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// The excluded-writes counter reaches the controller's /metrics registry as
// krateo_audit_writes_excluded_total{krateo_action,reason}, the name an
// operator queries.
func TestExcludedIsServedOnTheMetricsRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	mp, err := MeterProvider(reg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()

	x, err := NewExcluded(mp)
	if err != nil {
		t.Fatal(err)
	}
	x.Add(context.Background(), ActionReconcile, ReasonUnchanged, 2)

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != "krateo_audit_writes_excluded_total" {
			continue
		}
		m := mf.GetMetric()[0]
		labels := map[string]string{}
		for _, l := range m.GetLabel() {
			labels[l.GetName()] = l.GetValue()
		}
		if labels["krateo_action"] != ActionReconcile || labels["reason"] != ReasonUnchanged || m.GetCounter().GetValue() != 2 {
			t.Fatalf("series = %v %v, want krateo_action=reconcile reason=unchanged value 2", labels, m.GetCounter().GetValue())
		}
		return
	}
	var names []string
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	sort.Strings(names)
	t.Fatalf("krateo_audit_writes_excluded_total not served; got %v", names)
}

// A nil counter is a no-op, so a component with metrics off needs no guard.
func TestNilExcludedCountsNothing(t *testing.T) {
	var x *Excluded
	x.Add(context.Background(), ActionReconcile, ReasonUnchanged, 1)
}

// The library's own counters are served on the same registry: an actor-less,
// span-less record counts once in each.
func TestLibraryCountersAreServedOnTheMetricsRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	mp, err := MeterProvider(reg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()

	rec := audittest.NewRecorder(t)
	NewEmitter(rec.Logger("test/audit"), "", mp).Emit(context.Background(), audit.Event{
		Action: "test", Verb: "delete", Outcome: audit.OutcomeSuccess, ServerAddress: "example.invalid",
	})

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, mf := range mfs {
		got[mf.GetName()] = true
	}
	for _, name := range []string{"krateo_audit_records_incomplete_total", "krateo_audit_recorded_marker_unattached_total"} {
		if !got[name] {
			t.Errorf("%s not served; got %v", name, got)
		}
	}
}

// recordingExporter keeps every record the SDK exports.
type recordingExporter struct{ recs []sdklog.Record }

func (e *recordingExporter) Export(_ context.Context, recs []sdklog.Record) error {
	for _, r := range recs {
		e.recs = append(e.recs, r.Clone())
	}
	return nil
}
func (*recordingExporter) Shutdown(context.Context) error   { return nil }
func (*recordingExporter) ForceFlush(context.Context) error { return nil }

// The records go out under this component's own instrumentation scope, the
// population the live krateo_audit queries select (audit docs/schema.md,
// "<module>/audit"), through the same constructor main uses.
func TestRecordsCarryTheComponentScope(t *testing.T) {
	exp := &recordingExporter{}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(exp)))
	defer func() { _ = lp.Shutdown(context.Background()) }()

	NewProviderEmitter(lp, "system:serviceaccount:krateo-system:x", nil).Emit(context.Background(), audit.Event{
		Action: "test", Verb: "delete", Outcome: audit.OutcomeSuccess, ServerAddress: "example.invalid",
	})
	if len(exp.recs) != 1 {
		t.Fatalf("%d records exported, want 1", len(exp.recs))
	}
	if got, want := exp.recs[0].InstrumentationScope().Name, "github.com/krateo-platformops/access-review/audit"; got != want {
		t.Fatalf("instrumentation scope = %q, want %q", got, want)
	}
}

// The lost-records counter reaches the metrics registry as krateo_audit_records_lost_total{reason}.
func TestLostIsServedOnTheMetricsRegistry(t *testing.T) {
	reg := prometheus.NewRegistry()
	mp, err := MeterProvider(reg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mp.Shutdown(context.Background()) }()
	l, err := NewLost(mp)
	if err != nil {
		t.Fatal(err)
	}
	l.Add(context.Background(), "connection_refused", 7)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "krateo_audit_records_lost_total" {
			m := mf.GetMetric()[0]
			if m.GetCounter().GetValue() != 7 || m.GetLabel()[0].GetValue() != "connection_refused" {
				t.Fatalf("series %v", m)
			}
			return
		}
	}
	t.Fatal("krateo_audit_records_lost_total not served")
}
