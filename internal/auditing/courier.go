package auditing

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
)

// A Letter is one audit record with the time of what it is about and, when known, the span it was made in.
type Letter struct {
	At    time.Time
	Span  trace.SpanContext
	Event audit.Event
}

// A Courier sends audit records and says whether the endpoint accepted them, which the batch pipeline cannot: that one
// takes a record and answers later, to nobody. It makes the records with the same Emitter, scope and resource.
type Courier struct {
	mu      sync.Mutex
	exp     sdklog.Exporter
	emitter *audit.Emitter
	marker  *audit.Emitter
	again   *audit.Emitter
	at      time.Time
	made    []sdklog.Record
}

// NewCourier builds a Courier that sends through exp. lp is the batch pipeline.
func NewCourier(exp sdklog.Exporter, res *resource.Resource, lp log.LoggerProvider, actor string, mp metric.MeterProvider) *Courier {
	c := &Courier{exp: exp}
	opts := []sdklog.LoggerProviderOption{sdklog.WithProcessor(collecting{c})}
	if res != nil {
		opts = append(opts, sdklog.WithResource(res))
	}
	// Only the marker counts: a record is made again for every attempt to send it.
	c.emitter = NewProviderEmitter(sdklog.NewLoggerProvider(opts...), actor, noop.NewMeterProvider())
	c.again = NewProviderEmitter(lp, actor, noop.NewMeterProvider())
	c.marker = NewProviderEmitter(sdklog.NewLoggerProvider(sdklog.WithProcessor(discarding{})), actor, mp)
	return c
}

// Mark does what comes with making a record, once and in the span it belongs to: the trace is marked as holding a record,
// and the record is counted if it is incomplete.
func (c *Courier) Mark(ctx context.Context, ev audit.Event) { c.marker.Emit(ctx, ev) }

// Again gives a record that is already marked to the batch pipeline.
func (c *Courier) Again(span trace.SpanContext, ev audit.Event) { c.again.Emit(marked(span), ev) }

// marked is a context in span, for a record whose trace is marked already.
func marked(span trace.SpanContext) context.Context {
	ctx := audit.WithRecordedMarker(context.Background())
	if span.IsValid() {
		ctx = trace.ContextWithSpanContext(ctx, span)
	}
	return ctx
}

// Send sends the records in one request. nil: the endpoint accepted all of them.
func (c *Courier) Send(ctx context.Context, letters []Letter) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.made = c.made[:0]
	for _, l := range letters {
		c.at = l.At
		c.emitter.Emit(marked(l.Span), l.Event)
	}
	if len(c.made) != len(letters) {
		return fmt.Errorf("%d records were made of %d", len(c.made), len(letters))
	}
	return c.exp.Export(ctx, c.made)
}

// collecting keeps the records the Emitter makes, at the time of what they are about: the Emitter dates a controller's
// record with the present.
type collecting struct{ c *Courier }

func (collecting) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (p collecting) OnEmit(_ context.Context, r *sdklog.Record) error {
	made := r.Clone()
	made.SetTimestamp(p.c.at)
	p.c.made = append(p.c.made, made)
	return nil
}
func (collecting) Shutdown(context.Context) error   { return nil }
func (collecting) ForceFlush(context.Context) error { return nil }

// discarding takes records and keeps none.
type discarding struct{}

func (discarding) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (discarding) OnEmit(context.Context, *sdklog.Record) error           { return nil }
func (discarding) Shutdown(context.Context) error                         { return nil }
func (discarding) ForceFlush(context.Context) error                       { return nil }
