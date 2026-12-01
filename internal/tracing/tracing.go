// Package tracing wires krateo-access-review's OpenTelemetry trace pipeline.
// The campaign controller is a provider-runtime reconciler, not an
// HTTP server, so no span rides an inbound request. To satisfy the mandatory
// TraceId/SpanId stamp on every audit LogRecord (github.com/krateo-platformops/audit), each
// audited campaign transition is wrapped in a span started from this
// TracerProvider; the Logs SDK then stamps the record with that span's
// TraceId/SpanId, joining the audit row to the trace in otel_logs.idx_trace_id.
//
// It also installs the composite W3C TraceContext + Baggage propagator so an
// inbound traceparent/baggage (propagated from the originating CMP action via
// snowplow) links the controller's action back, and so the session.id business
// id rides baggage rather than a bespoke header.
//
// GATING: Setup is a no-op unless tracing resolves to enabled
// (OTEL_TRACING_ENABLED, defaulting to the OTEL_ENABLED master). When off it
// registers nothing; otel.Tracer(...) then returns a no-op tracer whose spans
// carry no SpanContext — the off-path is byte-identical to the pre-OTel binary.
package tracing

import (
	"context"
	"net/url"
	"time"

	"github.com/krateo-platformops/plumbing/env"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

const (
	// EnvEnabled is the master OTel switch. Default false.
	EnvEnabled = "OTEL_ENABLED"

	// EnvTracingEnabled gates the trace pipeline. Defaults to EnvEnabled.
	EnvTracingEnabled = "OTEL_TRACING_ENABLED"

	// EnvOTLPEndpoint is the collector's OTLP/HTTP base URL, e.g.
	// http://<node>:4318. The traces path is appended (see tracesEndpointURL).
	EnvOTLPEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"

	// EnvOTLPTracesEndpoint is the traces-specific OTLP/HTTP URL. When set it
	// wins over EnvOTLPEndpoint and is used as-is (OTel spec: per-signal
	// endpoint URLs are not modified).
	EnvOTLPTracesEndpoint = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"

	// tracesPath is the OTLP/HTTP traces path (OTLP spec, "OTLP/HTTP Request").
	tracesPath = "/v1/traces"

	// serviceName is the resource service.name reported for every span.
	serviceName = "krateo-access-review"
)

// ShutdownFunc flushes and stops the trace pipeline. Always non-nil.
type ShutdownFunc func(context.Context) error

// tracingEnabled resolves the trace gate: OTEL_TRACING_ENABLED, defaulting to
// OTEL_ENABLED. With both unset it is false.
func tracingEnabled() bool {
	return env.Bool(EnvTracingEnabled, env.Bool(EnvEnabled, false))
}

// Setup wires the OTLP/HTTP trace exporter and a batch TracerProvider when
// tracing resolves to enabled, registers it as the global TracerProvider, and
// installs the composite W3C TraceContext + Baggage propagator. When the gate
// is off it returns a no-op ShutdownFunc and registers nothing.
//
// build is the access-review build string, recorded as service.version.
func Setup(ctx context.Context, build string) (ShutdownFunc, error) {
	noop := func(context.Context) error { return nil }

	if !tracingEnabled() {
		return noop, nil
	}

	opts := []otlptracehttp.Option{}
	if ep, ok := tracesEndpointURL(); ok {
		opts = append(opts, otlptracehttp.WithEndpointURL(ep))
	}

	exp, err := otlptracehttp.New(ctx, opts...)
	if err != nil {
		return noop, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(serviceName),
			semconv.ServiceVersion(build),
		),
	)
	if err != nil && res == nil {
		res = resource.Default()
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp,
			sdktrace.WithBatchTimeout(5*time.Second),
		),
		sdktrace.WithResource(res),
	)

	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	return tp.Shutdown, nil
}

// tracesEndpointURL is the URL the trace exporter posts to, and whether one is
// configured at all (if not, the exporter keeps its own default).
//
// OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, when set, is returned verbatim. Without
// this branch the WithEndpointURL option built from the generic variable would
// override it, since exporter options take precedence over the environment.
//
// Otherwise OTEL_EXPORTER_OTLP_ENDPOINT goes through SignalEndpointURL.
func tracesEndpointURL() (string, bool) {
	if ep := env.String(EnvOTLPTracesEndpoint, ""); ep != "" {
		return ep, true
	}
	if ep := env.String(EnvOTLPEndpoint, ""); ep != "" {
		return SignalEndpointURL(ep, tracesPath), true
	}
	return "", false
}

// SignalEndpointURL turns the generic OTLP base URL into one signal's URL.
// The logs pipeline (internal/logging) uses it too.
//
// WHY. otlptracehttp's WithEndpointURL takes its URL literally:
// since v1.45.0 an empty path is set to "/" so the default signal path is NOT
// appended. The platform's value is a bare base, http://$(HOST_IP):4318, so
// every span batch would POST to "/" and the collector answers 404. An empty
// or "/" path therefore gets signalPath, as the OTLP spec appends it to the
// generic endpoint. A non-root path is kept as-is, so an operator who already
// wrote the full signal URL is not double-suffixed (same rule as snowplow's
// otelresource.SignalEndpointURL and alert-provider's endpointURL).
//
// An unparseable or host-less value is returned unchanged; the exporter
// reports it.
func SignalEndpointURL(raw, signalPath string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = signalPath
	}
	return u.String()
}

// Enabled reports whether tracing resolves to enabled.
func Enabled() bool {
	return tracingEnabled()
}
