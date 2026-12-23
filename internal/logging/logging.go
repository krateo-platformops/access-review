// Package logging wires krateo-access-review's OpenTelemetry Logs pipeline:
// an OTLP/HTTP log exporter feeding a batch LoggerProvider whose
// Resource carries service.name=krateo-access-review. The audit event
// (github.com/krateo-platformops/audit) is emitted as a first-class OTLP LogRecord on this
// provider, landing in the shared OTel Collector -> ClickHouse otel_logs
// plane, trace-correlated via TraceId/SpanId.
//
// GATING: Setup is a no-op unless the pipeline resolves to enabled. It is
// gated by OTEL_LOGS_ENABLED, which DEFAULTS to the value of the OTEL_ENABLED
// master switch when unset — so OTEL_ENABLED=true turns logs on, and a
// per-signal OTEL_LOGS_ENABLED still overrides. When the gate is off, Setup
// registers NOTHING (nil provider) and the off-path is a zero-cost no-op,
// mirroring the snowplow contract. A nil *sdklog.LoggerProvider yields a nil
// audit.Emitter, whose Emit is a safe no-op.
package logging

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel"

	"github.com/krateo-platformops/access-review/internal/tracing"
	"github.com/krateo-platformops/plumbing/env"

	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

const (
	// EnvEnabled is the master OTel switch. Default false. When set, it
	// supplies the default for EnvLogsEnabled so a single flag turns the
	// pipeline on.
	EnvEnabled = "OTEL_ENABLED"

	// EnvLogsEnabled gates the audit Logs pipeline. It DEFAULTS to the value
	// of EnvEnabled (OTEL_ENABLED) when unset; a per-signal value overrides
	// the master. Default (with the master unset) is false.
	EnvLogsEnabled = "OTEL_LOGS_ENABLED"

	// EnvAuditLogsEnabled gates the audit records only (the application log stream stays on stderr; this
	// controller sends nothing else over OTLP logs). It DEFAULTS to EnvLogsEnabled, which defaults to
	// EnvEnabled; the chart's otel.auditLogs sets it. The name is the one core-provider uses.
	EnvAuditLogsEnabled = "OTEL_AUDIT_LOGS_ENABLED"

	// EnvOTLPEndpoint is the OTLP/HTTP collector endpoint. Consumed by the
	// standard OTEL_EXPORTER_OTLP_ENDPOINT env contract via otlploghttp's
	// WithEndpointURL/env auto-config.
	EnvOTLPEndpoint = "OTEL_EXPORTER_OTLP_ENDPOINT"

	// EnvOTLPLogsEndpoint is the logs-specific OTLP/HTTP URL. When set it
	// wins over EnvOTLPEndpoint and is used as-is (OTel spec: per-signal
	// endpoint URLs are not modified).
	EnvOTLPLogsEndpoint = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"

	// logsPath is the OTLP/HTTP logs signal path.
	logsPath = "/v1/logs"

	// ServiceName is the resource service.name reported for every audit
	// record -> otel_logs.ServiceName (PRIMARY KEY).
	ServiceName = "krateo-access-review"
)

// ShutdownFunc flushes and stops the log pipeline. Always non-nil so the
// caller can `defer shutdown(ctx)` unconditionally; it is a no-op when the
// pipeline was not enabled.
type ShutdownFunc func(context.Context) error

// logsEnabled resolves the logs gate from the canonical contract:
// OTEL_LOGS_ENABLED, defaulting to the value of the OTEL_ENABLED master when
// the per-signal var is unset. With both unset it is false, preserving the
// default-off no-op guarantee.
func logsEnabled() bool {
	return env.Bool(EnvAuditLogsEnabled, env.Bool(EnvLogsEnabled, env.Bool(EnvEnabled, false)))
}

// Setup wires an OTLP/HTTP log exporter + batch LoggerProvider with a Resource
// carrying service.name. Returns the provider (to build a Logger / audit
// Emitter) and a shutdown to flush on exit.
//
// When the gate is off it returns (nil, no-op, nil): the caller builds a nil
// audit.Emitter whose Emit is a no-op, so the off-path is byte-identical to
// the pre-OTel binary.
//
// build is the access-review build string, recorded as service.version.
func Setup(ctx context.Context, build string) (*sdklog.LoggerProvider, ShutdownFunc, error) {
	noop := func(context.Context) error { return nil }

	if !logsEnabled() {
		return nil, noop, nil
	}

	opts := []otlploghttp.Option{}
	if ep, ok := logsEndpointURL(); ok {
		opts = append(opts, otlploghttp.WithEndpointURL(ep))
	}

	exp, err := otlploghttp.New(ctx, opts...)
	if err != nil {
		return nil, noop, err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(ServiceName), // -> otel_logs.ServiceName
			semconv.ServiceVersion(build),
		),
	)
	if err != nil && res == nil {
		res = resource.Default()
	}

	lp := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(exp)),
	)
	return lp, lp.Shutdown, nil
}

// logsEndpointURL is the URL the log exporter posts to, and whether one is
// configured at all (if not, the exporter keeps its own default).
//
// The same rule as the traces pipeline (tracing.SignalEndpointURL, #24), which
// the logs pipeline had missed. otlploghttp's WithEndpointURL takes the URL's
// path literally, so the platform's bare base OTEL_EXPORTER_OTLP_ENDPOINT
// (http://<collector>:4318) made every record POST to "/" instead of
// "/v1/logs". The collector answers 404 and the audit records are lost:
// seen in a kind run, where zero records reached the collector.
// OTEL_EXPORTER_OTLP_LOGS_ENDPOINT, when set, is used verbatim (OTel spec).
func logsEndpointURL() (string, bool) {
	if ep := env.String(EnvOTLPLogsEndpoint, ""); ep != "" {
		return ep, true
	}
	if ep := env.String(EnvOTLPEndpoint, ""); ep != "" {
		return tracing.SignalEndpointURL(ep, logsPath), true
	}
	return "", false
}

// Enabled reports whether the logs pipeline resolves to enabled.
func Enabled() bool {
	return logsEnabled()
}

// FailureNotice is the one line said when the audit records cannot be exported.
const FailureNotice = "audit records are not reaching the OTLP endpoint (the controller keeps working; the records of this period are lost)"

// ExportErrorHandler returns the handler for errors of the OTLP exporters: it says FailureNotice at most once per
// every, however many records or batches fail, and says nothing else. Without it the SDK's default handler prints
// one line per failed export. now is time.Now outside tests.
func ExportErrorHandler(say func(string), every time.Duration, now func() time.Time) otel.ErrorHandlerFunc {
	var mu sync.Mutex
	var last time.Time
	return func(error) {
		mu.Lock()
		defer mu.Unlock()
		if t := now(); last.IsZero() || t.Sub(last) >= every {
			last = t
			say(FailureNotice)
		}
	}
}
