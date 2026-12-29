package logging

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// Failure is why a batch of audit records could not be sent. Code is a short fixed word (it is the metric's reason
// label), Text is the same in a sentence. Neither carries the endpoint, headers, the response body or any record.
type Failure struct{ Code, Text string }

// FailureFunc is told, once per batch the exporter gave up on, how many records were lost and why.
type FailureFunc func(records int, why Failure)

// The codes of an answer that took the request and refused some of its records, or none.
const (
	CodeRejected = "rejected"
	CodeWarning  = "warning"
)

var partialRE = regexp.MustCompile(`OTLP partial success: .*\((\d+) \S+ rejected\)`)

var statusRE = regexp.MustCompile(`failed to send logs to \S+: (\d{3}) `)

// Classify names the reason an export failed, from the error's kind only; the error text itself is never passed on
// (it carries the endpoint URL and, for an HTTP answer, the response body).
func Classify(err error) Failure {
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return Failure{"connection_refused", "connection refused"}
	case errors.As(err, &dns):
		return Failure{"name_not_resolved", "the endpoint's name does not resolve"}
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return Failure{"timeout", "timeout"}
	}
	if m := statusRE.FindStringSubmatch(err.Error()); m != nil {
		return Failure{"http_" + m[1], "the endpoint answered HTTP " + m[1]}
	}
	if m := partialRE.FindStringSubmatch(err.Error()); m != nil {
		if m[1] == "0" {
			return Failure{CodeWarning, "the endpoint accepted the records with a remark"}
		}
		return Failure{CodeRejected, "the endpoint refused some records of a request"}
	}
	// The SDK's retry-able answers (429, 502, 503, 504) carry no status code in the error.
	if strings.Contains(err.Error(), "retry-able request failure") {
		return Failure{"temporary_status", "the endpoint kept answering 429, 502, 503 or 504"}
	}
	return Failure{"other", "the send failed"}
}

// Reported marks an error whose failure was already counted and said by reportingExporter, so the process-wide
// error handler leaves it alone.
type Reported struct{ Err error }

func (r *Reported) Error() string { return "audit export failed: " + Classify(r.Err).Text }
func (r *Reported) Unwrap() error { return r.Err }

// reportingExporter wraps the OTLP log exporter. Export returns an error only after the exporter's own retries
// (about a minute) are used up, so a failure here means the batch is dropped.
type reportingExporter struct {
	sdklog.Exporter
	onFail   FailureFunc
	delivery *delivery
}

func (e *reportingExporter) Export(ctx context.Context, records []sdklog.Record) error {
	err := e.Exporter.Export(ctx, records)
	if err == nil {
		e.delivery.accepted.Add(int64(len(records)))
		return nil
	}
	e.delivery.lost.Add(int64(len(records)))
	if e.onFail != nil {
		e.onFail(len(records), Classify(err))
	}
	return &Reported{Err: err}
}

// NewReporter is the FailureFunc of the controller: it counts every lost record (count may be nil) and says, at
// most once per every, that records were dropped, with the reason and how many since the last notice.
func NewReporter(say func(string), every time.Duration, now func() time.Time, count func(records int, why Failure)) FailureFunc {
	var mu sync.Mutex
	var last time.Time
	lost := 0
	return func(records int, why Failure) {
		if count != nil {
			count(records, why)
		}
		mu.Lock()
		defer mu.Unlock()
		lost += records
		if t := now(); last.IsZero() || t.Sub(last) >= every {
			last = t
			say(fmt.Sprintf("audit records could not be sent to the OTLP endpoint (%s) and were dropped after the exporter's retries; %d records lost since the last notice (the controller keeps working; counted in krateo_audit_records_lost_total)", why.Text, lost))
			lost = 0
		}
	}
}

// ExportErrorHandler is the process-wide handler for errors of the OTLP exporters. Log failures were already
// said by the reporter and are skipped; what is left is the traces, said at most once per every, with the reason.
func ExportErrorHandler(say func(string), every time.Duration, now func() time.Time) otel.ErrorHandlerFunc {
	var mu sync.Mutex
	var last time.Time
	return func(err error) {
		var r *Reported
		if errors.As(err, &r) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if t := now(); last.IsZero() || t.Sub(last) >= every {
			last = t
			say("traces are not reaching the OTLP endpoint (" + Classify(err).Text + "; the controller keeps working)")
		}
	}
}
