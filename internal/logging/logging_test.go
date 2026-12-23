package logging

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

// The real Setup and OTLP/HTTP log exporter, against a collector stand-in:
// where is the record batch POSTed? With the platform's bare base
// OTEL_EXPORTER_OTLP_ENDPOINT it must be /v1/logs. Before the fix it was "/",
// the collector answered 404 and every audit record was lost (a
// kind run saw zero records from access-review).
func TestSetup_RecordReachesLogsPath(t *testing.T) {
	cases := []struct {
		name     string
		generic  string // path appended to the server URL; "-" leaves it unset
		logs     string // path appended to the server URL; "-" leaves it unset
		wantPath string
	}{
		{name: "generic bare base", generic: "", logs: "-", wantPath: "/v1/logs"},
		{name: "generic base with a trailing slash", generic: "/", logs: "-", wantPath: "/v1/logs"},
		{name: "logs-specific wins, verbatim", generic: "", logs: "/custom/logs", wantPath: "/custom/logs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu    sync.Mutex
				paths []string
			)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				mu.Lock()
				paths = append(paths, r.Method+" "+r.URL.Path)
				mu.Unlock()
				if r.URL.Path != tc.wantPath {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/x-protobuf")
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(srv.Close)

			t.Setenv(EnvEnabled, "true")
			t.Setenv(EnvLogsEnabled, "true")
			t.Setenv(EnvOTLPEndpoint, "")
			t.Setenv(EnvOTLPLogsEndpoint, "")
			if tc.generic != "-" {
				t.Setenv(EnvOTLPEndpoint, srv.URL+tc.generic)
			}
			if tc.logs != "-" {
				t.Setenv(EnvOTLPLogsEndpoint, srv.URL+tc.logs)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			lp, shutdown, err := Setup(ctx, "test", nil)
			if err != nil || lp == nil {
				t.Fatalf("Setup: lp %v, err %v", lp != nil, err)
			}
			var rec otellog.Record
			rec.SetBody(attribute.StringValue("probe"))
			lp.Logger("test").Emit(ctx, rec)
			if err := shutdown(ctx); err != nil {
				t.Logf("shutdown: %v", err) // a 404 surfaces here; the path check below is the verdict
			}

			mu.Lock()
			defer mu.Unlock()
			if len(paths) == 0 {
				t.Fatal("no request reached the collector")
			}
			for _, p := range paths {
				if p != "POST "+tc.wantPath {
					t.Fatalf("records POSTed to %q, want POST %s (all: %v)", p, tc.wantPath, paths)
				}
			}
		})
	}
}

// The gate: OTEL_AUDIT_LOGS_ENABLED wins over OTEL_LOGS_ENABLED, which wins over OTEL_ENABLED.
func TestLogsEnabled_Precedence(t *testing.T) {
	cases := []struct {
		name                string
		master, logs, audit string
		want                bool
	}{
		{"nothing set", "", "", "", false},
		{"master only", "true", "", "", true},
		{"audit only", "", "", "true", true},
		{"audit off beats master on", "true", "", "false", false},
		{"audit on beats logs off", "", "false", "true", true},
		{"logs off beats master on", "true", "false", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(EnvEnabled, c.master)
			t.Setenv(EnvLogsEnabled, c.logs)
			t.Setenv(EnvAuditLogsEnabled, c.audit)
			if got := logsEnabled(); got != c.want {
				t.Fatalf("logsEnabled() = %v, want %v", got, c.want)
			}
		})
	}
}

const planted = "planted-secret-value-7f3a"

// The reason is named from the kind of error, never from its text: the text of an HTTP answer carries the endpoint
// URL and the response body.
func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "connection_refused"},
		{"timeout", context.DeadlineExceeded, "timeout"},
		{"dns", &net.DNSError{Err: "no such host", Name: "collector.example"}, "name_not_resolved"},
		{"answer", fmt.Errorf("failed to send logs to http://c.example/v1/logs: 404 Not Found (body: %s)", planted), "http_404"},
		{"temporary", fmt.Errorf("retry-able request failure: body: %s", planted), "temporary_status"},
		{"other", fmt.Errorf("something %s", planted), "other"},
	}
	for _, c := range cases {
		got := Classify(c.err)
		if got.Code != c.code {
			t.Errorf("%s: code %q, want %q", c.name, got.Code, c.code)
		}
		if strings.Contains(got.Code+got.Text, planted) || strings.Contains(got.Text, "c.example") {
			t.Errorf("%s: the reason carries the value or the endpoint: %q", c.name, got.Text)
		}
	}
	// control: the check can fail - the raw error text does carry both
	raw := fmt.Errorf("failed to send logs to http://c.example/v1/logs: 404 Not Found (body: %s)", planted).Error()
	if !strings.Contains(raw, planted) || !strings.Contains(raw, "c.example") {
		t.Fatal("control: the raw error should carry the planted value and the endpoint")
	}
}

// Lost records are counted every time; the notice is said once per period and says how many were lost since the last.
func TestReporter_CountsAllSaysOncePerPeriod(t *testing.T) {
	var said []string
	counted := 0
	clock := time.Unix(1000, 0)
	r := NewReporter(func(m string) { said = append(said, m) }, 10*time.Minute, func() time.Time { return clock },
		func(n int, _ Failure) { counted += n })
	why := Failure{"connection_refused", "connection refused"}
	for i := 0; i < 50; i++ {
		r(10, why)
	}
	if counted != 500 || len(said) != 1 {
		t.Fatalf("500 records in 50 batches: counted %d, said %d times", counted, len(said))
	}
	if !strings.Contains(said[0], "connection refused") || !strings.Contains(said[0], "10 records lost") {
		t.Fatalf("first notice: %q", said[0])
	}
	clock = clock.Add(11 * time.Minute)
	r(5, why)
	if len(said) != 2 || !strings.Contains(said[1], "495 records lost") {
		t.Fatalf("second notice after the period (49 batches of 10 plus 5 since the last notice): %v", said)
	}
}

// A failed log export is said once by the reporter (as audit records lost) and the process-wide handler stays silent
// about it; a failed trace export gets its own sentence, which says traces and not audit records.
func TestHandler_TellsLogsFromTraces(t *testing.T) {
	var said []string
	h := ExportErrorHandler(func(m string) { said = append(said, m) }, 10*time.Minute, time.Now)
	h(&Reported{Err: io.EOF})
	if len(said) != 0 {
		t.Fatalf("a failed log export was also said as a trace failure: %v", said)
	}
	for i := 0; i < 100; i++ {
		h(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED})
	}
	if len(said) != 1 || !strings.HasPrefix(said[0], "traces are not reaching") || strings.Contains(said[0], "audit") {
		t.Fatalf("100 trace failures: %v", said)
	}
}

// The real exporter against a collector that answers 404 with a body carrying a planted value: records are lost,
// counted, said once with the reason, and neither the value nor the endpoint is in the notice.
func TestAnswerWithBody_ReasonOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(planted))
	}))
	defer srv.Close()
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvLogsEnabled, "")
	t.Setenv(EnvAuditLogsEnabled, "true")
	t.Setenv(EnvOTLPLogsEndpoint, "")
	t.Setenv(EnvOTLPEndpoint, srv.URL)

	var mu sync.Mutex
	var said []string
	counted := map[string]int{}
	rep := NewReporter(func(m string) { mu.Lock(); said = append(said, m); mu.Unlock() }, 10*time.Minute, time.Now,
		func(n int, w Failure) { mu.Lock(); counted[w.Code] += n; mu.Unlock() })
	var handled []string
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { mu.Lock(); handled = append(handled, err.Error()); mu.Unlock() }))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lp, shutdown, err := Setup(ctx, "test", rep)
	if err != nil || lp == nil {
		t.Fatalf("Setup: %v", err)
	}
	for i := 0; i < 20; i++ {
		var rec otellog.Record
		rec.SetBody(attribute.StringValue("probe"))
		lp.Logger("test").Emit(ctx, rec)
	}
	time.Sleep(1500 * time.Millisecond)
	_ = shutdown(ctx)
	mu.Lock()
	defer mu.Unlock()
	if counted["http_404"] != 20 {
		t.Fatalf("lost records counted: %v", counted)
	}
	if len(said) != 1 || !strings.Contains(said[0], "HTTP 404") {
		t.Fatalf("notice: %v", said)
	}
	all := strings.Join(said, "\n") + strings.Join(handled, "\n")
	if strings.Contains(all, planted) || strings.Contains(all, srv.URL) {
		t.Fatalf("the notice or the handler text carries the response body or the endpoint: %s", all)
	}
}

// No collector at all (nothing listens on the endpoint): the records are counted as lost with the reason, and the
// notice is said once for the whole burst, not once per record.
func TestNoCollector_SaysItOnce(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // the port is now closed

	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvLogsEnabled, "")
	t.Setenv(EnvAuditLogsEnabled, "true")
	t.Setenv(EnvOTLPLogsEndpoint, "")
	t.Setenv(EnvOTLPEndpoint, "http://"+addr)

	var mu sync.Mutex
	var said []string
	counted := 0
	rep := NewReporter(func(m string) { mu.Lock(); said = append(said, m); mu.Unlock() }, 10*time.Minute, time.Now,
		func(n int, _ Failure) { mu.Lock(); counted += n; mu.Unlock() })
	var handlerSaid []string
	otel.SetErrorHandler(ExportErrorHandler(func(m string) { mu.Lock(); handlerSaid = append(handlerSaid, m); mu.Unlock() }, 10*time.Minute, time.Now))

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	lp, shutdown, err := Setup(ctx, "test", rep)
	if err != nil || lp == nil {
		t.Fatalf("Setup: lp %v, err %v", lp != nil, err)
	}
	for i := 0; i < 200; i++ {
		var rec otellog.Record
		rec.SetBody(attribute.StringValue("probe"))
		lp.Logger("test").Emit(ctx, rec)
		if i%50 == 49 {
			time.Sleep(1500 * time.Millisecond) // past the batch interval (1 s): each burst is exported, and fails, on its own
		}
	}
	time.Sleep(1500 * time.Millisecond)
	_ = shutdown(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(said) != 1 || !strings.Contains(said[0], "connection refused") || !strings.Contains(said[0], "audit records") {
		t.Fatalf("200 records with no collector: said %d times: %v", len(said), said)
	}
	if counted != 200 {
		t.Fatalf("records counted as lost: %d, want 200", counted)
	}
	if len(handlerSaid) != 0 {
		t.Fatalf("the process-wide handler said something about audit failures: %v", handlerSaid)
	}
}
