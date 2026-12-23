package logging

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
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
			lp, shutdown, err := Setup(ctx, "test")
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

// With no collector every export fails; the notice is said once per period, not once per failure.
func TestExportErrorHandler_SaysItOncePerPeriod(t *testing.T) {
	var said []string
	clock := time.Unix(1000, 0)
	h := ExportErrorHandler(func(m string) { said = append(said, m) }, 10*time.Minute, func() time.Time { return clock })
	for i := 0; i < 500; i++ {
		h(io.EOF)
	}
	if len(said) != 1 || said[0] != FailureNotice {
		t.Fatalf("500 failures in one instant: said %d times: %v", len(said), said)
	}
	clock = clock.Add(9 * time.Minute)
	h(io.EOF)
	if len(said) != 1 {
		t.Fatalf("inside the period it said again: %d", len(said))
	}
	clock = clock.Add(2 * time.Minute)
	h(io.EOF)
	if len(said) != 2 {
		t.Fatalf("after the period it should say again once: %d", len(said))
	}
}

// No collector at all (nothing listens on the endpoint): the controller's pipeline sets up, takes the records and
// fails each export quietly: the notice is said once for the whole burst, not once per record.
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
	otel.SetErrorHandler(ExportErrorHandler(func(m string) { mu.Lock(); said = append(said, m); mu.Unlock() }, 10*time.Minute, time.Now))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lp, shutdown, err := Setup(ctx, "test")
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
	if len(said) != 1 || said[0] != FailureNotice {
		t.Fatalf("200 records with no collector: the notice was said %d times: %v", len(said), said)
	}
}
