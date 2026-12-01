package logging

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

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
