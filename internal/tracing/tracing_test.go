package tracing

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
)

func TestTracesEndpointURL(t *testing.T) {
	cases := []struct {
		name    string
		generic string
		traces  string
		want    string
		wantOK  bool
	}{
		{name: "bare base gets the traces path", generic: "http://h:4318", want: "http://h:4318/v1/traces", wantOK: true},
		{name: "root path gets the traces path", generic: "http://h:4318/", want: "http://h:4318/v1/traces", wantOK: true},
		{name: "non-root path is kept", generic: "http://h:4318/custom", want: "http://h:4318/custom", wantOK: true},
		{name: "full traces URL is not double-suffixed", generic: "http://h:4318/v1/traces", want: "http://h:4318/v1/traces", wantOK: true},
		{name: "https base gets the traces path", generic: "https://h:4318", want: "https://h:4318/v1/traces", wantOK: true},
		{name: "traces-specific is verbatim", traces: "http://t:4318", want: "http://t:4318", wantOK: true},
		{name: "traces-specific wins over generic, verbatim", generic: "http://h:4318", traces: "http://t:4318/x", want: "http://t:4318/x", wantOK: true},
		{name: "host-less value is unchanged", generic: "h:4318", want: "h:4318", wantOK: true},
		{name: "nothing set", wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvOTLPEndpoint, tc.generic)
			t.Setenv(EnvOTLPTracesEndpoint, tc.traces)
			got, ok := tracesEndpointURL()
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("tracesEndpointURL() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// TestSetup_SpanReachesTracesPath runs the real Setup + OTLP/HTTP exporter
// against a collector stand-in and asserts where the span batch is POSTed.
func TestSetup_SpanReachesTracesPath(t *testing.T) {
	cases := []struct {
		name     string
		generic  string // path appended to the server URL; "-" leaves it unset
		traces   string // path appended to the server URL; "-" leaves it unset
		wantPath string
	}{
		{name: "generic bare base", generic: "", traces: "-", wantPath: "/v1/traces"},
		{name: "traces-specific wins, verbatim", generic: "", traces: "/custom/traces", wantPath: "/custom/traces"},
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
			t.Setenv(EnvTracingEnabled, "true")
			t.Setenv(EnvOTLPEndpoint, "")
			t.Setenv(EnvOTLPTracesEndpoint, "")
			if tc.generic != "-" {
				t.Setenv(EnvOTLPEndpoint, srv.URL+tc.generic)
			}
			if tc.traces != "-" {
				t.Setenv(EnvOTLPTracesEndpoint, srv.URL+tc.traces)
			}

			prevTP, prevProp := otel.GetTracerProvider(), otel.GetTextMapPropagator()
			t.Cleanup(func() {
				otel.SetTracerProvider(prevTP)
				otel.SetTextMapPropagator(prevProp)
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			shutdown, err := Setup(ctx, "test")
			if err != nil {
				t.Fatalf("Setup: %v", err)
			}
			_, span := otel.Tracer("test").Start(ctx, "probe")
			span.End()
			// Shutdown flushes the batcher, so the export has happened (or
			// failed) by the time it returns.
			if err := shutdown(ctx); err != nil {
				t.Fatalf("shutdown (flush): %v", err)
			}

			mu.Lock()
			defer mu.Unlock()
			want := http.MethodPost + " " + tc.wantPath
			if len(paths) == 0 || paths[0] != want {
				t.Fatalf("collector saw %v, want first request %q", paths, want)
			}
		})
	}
}
