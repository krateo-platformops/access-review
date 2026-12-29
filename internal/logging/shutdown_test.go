package logging

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

// setupWaiting is the real pipeline against h, with n records written and still waiting: the batch interval is an hour.
func setupWaiting(t *testing.T, h http.HandlerFunc, n int) ShutdownFunc {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvLogsEnabled, "")
	t.Setenv(EnvAuditLogsEnabled, "true")
	t.Setenv(EnvOTLPLogsEndpoint, "")
	t.Setenv(EnvOTLPEndpoint, srv.URL)
	t.Setenv("OTEL_BLRP_SCHEDULE_DELAY", "3600000")
	lp, shutdown, err := Setup(context.Background(), "test", nil)
	if err != nil || lp == nil {
		t.Fatalf("Setup: lp %v, err %v", lp != nil, err)
	}
	for range n {
		var rec otellog.Record
		rec.SetBody(attribute.StringValue("probe"))
		lp.Logger("test").Emit(context.Background(), rec)
	}
	return shutdown
}

// Records still waiting are sent by the shutdown, and nothing is reported as left.
func TestShutdown_SendsWhatIsWaiting(t *testing.T) {
	requests := make(chan struct{}, 10)
	shutdown := setupWaiting(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		requests <- struct{}{}
	}, 3)
	if len(requests) != 0 {
		t.Fatal("control: the records were sent before the shutdown")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("%d requests, want 1", len(requests))
	}
}

// An endpoint that accepts the connection and never answers does not hold the shutdown longer than its context, and
// the records left are counted.
func TestShutdown_EndsWithItsContextAndCountsWhatIsLeft(t *testing.T) {
	release := make(chan struct{})
	shutdown := setupWaiting(t, func(http.ResponseWriter, *http.Request) { <-release }, 700) // more than one batch
	// Registered last, so it runs before the server is closed, which waits for the handler.
	t.Cleanup(func() { close(release) })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	begin := time.Now()
	err := shutdown(ctx)
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("the shutdown took %s with a limit of 1s", d)
	}
	var unsent *Unsent
	if !errors.As(err, &unsent) || unsent.Records != 700 {
		t.Fatalf("shutdown: %v, want 700 records left", err)
	}
}
