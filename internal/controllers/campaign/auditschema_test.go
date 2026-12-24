package campaign

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// TestRecordsPassAuditschema drives every emit site, in every shape, through
// the OTLP/HTTP exporter the controller ships with, to a stand-in collector.
// What reaches the collector is turned into OTLP/JSON and checked by the
// schema's own CLI, `auditschema check -writer controller` (the tool directive
// in go.mod pins it to the audit library version this module builds with).
//
// A control proves the instrument: the same file without user.name on one
// record must fail the check.
func TestRecordsPassAuditschema(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("go is required in CI to run auditschema")
		}
		t.Skip("go not on PATH")
	}

	col := &collector{}
	srv := httptest.NewServer(col)
	defer srv.Close()
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL+"/v1/logs"))
	if err != nil {
		t.Fatal(err)
	}
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(exp)))
	defer func() { _ = lp.Shutdown(context.Background()) }()
	logger := lp.Logger(auditing.Scope)

	failing := func(match func(client.Object) bool) *interceptor.Funcs {
		fail := func(obj client.Object) error {
			return upstreamErr(schema.GroupResource{Resource: "objects"}, obj.GetName())
		}
		return &interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if match(obj) {
					return fail(obj)
				}
				return c.Create(ctx, obj, opts...)
			},
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if match(obj) {
					return fail(obj)
				}
				return c.Update(ctx, obj, opts...)
			},
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if match(obj) {
					return fail(obj)
				}
				return c.Delete(ctx, obj, opts...)
			},
		}
	}
	none := func(client.Object) bool { return false }
	ctx := context.Background()
	scenarios := []struct {
		name  string
		funcs *interceptor.Funcs
		want  int // records
		run   func(t *testing.T, f *auditFixture)
	}{
		// snapshot; 3 deletes + 1 update + 1 denied + evidence + 7 decisions (one per grant); 2 kept.
		{"close then remove", failing(none), 1 + 6 + 7 + 2, func(t *testing.T, f *auditFixture) {
			cr := auditCampaign()
			if err := f.e.Update(ctx, cr); err != nil {
				t.Fatal(err)
			}
			f.revokeAll(t, cr)
			if err := f.e.Update(ctx, cr); err != nil {
				t.Fatal(err)
			}
			if err := f.e.Delete(ctx, cr); err != nil {
				t.Fatal(err)
			}
		}},
		{"snapshot fails", failing(func(o client.Object) bool { return strings.HasSuffix(o.GetName(), "-snapshot") }), 1,
			func(t *testing.T, f *auditFixture) { _ = f.e.Update(ctx, auditCampaign()) }},
		// snapshot; 3 failed deletes + 1 update; the campaign does not close.
		{"deletes fail", failing(func(o client.Object) bool {
			_, ok := map[string]bool{"solo": true, "team": true, "org": true}[o.GetName()]
			return ok
		}), 1 + 3 + 1,
			func(t *testing.T, f *auditFixture) {
				cr := auditCampaign()
				_ = f.e.Update(ctx, cr)
				f.revokeAll(t, cr)
				_ = f.e.Update(ctx, cr)
			}},
		// snapshot; 3 deletes + 1 failed update + 1 denied + evidence + 7 decisions.
		{"update refused", failing(func(o client.Object) bool { return o.GetName() == "shared" }), 1 + 6 + 7,
			func(t *testing.T, f *auditFixture) {
				cr := auditCampaign()
				_ = f.e.Update(ctx, cr)
				f.revokeAll(t, cr)
				_ = f.e.Update(ctx, cr)
			}},
		// snapshot; 3 deletes + 1 update + failed evidence. The denial is
		// recorded when the campaign does close, on the retry.
		{"evidence fails", failing(func(o client.Object) bool { return strings.HasSuffix(o.GetName(), "-evidence") }), 1 + 5,
			func(t *testing.T, f *auditFixture) {
				cr := auditCampaign()
				_ = f.e.Update(ctx, cr)
				f.revokeAll(t, cr)
				_ = f.e.Update(ctx, cr)
			}},
	}
	want := 0
	for _, s := range scenarios {
		before := col.count()
		f := newAuditFixture(t, logger, s.funcs)
		s.run(t, f)
		if got := col.count() - before; got != s.want {
			t.Fatalf("%s: %d record(s) reached the collector, want %d", s.name, got, s.want)
		}
		want += s.want
	}

	dir := t.TempDir()
	good := filepath.Join(dir, "records.json")
	writeJSON(t, good, col.merged(""))
	out, code := auditschema(t, gobin, good)
	if code != 0 || !strings.Contains(out, "0 of "+strconv.Itoa(want)+" record(s) break schema 1 for writer controller") {
		t.Fatalf("auditschema check exit %d, want 0 over %d records:\n%s", code, want, out)
	}
	t.Logf("auditschema: %s", strings.TrimSpace(out))

	bad := filepath.Join(dir, "control.json")
	writeJSON(t, bad, col.merged(audit.KeyUserName))
	out, code = auditschema(t, gobin, bad)
	if code != 1 || !strings.Contains(out, "record 0: "+audit.KeyUserName+": missing") {
		t.Fatalf("control: auditschema check exit %d, want 1 naming %s missing:\n%s", code, audit.KeyUserName, out)
	}
	t.Logf("auditschema, control: %s", strings.ReplaceAll(strings.TrimSpace(out), "\n", " | "))
}

// collector is a stand-in OTLP/HTTP logs endpoint that keeps every request.
type collector struct {
	mu   sync.Mutex
	reqs []*collogspb.ExportLogsServiceRequest
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	req := &collogspb.ExportLogsServiceRequest{}
	if err := proto.Unmarshal(body, req); err != nil {
		http.Error(w, "decode", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	c.reqs = append(c.reqs, req)
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-protobuf")
	_, _ = w.Write(nil)
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.reqs {
		for _, rl := range r.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				n += len(sl.LogRecords)
			}
		}
	}
	return n
}

// merged is every request received as one ExportLogsServiceRequest, with
// drop removed from the first record when set (the control).
func (c *collector) merged(drop string) *collogspb.ExportLogsServiceRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := &collogspb.ExportLogsServiceRequest{}
	for _, r := range c.reqs {
		out.ResourceLogs = append(out.ResourceLogs, proto.Clone(r).(*collogspb.ExportLogsServiceRequest).ResourceLogs...)
	}
	if drop != "" {
		lr := out.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		kept := lr.Attributes[:0]
		for _, kv := range lr.Attributes {
			if kv.Key != drop {
				kept = append(kept, kv)
			}
		}
		lr.Attributes = kept
	}
	return out
}

func writeJSON(t *testing.T, path string, req *collogspb.ExportLogsServiceRequest) {
	t.Helper()
	b, err := protojson.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// auditschema runs `go tool auditschema check -writer controller path`.
func auditschema(t *testing.T, gobin, path string) (string, int) {
	t.Helper()
	var buf bytes.Buffer
	cmd := exec.Command(gobin, "tool", "auditschema", "check", "-writer", string(audit.WriterController), path)
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return buf.String(), ee.ExitCode()
	}
	if err != nil {
		t.Fatalf("run auditschema: %v\n%s", err, buf.String())
	}
	return buf.String(), 0
}
