package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/metric"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// The emit sites of this controller, tested through the real OTel Logs SDK
// against audit schema v1 (writer class controller).
//
// Every value a site can see carries a sentinel: the reviewer and the
// decision comment (identity and a token-shaped string), and every error the
// apiserver answers with (both again, in its message). Neither may reach the
// body or any attribute. The revoked subject is a third sentinel, which may
// appear in krateo.audit.affected_user.name and nowhere else.
const (
	testActor        = "system:serviceaccount:krateo-system:access-review"
	sentinelAffected = "sentinel-affected-user-6b1d"
	sentinelIdentity = "sentinel-reviewer-identity-9c4e"
	sandboxNS        = "tenant-a" // labelled krateo.io/purpose=preview-sandbox
	testCampaignUID  = "uid-campaign-q4"
)

// sentinelToken is token-shaped (a JWT's three base64url segments). It is
// built at run time so that no token-shaped literal sits in the source for
// the secret scanners to flag.
var sentinelToken = jwtShaped("sentinel-token")

func jwtShaped(s string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(s)) + "." + enc([]byte("signature-"+s))
}

// upstreamErr is what the apiserver answers in a failure arm: its message
// carries both sentinels, as an upstream error text can.
func upstreamErr(gr schema.GroupResource, name string) error {
	return apierrors.NewForbidden(gr, name,
		errors.New("refused for "+sentinelIdentity+" bearing "+sentinelToken))
}

// The closed set of record bodies.
var bodies = map[string]bool{
	bodySnapshotRecorded: true, bodySnapshotFailed: true,
	bodyEvidenceRecorded: true, bodyEvidenceFailed: true,
	bodyGrantRevoked: true, bodyRevokeFailed: true, bodyRevokeDenied: true,
	"": true, // the kept deletion: the reason is krateo.audit.denial_reason, not the body
}

type auditFixture struct {
	e      *external
	rec    *audittest.Recorder // nil when the fixture emits elsewhere
	spans  *tracetest.SpanRecorder
	meters *sdkmetric.ManualReader
}

// newAuditFixture seeds, in the preview-sandbox namespace tenant-a and at
// cluster scope:
//
//	solo     RoleBinding view               the affected user           -> delete
//	shared   RoleBinding editor (rebindable) the affected user, keeper   -> update
//	locked   RoleBinding locked (not rebindable) the affected user, keeper -> denied
//	team     RoleBinding view               Group team                  -> delete, no affected user
//	org      ClusterRoleBinding org-admin   the affected user           -> delete (cluster-scoped)
//
// logger is nil for an audittest Recorder, or the logger of another provider.
func newAuditFixture(t *testing.T, logger otellog.Logger, funcs *interceptor.Funcs) *auditFixture {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, campaignv1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	user := func(n string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.UserKind, Name: n} }
	rb := func(name, role string, subs ...rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: sandboxNS, UID: types.UID("uid-" + name)},
			Subjects:   subs,
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: role},
		}
	}
	objs := []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: sandboxNS,
			Labels: map[string]string{auditing.PreviewLabel: auditing.PreviewLabelValue}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testStorageNS}},
		rb("solo", "view", user(sentinelAffected)),
		rb("shared", "editor", user(sentinelAffected), user("keeper")),
		rb("locked", "locked", user(sentinelAffected), user("keeper")),
		rb("team", "view", rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "team"}),
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "org", UID: "uid-org"},
			Subjects:   []rbacv1.Subject{user(sentinelAffected)},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "org-admin"},
		},
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).
		WithStatusSubresource(&campaignv1alpha1.AccessReviewCampaign{})
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	kube := b.Build()

	f := &auditFixture{
		spans:  tracetest.NewSpanRecorder(),
		meters: sdkmetric.NewManualReader(),
	}
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(f.meters))
	if logger == nil {
		f.rec = audittest.NewRecorder(t)
		logger = f.rec.Logger(auditing.Scope)
	}
	rebind, err := newRebindPolicy([]string{"editor"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.e = &external{
		kube:     kube,
		nsReader: kube,
		log:      logging.NewNopLogger(),
		rec:      plumbingevent.NewNopRecorder(),
		audit:    auditing.NewEmitter(logger, testActor, mp),
		excluded: mustExcluded(t, mp),
		tracer:   sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(f.spans)).Tracer(tracerName),
		now:      time.Now,
		rebind:   rebind,
	}
	return f
}

func auditCampaign() *campaignv1alpha1.AccessReviewCampaign {
	return &campaignv1alpha1.AccessReviewCampaign{
		ObjectMeta: metav1.ObjectMeta{Name: "q4-review", UID: testCampaignUID, Generation: 3},
		Spec: campaignv1alpha1.AccessReviewCampaignSpec{
			Scope: campaignv1alpha1.CampaignScope{
				Namespaces:                 []string{sandboxNS},
				IncludeClusterRoleBindings: true,
			},
			Reviewers:        []campaignv1alpha1.ReviewerAssignment{{Name: sentinelIdentity}},
			StorageNamespace: testStorageNS,
		},
	}
}

// snapshot takes the campaign's snapshot and forgets its records.
func (f *auditFixture) snapshot(t *testing.T, cr *campaignv1alpha1.AccessReviewCampaign) {
	t.Helper()
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if _, err := f.e.Observe(context.Background(), cr); err != nil {
		t.Fatalf("observe: %v", err)
	}
	if f.rec != nil {
		f.rec.Reset()
	}
}

// revokeAll decides every grant of the snapshot, Revoke but for the keeper's
// (Approve), by the reviewer sentinel, with the token sentinel in the comment.
func (f *auditFixture) revokeAll(t *testing.T, cr *campaignv1alpha1.AccessReviewCampaign) {
	t.Helper()
	_, grants, err := f.e.getSnapshot(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	now := metav1.Now()
	for _, g := range grants {
		decision := campaignv1alpha1.DecisionRevoke
		if g.SubjectName == "keeper" {
			decision = campaignv1alpha1.DecisionApprove // shared and locked keep a subject
		}
		cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{
			GrantID: g.ID, Decision: decision,
			ReviewedBy: sentinelIdentity, ReviewedAt: &now, Comment: "token " + sentinelToken,
		})
	}
}

// close takes the snapshot, revokes every grant and runs the pass that
// applies the revocations and emits the evidence.
func (f *auditFixture) close(t *testing.T) (*campaignv1alpha1.AccessReviewCampaign, error) {
	t.Helper()
	cr := auditCampaign()
	f.snapshot(t, cr)
	f.revokeAll(t, cr)
	return cr, f.e.Update(context.Background(), cr)
}

// pick returns the records of action with the given verb and outcome.
func pick(recs []sdklog.Record, action, verb, outcome string) []sdklog.Record {
	var out []sdklog.Record
	for _, r := range recs {
		a := attrMap(r)
		if a[audit.KeyAction] == action && a[audit.KeyVerb] == verb && a[audit.KeyOutcome] == outcome {
			out = append(out, r)
		}
	}
	return out
}

func attrMap(r sdklog.Record) map[string]string {
	out := map[string]string{}
	for _, kv := range audittest.Attributes(r) {
		out[string(kv.Key)] = kv.Value.Emit()
	}
	return out
}

// assertRecords is every arm's check, on each record of a site:
//   - it conforms to schema v1 for writer class controller, and the checker
//     reports each required key missing once it is taken out (the falsifier);
//   - its actor is the controller's ServiceAccount;
//   - its body is one of the closed set, and neither the identity nor the
//     token sentinel appears in the body or in any attribute; the affected
//     user appears in krateo.audit.affected_user.name only;
//   - it was emitted under a span that ended marked krateo.audit.recorded.
func (f *auditFixture) assertRecords(t *testing.T, recs []sdklog.Record, want int) {
	t.Helper()
	if len(recs) != want {
		t.Fatalf("got %d record(s), want %d", len(recs), want)
	}
	marked := map[trace.SpanID]bool{}
	for _, s := range f.spans.Ended() {
		for _, kv := range s.Attributes() {
			if kv.Key == audit.SpanKeyRecorded && kv.Value.AsBool() {
				marked[s.SpanContext().SpanID()] = true
			}
		}
	}
	for i, r := range recs {
		audittest.AssertConformant(t, audit.WriterController, r)
		audittest.AssertRequiredKeysDetected(t, audit.WriterController, r)
		audittest.AssertEnumsDetected(t, audit.WriterController, r)

		attrs := attrMap(r)
		// cause_ref (audit v0.5.0): the campaign reconciled, at its generation.
		if attrs[audit.KeyCauseResource] != "accessreviewcampaigns" || attrs[audit.KeyCauseUID] != testCampaignUID ||
			attrs[audit.KeyCauseGeneration] == "" || attrs[audit.KeyCauseName] == "" {
			t.Errorf("record %d: cause_ref resource %q uid-is-campaign %v generation %q",
				i, attrs[audit.KeyCauseResource], attrs[audit.KeyCauseUID] == testCampaignUID, attrs[audit.KeyCauseGeneration])
		}
		if _, ok := attrs[audit.KeyCauseNamespace]; ok {
			t.Errorf("record %d: the campaign is cluster-scoped, but cause_ref names a namespace", i)
		}
		if attrs[audit.KeyUserName] != testActor {
			t.Errorf("record %d: user.name is not the controller's ServiceAccount", i)
		}
		body := r.Body().AsString()
		if !bodies[body] {
			t.Errorf("record %d: body is not in the closed set", i)
		}
		for _, s := range []string{sentinelIdentity, sentinelToken, sentinelAffected} {
			if strings.Contains(body, s) {
				t.Errorf("record %d: a sentinel reached the body", i)
			}
		}
		for k, v := range attrs {
			if strings.Contains(v, sentinelIdentity) || strings.Contains(v, sentinelToken) {
				t.Errorf("record %d: a sentinel reached attribute %s", i, k)
			}
			if strings.Contains(v, sentinelAffected) && k != audit.KeyAffectedUser {
				t.Errorf("record %d: the affected user reached attribute %s", i, k)
			}
		}
		if !marked[r.SpanID()] {
			t.Errorf("record %d: its span did not end marked %s", i, audit.SpanKeyRecorded)
		}
	}
	f.assertNoUnattachedMarker(t)
}

// assertNoUnattachedMarker: no emit of this writer missed its span.
func (f *auditFixture) assertNoUnattachedMarker(t *testing.T) {
	t.Helper()
	if n := f.counter(t, audit.MetricRecordedMarkerUnattached, nil); n != 0 {
		t.Errorf("%s = %d, want 0", audit.MetricRecordedMarkerUnattached, n)
	}
}

// counter sums the data points of an int64 counter whose attributes include
// match.
func (f *auditFixture) counter(t *testing.T, name string, match map[string]string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := f.meters.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, want an int64 sum", name, m.Data)
			}
		points:
			for _, dp := range sum.DataPoints {
				for k, v := range match {
					if got, ok := dp.Attributes.Value(attribute.Key(k)); !ok || got.AsString() != v {
						continue points
					}
				}
				n += dp.Value
			}
		}
	}
	return n
}

func (f *auditFixture) excludedCount(t *testing.T, action, reason string) int64 {
	return f.counter(t, auditing.MetricExcluded, map[string]string{audit.KeyAction: action, "reason": reason})
}

// --- campaign.snapshot -----------------------------------------------------

func TestAuditSnapshotSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if err := f.e.Update(context.Background(), auditCampaign()); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionSnapshot, verbCreate, audit.OutcomeSuccess)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyPreview] != "false" || a[audit.KeyObjectResource] != "configmaps" {
		t.Errorf("snapshot record: preview %q resource %q, want false configmaps", a[audit.KeyPreview], a[audit.KeyObjectResource])
	}
}

func TestAuditSnapshotFailure(t *testing.T) {
	f := newAuditFixture(t, nil, &interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return upstreamErr(schema.GroupResource{Resource: "configmaps"}, obj.GetName())
		},
	})
	if err := f.e.Update(context.Background(), auditCampaign()); err == nil {
		t.Fatal("snapshot succeeded, want the injected failure")
	}
	recs := pick(f.rec.Records(), auditActionSnapshot, verbCreate, audit.OutcomeFailure)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyHTTPStatusCode] != "403" {
		t.Errorf("status code = %q, want the apiserver's 403", a[audit.KeyHTTPStatusCode])
	}
}

// --- revoke.binding --------------------------------------------------------

func TestAuditRevokeDeleteSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeSuccess)
	f.assertRecords(t, recs, 3) // solo, team, org
	got := map[string]map[string]string{}
	for _, r := range recs {
		a := attrMap(r)
		got[a[audit.KeyObjectName]] = a
	}
	if a := got["solo"]; a[audit.KeyAffectedUser] != sentinelAffected || a[audit.KeyPreview] != "true" || a[audit.KeyObjectUID] != "uid-solo" {
		t.Errorf("solo: affected user set %v, preview %q, uid %q; want the subject, true (sandbox), uid-solo",
			a[audit.KeyAffectedUser] == sentinelAffected, a[audit.KeyPreview], a[audit.KeyObjectUID])
	}
	if a := got["team"]; a[audit.KeyAffectedUser] != "" {
		t.Error("team: a Group grant names an affected user")
	}
	if a := got["org"]; a[audit.KeyPreview] != "false" || a[audit.KeyNamespace] != "" || a[audit.KeyObjectResource] != "clusterrolebindings" {
		t.Errorf("org: preview %q namespace %q resource %q, want false, none, clusterrolebindings",
			a[audit.KeyPreview], a[audit.KeyNamespace], a[audit.KeyObjectResource])
	}
}

func TestAuditRevokeDeleteFailure(t *testing.T) {
	f := newAuditFixture(t, nil, &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			return upstreamErr(schema.GroupResource{Group: rbacGroup, Resource: "rolebindings"}, obj.GetName())
		},
	})
	if _, err := f.close(t); err == nil {
		t.Fatal("close succeeded, want the injected delete failures")
	}
	f.assertRecords(t, pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeFailure), 3)
	if n := len(pick(f.rec.Records(), auditActionEvidence, verbCreate, audit.OutcomeSuccess)); n != 0 {
		t.Fatalf("the campaign closed over failed revocations (%d evidence record)", n)
	}
}

func TestAuditRevokeUpdateSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionRevoke, verbUpdate, audit.OutcomeSuccess)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyObjectName] != "shared" || a[audit.KeyAffectedUser] != sentinelAffected || a[audit.KeyObjectResourceVersion] == "" {
		t.Errorf("update record: object %q, affected user set %v, resourceVersion %q", a[audit.KeyObjectName],
			a[audit.KeyAffectedUser] == sentinelAffected, a[audit.KeyObjectResourceVersion])
	}
}

// A refused update is a failure record with the apiserver's code. It is not
// also recorded as denied when the campaign closes: the controller did not
// decline it.
func TestAuditRevokeUpdateFailure(t *testing.T) {
	f := newAuditFixture(t, nil, &interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			return upstreamErr(schema.GroupResource{Group: rbacGroup, Resource: "rolebindings"}, obj.GetName())
		},
	})
	if _, err := f.close(t); err != nil {
		t.Fatal(err) // Forbidden is left to a human: the campaign closes
	}
	recs := pick(f.rec.Records(), auditActionRevoke, verbUpdate, audit.OutcomeFailure)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyObjectName] != "shared" || a[audit.KeyHTTPStatusCode] != "403" {
		t.Errorf("failure record: object %q status %q, want shared 403", a[audit.KeyObjectName], a[audit.KeyHTTPStatusCode])
	}
	for _, r := range pick(f.rec.Records(), auditActionRevoke, verbUpdate, audit.OutcomeDenied) {
		if attrMap(r)[audit.KeyObjectName] == "shared" {
			t.Error("the apiserver's refusal is also recorded as the controller's own denial")
		}
	}
}

// A revocation the controller declines (the role is not rebindable) is one
// denied record, written once, when the campaign closes.
func TestAuditRevokeDenied(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionRevoke, verbUpdate, audit.OutcomeDenied)
	f.assertRecords(t, recs, 1)
	a := attrMap(recs[0])
	if a[audit.KeyObjectName] != "locked" || a[audit.KeyAffectedUser] != sentinelAffected || recs[0].Body().AsString() != bodyRevokeDenied {
		t.Errorf("denied record: object %q, affected user set %v, body %q", a[audit.KeyObjectName],
			a[audit.KeyAffectedUser] == sentinelAffected, recs[0].Body().AsString())
	}
	if _, ok := a[audit.KeyHTTPStatusCode]; ok {
		t.Error("a write the controller declined carries a status code")
	}
}

// --- campaign.evidence -----------------------------------------------------

func TestAuditEvidenceSuccess(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionEvidence, verbCreate, audit.OutcomeSuccess)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyObjectName] != "q4-review-evidence" {
		t.Errorf("evidence record names %q", a[audit.KeyObjectName])
	}
	// campaign.close is retired: closing is this one create.
	for _, r := range f.rec.Records() {
		if attrMap(r)[audit.KeyAction] == "campaign.close" {
			t.Fatal("a campaign.close record is still written")
		}
	}
}

func TestAuditEvidenceFailure(t *testing.T) {
	f := newAuditFixture(t, nil, &interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if strings.HasSuffix(obj.GetName(), "-evidence") {
				return upstreamErr(schema.GroupResource{Resource: "configmaps"}, obj.GetName())
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	if _, err := f.close(t); err == nil {
		t.Fatal("close succeeded, want the injected evidence failure")
	}
	f.assertRecords(t, pick(f.rec.Records(), auditActionEvidence, verbCreate, audit.OutcomeFailure), 1)
}

// --- campaign.remove: the kept-deletion arm --------------------------------

func TestAuditRemoveKeepsSnapshotAndEvidence(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr, err := f.close(t)
	if err != nil {
		t.Fatal(err)
	}
	f.rec.Reset()
	if err := f.e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionRemove, verbDelete, audit.OutcomeDenied)
	f.assertRecords(t, recs, 2)
	for _, r := range recs {
		a := attrMap(r)
		if r.Body().AsString() != "" || a[audit.KeyDenialReason] != audit.DenialReasonKeptResourcePolicy {
			t.Errorf("kept deletion: body %q, denial_reason %q; want no body and %q", r.Body().AsString(), a[audit.KeyDenialReason], audit.DenialReasonKeptResourcePolicy)
		}
		if _, ok := a[audit.KeyHTTPMethod]; ok {
			t.Error("a kept deletion sent no request, but carries http.request.method")
		}
	}
	if n := len(f.rec.Records()); n != 2 {
		t.Fatalf("Delete wrote %d records, want only the 2 kept-deletion records", n)
	}
}

// Before the snapshot, nothing is kept, so nothing is recorded.
func TestAuditRemoveBeforeSnapshotRecordsNothing(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if err := f.e.Delete(context.Background(), auditCampaign()); err != nil {
		t.Fatal(err)
	}
	if n := len(f.rec.Records()); n != 0 {
		t.Fatalf("got %d records, want 0", n)
	}
}

// --- the excluded-writes predicate ------------------------------

// A reconcile that changes nothing writes no record, and the excluded-writes
// counter says so.
func TestAuditUnchangedReconcileWritesNothingAndCounts(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr, err := f.close(t)
	if err != nil {
		t.Fatal(err)
	}
	f.rec.Reset()
	before := f.excludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged)
	obs, err := f.e.Observe(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	if !obs.ResourceUpToDate {
		t.Fatal("a closed campaign is not up to date")
	}
	if n := len(f.rec.Records()); n != 0 {
		t.Fatalf("an unchanged reconcile wrote %d records", n)
	}
	if got := f.excludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); got != before+1 {
		t.Fatalf("excluded{reconcile,unchanged} = %d, want %d", got, before+1)
	}
}

// A revocation already in effect (the binding deleted by someone else) writes
// nothing, so it is counted, not recorded.
func TestAuditRevocationAlreadyAppliedCounts(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	f.snapshot(t, cr)
	f.revokeAll(t, cr)
	if err := f.e.kube.Delete(context.Background(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "solo", Namespace: sandboxNS}}); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.rec.Records() {
		if a := attrMap(r); a[audit.KeyObjectName] == "solo" && a[audit.KeyAction] != audit.ActionCampaignDecide {
			t.Fatal("a revocation already in effect was recorded")
		}
	}
	if got := f.excludedCount(t, auditActionRevoke, auditing.ReasonAlreadyApplied); got != 1 {
		t.Fatalf("excluded{revoke.binding,already_applied} = %d, want 1", got)
	}
}

// --- the actor -------------------------------------------------------------

// With the downward API unset (a local run), the Emitter names no actor and
// every record is marked incomplete=actor, never attributed to a guess.
func TestAuditWithoutActorIsMarkedIncomplete(t *testing.T) {
	t.Setenv(audit.EnvPodNamespace, "")
	rec := audittest.NewRecorder(t)
	f := newAuditFixture(t, nil, nil)
	f.e.audit = auditing.NewEmitter(rec.Logger(auditing.Scope), audit.ControllerActor(), nil)
	if err := f.e.Update(context.Background(), auditCampaign()); err != nil {
		t.Fatal(err)
	}
	r := rec.Only(t)
	if a := attrMap(r); !strings.Contains(a[audit.KeyIncomplete], "actor") || a[audit.KeyUserName] != "" {
		t.Fatalf("incomplete %q, user.name set %v: want marked actor and no user.name", a[audit.KeyIncomplete], a[audit.KeyUserName] != "")
	}
	// The gap is the actor and nothing else.
	for _, v := range audit.CheckRecord(audit.WriterController, r.EventName(), audittest.Attributes(r)) {
		if v.Key != audit.KeyUserName && v.Key != audit.KeyActorClass {
			t.Errorf("unexpected violation %v", v)
		}
	}
}

func TestActorFromTheDownwardAPI(t *testing.T) {
	t.Setenv(audit.EnvPodNamespace, "krateo-system")
	t.Setenv(audit.EnvPodServiceAccount, "access-review")
	if got := audit.ControllerActor(); got != testActor {
		t.Fatalf("Actor() = %q, want %q", got, testActor)
	}
	t.Setenv(audit.EnvPodServiceAccount, "")
	if got := audit.ControllerActor(); got != "" {
		t.Fatalf("Actor() = %q with no ServiceAccount, want empty", got)
	}
}

func mustExcluded(t *testing.T, mp metric.MeterProvider) *auditing.Excluded {
	t.Helper()
	x, err := auditing.NewExcluded(mp)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// --- audit v0.6.0 ------------------------------------------------------------

// canonicalC1 builds form c1 of a ConfigMap independently of the library: its
// data and binaryData (null members dropped, so empty maps vanish), no
// authorization annotation set here, keys sorted, no whitespace, no HTML
// escaping; "c1:" and the hex SHA-256.
func canonicalC1(t *testing.T, cm *corev1.ConfigMap) string {
	t.Helper()
	content := map[string]any{}
	if len(cm.Data) > 0 {
		content["data"] = cm.Data
	}
	if len(cm.BinaryData) > 0 {
		content["binaryData"] = cm.BinaryData
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(content); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return "c1:" + hex.EncodeToString(sum[:])
}

// The snapshot and evidence creates carry the content hash of the
// ConfigMap written, which matches the canonical form of what the apiserver
// stored; no other record carries one.
func TestAuditContentHashOnConfigMapCreates(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.revokeAll(t, cr)
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if err := f.e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ action, cm string }{
		{auditActionSnapshot, snapshotName(cr)},
		{auditActionEvidence, evidenceName(cr)},
	} {
		recs := pick(f.rec.Records(), c.action, verbCreate, audit.OutcomeSuccess)
		f.assertRecords(t, recs, 1)
		stored := &corev1.ConfigMap{}
		if err := f.e.kube.Get(context.Background(), types.NamespacedName{Namespace: testStorageNS, Name: c.cm}, stored); err != nil {
			t.Fatal(err)
		}
		if got, want := attrMap(recs[0])[audit.KeyObjectContentSHA256], canonicalC1(t, stored); got != want {
			t.Errorf("%s: content_sha256 = %q, want the c1 form of the stored ConfigMap %q", c.action, got, want)
		}
	}
	for _, r := range f.rec.Records() {
		a := attrMap(r)
		if a[audit.KeyVerb] != verbCreate {
			if _, ok := a[audit.KeyObjectContentSHA256]; ok {
				t.Errorf("%s %s carries a content hash: only a create carries one", a[audit.KeyAction], a[audit.KeyVerb])
			}
		}
	}
}

// v0.6.0: no status code on a denied record. Every denied row a full run
// writes carries none, and the emitters drop one a caller passes.
func TestAuditDeniedRecordsCarryNoStatusCode(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr, err := f.close(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	// The emitters themselves, handed a status code with a denial.
	ctx, sp := f.e.span(context.Background(), "probe")
	f.e.emitRevoke(ctx, cr, bindingRef{kind: kindRoleBinding, namespace: sandboxNS, name: "locked", uid: "uid-locked"},
		report.GrantRecord{SubjectKind: rbacv1.UserKind, SubjectName: sentinelAffected}, verbUpdate, audit.OutcomeDenied, 403, bodyRevokeDenied)
	f.e.emitConfigMap(ctx, cr, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: testStorageNS}},
		auditActionSnapshot, verbCreate, audit.OutcomeDenied, 403, bodySnapshotFailed, "")
	sp.End()
	denied := 0
	for _, r := range f.rec.Records() {
		a := attrMap(r)
		if a[audit.KeyOutcome] != audit.OutcomeDenied {
			continue
		}
		denied++
		if _, ok := a[audit.KeyHTTPStatusCode]; ok {
			t.Errorf("%s %s denied carries http.response.status_code", a[audit.KeyAction], a[audit.KeyVerb])
		}
		audittest.AssertConformant(t, audit.WriterController, r)
	}
	if denied < 4 { // the not-rebindable denial, two kept ConfigMaps, the two probes
		t.Fatalf("%d denied records, want at least 4", denied)
	}
}
