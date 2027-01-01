//go:build integration

package campaign

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/report"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/trace/noop"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestHeaviestReviewSurvivesARestart runs, on a real apiserver, the largest review the size check allows: every grant
// revoked, every change refused by the apiserver, every comment as long as the definition allows, the endpoint away. The
// controller ends in the middle of the revocations. The next one finds every step again, and every record arrives.
//
// With all those reasons and comments the report of the largest review is too large to be recorded, and the review stays open
// (status.blockedReason). So a second review, half as large, goes through the close as well.
func TestHeaviestReviewSurvivesARestart(t *testing.T) {
	t.Run("the largest", func(t *testing.T) { heaviestReview(t, 100, false) })
	t.Run("the close", func(t *testing.T) { heaviestReview(t, 50, true) })
}

func heaviestReview(t *testing.T, percent int, closes bool) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}
	const storeLimitBytes, nameLength, ns = 1_571_288, 12, "heavy" // the limit is measured by TestLargestReviewFitsTheStore
	env := &envtest.Environment{CRDDirectoryPaths: []string{crdDir(t)}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	cfg.QPS = -1
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, campaignv1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := client.NewWithWatch(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	// As many grants as the size check allows.
	var all []report.GrantRecord
	for i := range 3000 {
		g := report.GrantRecord{BindingKind: kindRoleBinding, Namespace: ns, Name: padded("b", i, nameLength),
			RoleRef:     report.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: "edit"},
			SubjectKind: "User", SubjectName: padded("u", i, nameLength), Reviewer: padded("v", 0, nameLength), ManagedBy: &report.ManagedBy{}}
		g.ID = report.GrantID(g.BindingKind, g.Namespace, g.Name, g.SubjectKind, "", g.SubjectName)
		all = append(all, g)
	}
	size, err := report.CheckSize(report.Evidence{Campaign: "heavy", Title: "t", Reviewers: []string{all[0].Reviewer}, OnExpiry: "Keep",
		SnapshotAt: "2030-01-01T00:00:00Z", ClosedAt: "2030-01-05T10:00:00Z", Deadline: "2030-01-05T10:00:00Z"}, all)
	must(err)
	if size.OK() || size.Fit < 1000 {
		t.Fatalf("control: the size check allows %d", size.Fit)
	}
	grants := all[:size.Fit*percent/100]
	must(plain.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}))
	for _, g := range grants {
		must(plain.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: g.Name, Namespace: ns},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: "edit"},
			Subjects: []rbacv1.Subject{{APIGroup: rbacAPIGroup, Kind: "User", Name: g.SubjectName}}}))
	}

	// The apiserver of the test answers every change of a binding with the refusal of a real one; the process ends at stop.
	updates, stop, ended := 0, len(grants)/2, false
	var storeCalls int
	kube := interceptor.NewClient(plain, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.UpdateOption) error {
		switch o.(type) {
		case *rbacv1.RoleBinding:
			updates++
			if updates == stop {
				ended = true
			}
			if ended {
				return errors.New("the process ended")
			}
			return apierrors.NewForbidden(schema.GroupResource{Group: rbacAPIGroup, Resource: "rolebindings"}, o.GetName(),
				errors.New(`user "system:serviceaccount:krateo-system:access-review-controller" (groups=["system:serviceaccounts" "system:serviceaccounts:krateo-system" "system:authenticated"]) is attempting to grant RBAC permissions not currently held`))
		case *campaignv1alpha1.AccessReviewAudit:
			storeCalls++
			if ended {
				return errors.New("the process ended")
			}
		}
		return c.Update(ctx, o, opts...)
	}})
	ep := &endpoint{answer: away}
	process := func() *external {
		mp := sdkmetric.NewMeterProvider()
		lost, err := auditing.NewLost(mp)
		must(err)
		tr := newTrail(kube, kube, auditing.NewCourier(ep, nil, sdklog.NewLoggerProvider(), testActor, mp), logging.NewNopLogger(), lost, nil)
		rebind, err := newRebindPolicy([]string{"edit"}, nil)
		must(err)
		return &external{kube: kube, nsReader: kube, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(), rebind: rebind,
			audit: auditing.NewProviderEmitter(sdklog.NewLoggerProvider(), testActor, mp), tracer: noop.NewTracerProvider().Tracer("t"), now: time.Now, trail: tr}
	}

	cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: "heavy"}, Spec: campaignv1alpha1.AccessReviewCampaignSpec{
		Title: "t", Scope: campaignv1alpha1.CampaignScope{Namespaces: []string{ns}}, StorageNamespace: ns,
		Reviewers: []campaignv1alpha1.ReviewerAssignment{{Name: all[0].Reviewer}}}}
	must(kube.Create(ctx, cr))
	// pass is one reconcile, with the status written as the runtime does.
	pass := func(e *external) error {
		t.Helper()
		o, err := e.Observe(ctx, cr)
		must(err)
		if !o.ResourceUpToDate {
			err = e.Update(ctx, cr)
		}
		if ended {
			return err // the process is gone, and what it knew with it
		}
		if serr := kube.Status().Update(ctx, cr); serr != nil {
			t.Fatalf("the status is not stored: %.300v", serr)
		}
		return err
	}
	e := process()
	must(pass(e))
	_, snap, err := e.getSnapshot(ctx, cr)
	must(err)
	// Somebody else gets each binding after the snapshot: revoking now means updating it, which can be refused.
	for _, g := range snap {
		rb := &rbacv1.RoleBinding{}
		must(plain.Get(ctx, client.ObjectKey{Namespace: ns, Name: g.Name}, rb))
		rb.Subjects = append(rb.Subjects, rbacv1.Subject{APIGroup: rbacAPIGroup, Kind: "User", Name: "later"})
		must(plain.Update(ctx, rb))
	}
	revoked := len(snap)
	now := metav1.Now()
	for _, g := range snap {
		cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{GrantID: g.ID, Decision: campaignv1alpha1.DecisionRevoke,
			ReviewedBy: g.Reviewer, ReviewedAt: &now, Comment: strings.Repeat("c", 256)})
	}
	if revoked != len(grants) {
		t.Fatalf("control: %d grants in the snapshot, want %d", revoked, len(grants))
	}
	t.Logf("MEASURED %d grants, all revoked", revoked)
	status := cr.Status.DeepCopy()
	must(kube.Update(ctx, cr))
	cr.Status = *status

	if err := pass(e); err == nil || !ended {
		t.Fatalf("control: the process did not end in the middle: %v", err)
	}
	_, _, _, announced := count(&mustObject(t, e, "heavy").Spec)
	if announced < revoked {
		t.Fatalf("%d steps are stored before the changes, want %d", announced, revoked)
	}

	stop, ended = -1, false
	must(plain.Get(ctx, client.ObjectKey{Name: "heavy"}, cr))
	e = process()
	for range 3 {
		must(pass(e))
	}
	if closed := cr.Status.Phase == campaignv1alpha1.PhaseClosed; closed != closes || closed == (cr.Status.BlockedReason != "") || len(cr.Status.ManualActions) != revoked {
		t.Fatalf("control: phase %s, %d left to a person of %d", cr.Status.Phase, len(cr.Status.ManualActions), revoked)
	}
	obj := mustObject(t, e, "heavy")
	refused, decided := 0, 0
	for _, g := range obj.Spec.Grants {
		if indexOfStep(g.Steps, campaignv1alpha1.AuditStepRefused) >= 0 {
			refused++
		}
		if indexOfStep(g.Steps, campaignv1alpha1.AuditStepDecided) >= 0 {
			decided++
		}
	}
	finished, _, waiting, announced := count(&obj.Spec)
	wantDecided := 0
	if closes {
		wantDecided = len(snap)
	}
	if refused != revoked || decided != wantDecided || announced != 0 || waiting != finished {
		t.Errorf("stored: %d refused of %d, %d decided of %d, %d without an outcome, %d of %d waiting", refused, revoked, decided, wantDecided, announced, waiting, finished)
	}
	for what, o := range map[string]client.Object{"campaign": &campaignv1alpha1.AccessReviewCampaign{}, "audit object": &campaignv1alpha1.AccessReviewAudit{}} {
		must(plain.Get(ctx, client.ObjectKey{Name: "heavy"}, o))
		b, _ := json.Marshal(o)
		p := float64(len(b)) * 100 / storeLimitBytes
		t.Logf("MEASURED %s: %d bytes = %.1f%% of the limit", what, len(b), p)
		if p > statusPercent {
			t.Errorf("%s: %.1f%% of the store's limit, want at most %d%%", what, p, statusPercent)
		}
	}

	// One more end, then the endpoint is back.
	ep.answer = nil
	storeCalls = 0
	e = process()
	if !e.trail.list(ctx) {
		t.Fatal("the stored objects cannot be listed")
	}
	must(e.trail.round(ctx))
	ids := map[string]bool{}
	for _, r := range ep.got {
		ids[attrMap(r)["krateo.request.id"]+fmt.Sprint(r.Timestamp().UnixMicro())] = true
	}
	if len(ep.got) != finished || len(ids) != finished {
		t.Errorf("%d records arrived, %d different, want %d", len(ep.got), len(ids), finished)
	}
	t.Logf("MEASURED %d records in %d requests, %d writes of the object", len(ep.got), ep.calls, storeCalls)
}

// TestDeleteNamesTheBindingThatWasRead asks a real apiserver: a binding with another subject, or another binding of the same
// name, is not deleted, and the answer is a conflict.
func TestDeleteNamesTheBindingThatWasRead(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	kube, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	binding := func(name string) *rbacv1.RoleBinding {
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{APIGroup: rbacAPIGroup, Kind: "User", Name: "reviewed"}}}
		if err := kube.Create(ctx, rb); err != nil {
			t.Fatal(err)
		}
		return rb
	}
	e := &external{kube: kube, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(), tracer: noop.NewTracerProvider().Tracer("t"), now: time.Now}
	for name, change := range map[string]func(*rbacv1.RoleBinding) error{
		"added": func(rb *rbacv1.RoleBinding) error {
			rb.Subjects = append(rb.Subjects, rbacv1.Subject{APIGroup: rbacAPIGroup, Kind: "User", Name: "later"})
			return kube.Update(ctx, rb)
		},
		"replaced": func(rb *rbacv1.RoleBinding) error {
			if err := kube.Delete(ctx, rb); err != nil {
				return err
			}
			binding(rb.Name)
			return nil
		},
		"control": func(*rbacv1.RoleBinding) error { return nil },
	} {
		read := binding(name)
		if err := change(read.DeepCopy()); err != nil {
			t.Fatal(err)
		}
		err := e.deleteBinding(ctx, &campaignv1alpha1.AccessReviewCampaign{}, &bindingRevocation{kind: kindRoleBinding, namespace: "default", name: name, obj: read}, nil)
		after := kube.Get(ctx, client.ObjectKeyFromObject(read), &rbacv1.RoleBinding{})
		if name == "control" {
			if err != nil || !apierrors.IsNotFound(after) {
				t.Errorf("control: the binding as it was read is not deleted: %v, %v", err, after)
			}
			continue
		}
		if !apierrors.IsConflict(err) || after != nil {
			t.Errorf("%s: want a conflict and the binding still there, got %v, %v", name, err, after)
		}
	}
}

func mustObject(t *testing.T, e *external, name string) *campaignv1alpha1.AccessReviewAudit {
	t.Helper()
	o, err := e.trail.object(context.Background(), name)
	if err != nil || o == nil {
		t.Fatalf("no stored object: %v", err)
	}
	return o
}
