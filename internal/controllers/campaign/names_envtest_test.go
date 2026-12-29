//go:build integration

package campaign

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/trace/noop"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// names_test.go with the uids and creation times of a real apiserver.
func TestReview_EnvtestUsesOnlyItsOwnRecords(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS unset")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{crdDir(t)}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, campaignv1alpha1.SchemeBuilder.AddToScheme} {
		must(add(scheme))
	}
	kube, err := client.New(cfg, client.Options{Scheme: scheme})
	must(err)

	bind := func(ns, user string) {
		t.Helper()
		must(kube.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: user, Namespace: ns},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			Subjects: []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: user}}}))
	}
	pass := func(cr *campaignv1alpha1.AccessReviewCampaign) {
		t.Helper()
		e := &external{kube: kube, nsReader: kube, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(), tracer: noop.NewTracerProvider().Tracer("t"), now: time.Now}
		o, err := e.Observe(ctx, cr)
		must(err)
		if !o.ResourceUpToDate {
			must(e.Update(ctx, cr))
		}
		must(kube.Status().Update(ctx, cr))
	}
	review := func(name string) *campaignv1alpha1.AccessReviewCampaign {
		t.Helper()
		cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: campaignv1alpha1.AccessReviewCampaignSpec{
			Scope: campaignv1alpha1.CampaignScope{Namespaces: []string{name}}, StorageNamespace: "default", Reviewers: []campaignv1alpha1.ReviewerAssignment{{Name: "carol"}}}}
		must(kube.Create(ctx, cr))
		return cr
	}
	decide := func(campaign, user, decision string) {
		t.Helper()
		id := report.GrantID(kindRoleBinding, campaign, user, rbacv1.UserKind, "", user)
		must(kube.Create(ctx, &campaignv1alpha1.AccessReviewDecision{ObjectMeta: metav1.ObjectMeta{Name: campaign + "-" + id},
			Spec: campaignv1alpha1.AccessReviewDecisionSpec{Campaign: campaign, GrantID: id, Decision: decision, ReviewedBy: "carol"}}))
	}
	stored := func() string {
		t.Helper()
		list := &corev1.ConfigMapList{}
		must(kube.List(ctx, list, client.InNamespace("default"), client.HasLabels{report.CampaignLabel}))
		var out []string
		for _, cm := range list.Items {
			out = append(out, cm.Name+" "+string(cm.UID)+" "+cm.ResourceVersion)
		}
		return strings.Join(out, ", ")
	}
	const nextSecond = 1100 * time.Millisecond

	for name, closed := range map[string]bool{"closed": true, "running": false} {
		must(kube.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}))
		bind(name, "first")
		one := review(name)
		pass(one)
		if closed {
			decide(name, "first", campaignv1alpha1.DecisionApprove)
			pass(one)
		}
		pass(one)
		if (one.Status.Phase == campaignv1alpha1.PhaseClosed) != closed || one.Status.BlockedReason != "" {
			t.Fatalf("control: the first review %s has phase %s, blocked %q", name, one.Status.Phase, one.Status.BlockedReason)
		}
		must(kube.Delete(ctx, one))
		records := stored()
		time.Sleep(nextSecond)
		bind(name, "second")
		two := review(name)
		pass(two)
		pass(two)
		if two.Status.Phase != campaignv1alpha1.PhaseOpen || !strings.Contains(two.Status.BlockedReason, "another name") || two.Status.SnapshotRef != nil || two.Status.EvidenceRef != nil {
			t.Errorf("first review %s: the second has phase %s, blocked %q, snapshot %v, report %v", name, two.Status.Phase, two.Status.BlockedReason, two.Status.SnapshotRef, two.Status.EvidenceRef)
		}
		if got := stored(); got != records {
			t.Errorf("first review %s: ConfigMaps are %q, want %q", name, got, records)
		}
	}

	// A decision that is older than its review keeps it from starting.
	must(kube.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "decided"}}))
	bind("decided", "early")
	bind("decided", "late")
	decide("decided", "early", campaignv1alpha1.DecisionRevoke)
	time.Sleep(nextSecond)
	records := stored()
	cr := review("decided")
	pass(cr)
	pass(cr)
	left := func() string {
		t.Helper()
		list := &rbacv1.RoleBindingList{}
		must(kube.List(ctx, list, client.InNamespace("decided")))
		var out []string
		for _, b := range list.Items {
			out = append(out, b.Name)
		}
		return strings.Join(out, " ")
	}
	if got := stored(); cr.Status.Phase != campaignv1alpha1.PhaseOpen || !strings.Contains(cr.Status.BlockedReason, "another name") || got != records || left() != "early late" {
		t.Errorf("after an older decision: phase %s, blocked %q, bindings %q, ConfigMaps %q, want %q", cr.Status.Phase, cr.Status.BlockedReason, left(), got, records)
	}

	// Once the review has its snapshot it goes on: the older decision is ignored, a later one counts.
	var grants []report.GrantRecord
	for _, user := range []string{"early", "late"} {
		grants = append(grants, report.GrantRecord{ID: report.GrantID(kindRoleBinding, "decided", user, rbacv1.UserKind, "", user), BindingKind: kindRoleBinding,
			Namespace: "decided", Name: user, RoleRef: report.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}, SubjectKind: rbacv1.UserKind, SubjectName: user, Reviewer: "carol"})
	}
	payload, err := report.MarshalGrants(grants)
	must(err)
	if err := kube.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "decided-snapshot", Namespace: "default",
		Labels: map[string]string{report.CampaignLabel: "decided"}, Annotations: map[string]string{uidAnnotation: string(cr.UID)}},
		Data: map[string]string{report.SnapshotKey: string(payload)}}); err != nil {
		t.Fatalf("the review has a snapshot already: %v", err)
	}
	decide("decided", "late", campaignv1alpha1.DecisionRevoke)
	pass(cr)
	pass(cr)
	if left() != "early" || len(cr.Status.IgnoredDecisions) != 1 || cr.Status.Phase != campaignv1alpha1.PhaseInReview {
		t.Errorf("with its snapshot: phase %s, bindings %q, ignored %v; want InReview, only the binding of the older decision, and that decision listed", cr.Status.Phase, left(), cr.Status.IgnoredDecisions)
	}
}
