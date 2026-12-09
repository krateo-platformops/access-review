package campaign

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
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

// Fixture for the revocation tests, in tenant-a plus one cluster binding:
//
//	ops-team    ClusterRole krateo-role-operator (rebindable)  alice, bob
//	view-team   ClusterRole view (NOT rebindable)               carol, dave
//	pair-view   ClusterRole view (NOT rebindable)               erin, frank
//	solo        ClusterRole view (NOT rebindable)               gina
//	admins      ClusterRoleBinding cluster-admin (NOT rebindable) root
func newRevokeFixture(t *testing.T, funcs *interceptor.Funcs) *external {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := campaignv1alpha1.SchemeBuilder.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	user := func(n string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.UserKind, Name: n} }
	rb := func(name, role string, subs ...rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant-a"},
			Subjects:   subs,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
		}
	}
	objs := []client.Object{
		rb("ops-team", "krateo-role-operator", user("alice"), user("bob")),
		rb("view-team", "view", user("carol"), user("dave")),
		rb("pair-view", "view", user("erin"), user("frank")),
		rb("solo", "view", user("gina")),
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "admins"},
			Subjects:   []rbacv1.Subject{user("root")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "cluster-admin"},
		},
	}
	b := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...)
	if funcs != nil {
		b = b.WithInterceptorFuncs(*funcs)
	}
	rebind, err := newRebindPolicy([]string{"krateo-role-operator"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &external{
		kube:   b.Build(),
		log:    logging.NewNopLogger(),
		rec:    plumbingevent.NewNopRecorder(),
		now:    time.Now,
		rebind: rebind,
	}
}

func newRevokeCampaign() *campaignv1alpha1.AccessReviewCampaign {
	return &campaignv1alpha1.AccessReviewCampaign{
		ObjectMeta: metav1.ObjectMeta{Name: "rv"},
		Spec: campaignv1alpha1.AccessReviewCampaignSpec{
			Scope: campaignv1alpha1.CampaignScope{
				Namespaces:                 []string{"tenant-a"},
				IncludeClusterRoleBindings: true,
			},
			Reviewers:        []campaignv1alpha1.ReviewerAssignment{{Name: "rev"}},
			StorageNamespace: testStorageNS,
		},
	}
}

// decide records a decision for every snapshot grant: Revoke for the listed
// subjects, Approve for the others.
func decide(t *testing.T, e *external, cr *campaignv1alpha1.AccessReviewCampaign, revoke ...string) []report.GrantRecord {
	t.Helper()
	grants := loadGrants(t, e, cr)
	rv := map[string]bool{}
	for _, s := range revoke {
		rv[s] = true
	}
	cr.Spec.Decisions = nil
	for _, g := range grants {
		d := campaignv1alpha1.DecisionApprove
		if rv[g.SubjectName] {
			d = campaignv1alpha1.DecisionRevoke
		}
		cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{GrantID: g.ID, Decision: d, ReviewedBy: "rev"})
	}
	return grants
}

func subjectsOf(t *testing.T, e *external, name string) []string {
	t.Helper()
	b := &rbacv1.RoleBinding{}
	err := e.kube.Get(context.Background(), types.NamespacedName{Namespace: "tenant-a", Name: name}, b)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, s := range b.Subjects {
		out = append(out, s.Name)
	}
	return out
}

func evidenceOf(t *testing.T, e *external, cr *campaignv1alpha1.AccessReviewCampaign) *report.Evidence {
	t.Helper()
	cm, err := e.getEvidence(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	if cm == nil {
		return nil
	}
	ev, err := report.UnmarshalEvidence([]byte(cm.Data[report.EvidenceKey]))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func outcomeOf(ev *report.Evidence, subject string) report.EvidenceGrant {
	for _, g := range ev.Grants {
		if g.SubjectName == subject {
			return g
		}
	}
	return report.EvidenceGrant{}
}

// A revocation on a binding whose role the controller may not bind is not
// attempted: it is listed as a manual action, every other decision is applied
// and the campaign closes, recording it as ManualActionRequired.
func TestRevokeOnNonRebindableRoleIsManualActionAndCampaignCloses(t *testing.T) {
	var updated []string
	e := newRevokeFixture(t, &interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			updated = append(updated, obj.GetName())
			return c.Update(ctx, obj, opts...)
		},
	})
	cr := newRevokeCampaign()
	ctx := context.Background()
	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatal(err)
	}
	// alice: update of a rebindable binding; carol: update of a non-rebindable
	// one (manual); erin+frank: every subject of a non-rebindable binding, so
	// a delete (no bind needed); root: single-subject delete.
	decide(t, e, cr, "alice", "carol", "erin", "frank", "root")

	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if len(cr.Status.ManualActions) != 1 || cr.Status.ManualActions[0].SubjectName != "carol" {
		t.Fatalf("observe: manualActions = %+v, want carol only", cr.Status.ManualActions)
	}

	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("a revocation needing manual action must not fail the reconcile: %v", err)
	}
	if strings.Join(updated, ",") != "ops-team" {
		t.Fatalf("updated bindings = %v, want only ops-team (view-team must not even be attempted)", updated)
	}
	if got := strings.Join(subjectsOf(t, e, "ops-team"), ","); got != "bob" {
		t.Fatalf("ops-team = %s, want bob", got)
	}
	if got := strings.Join(subjectsOf(t, e, "view-team"), ","); got != "carol,dave" {
		t.Fatalf("view-team = %s, want carol,dave untouched", got)
	}
	if got := subjectsOf(t, e, "pair-view"); got != nil {
		t.Fatalf("pair-view = %v, want deleted (all its subjects revoked)", got)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Name: "admins"}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("admins must be deleted, got %v", err)
	}

	ma := cr.Status.ManualActions
	if len(ma) != 1 {
		t.Fatalf("status.manualActions = %+v, want 1", ma)
	}
	if ma[0].Name != "view-team" || ma[0].RoleKind != "ClusterRole" || ma[0].RoleName != "view" ||
		!strings.Contains(ma[0].Reason, "rebindable") || !strings.Contains(ma[0].Reason, "by hand") {
		t.Fatalf("manual action = %+v, want view-team / ClusterRole view with a clear reason", ma[0])
	}

	ev := evidenceOf(t, e, cr)
	if ev == nil {
		t.Fatal("campaign must close (evidence emitted) despite the manual action")
	}
	if g := outcomeOf(ev, "carol"); g.Outcome != report.OutcomeManualActionRequired || g.ManualActionReason == "" {
		t.Fatalf("carol evidence = %+v, want ManualActionRequired with a reason", g)
	}
	for _, s := range []string{"alice", "erin", "frank", "root"} {
		if g := outcomeOf(ev, s); g.Outcome != report.OutcomeRevoked {
			t.Fatalf("%s outcome = %q, want Revoked", s, g.Outcome)
		}
	}
	if ev.Summary.ManualActionRequired != 1 || ev.Summary.Revoked != 4 || ev.Summary.Kept != 3 {
		t.Fatalf("summary = %+v, want 4 revoked, 3 kept, 1 manual", ev.Summary)
	}

	// Closed: status lists the manual action from the evidence.
	cr.Status.ManualActions = nil
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseClosed || len(cr.Status.ManualActions) != 1 || cr.Status.ManualActions[0].SubjectName != "carol" {
		t.Fatalf("closed: phase %q, manualActions %+v", cr.Status.Phase, cr.Status.ManualActions)
	}
}

// A revoke error on one binding does not stop the others: each is attempted,
// the errors are aggregated, and the campaign is not closed until they clear.
func TestRevokeErrorDoesNotStopRemainingRevocations(t *testing.T) {
	failing := true
	e := newRevokeFixture(t, &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			// admins (ClusterRoleBinding) sorts first among the bindings to revoke.
			if failing && obj.GetName() == "admins" {
				return errors.New("injected: etcd timeout")
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	cr := newRevokeCampaign()
	ctx := context.Background()
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	decide(t, e, cr, "root", "alice", "gina")

	err := e.Update(ctx, cr)
	if err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("Update must report the failed revocation, got %v", err)
	}
	if got := strings.Join(subjectsOf(t, e, "ops-team"), ","); got != "bob" {
		t.Fatalf("ops-team = %s: the update after the failed delete was not attempted", got)
	}
	if got := subjectsOf(t, e, "solo"); got != nil {
		t.Fatalf("solo = %v: the delete after the failed delete was not attempted", got)
	}
	if evidenceOf(t, e, cr) != nil {
		t.Fatal("campaign must not close while a revocation failed: the evidence would record a live grant as revoked")
	}

	failing = false
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Name: "admins"}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("admins must be deleted on retry, got %v", err)
	}
	ev := evidenceOf(t, e, cr)
	if ev == nil || ev.Summary.Revoked != 3 || ev.Summary.ManualActionRequired != 0 {
		t.Fatalf("evidence after retry = %+v", ev)
	}
}

// An update the apiserver refuses (the RBAC escalation check) becomes a
// manual action carrying the apiserver's reason; it does not hold the campaign.
func TestForbiddenUpdateBecomesManualAction(t *testing.T) {
	e := newRevokeFixture(t, &interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == "ops-team" {
				return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"}, "ops-team",
					errors.New("user is attempting to grant RBAC permissions not currently held"))
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	cr := newRevokeCampaign()
	ctx := context.Background()
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	decide(t, e, cr, "alice", "gina")

	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("Forbidden must become a manual action, not an error: %v", err)
	}
	if got := subjectsOf(t, e, "solo"); got != nil {
		t.Fatalf("solo = %v, want deleted", got)
	}
	ma := cr.Status.ManualActions
	if len(ma) != 1 || ma[0].SubjectName != "alice" || !strings.Contains(ma[0].Reason, "not currently held") {
		t.Fatalf("manualActions = %+v, want alice with the apiserver reason", ma)
	}
	ev := evidenceOf(t, e, cr)
	if ev == nil || outcomeOf(ev, "alice").Outcome != report.OutcomeManualActionRequired || outcomeOf(ev, "gina").Outcome != report.OutcomeRevoked {
		t.Fatalf("evidence = %+v", ev)
	}
}

// Expired campaign with onExpiry=Revoke: undecided grants on non-rebindable
// bindings that keep other subjects are manual actions too.
func TestExpiryRevokeOnNonRebindableRoleIsManualAction(t *testing.T) {
	e := newRevokeFixture(t, nil)
	cr := newRevokeCampaign()
	past := metav1.NewTime(time.Now().Add(-time.Hour))
	cr.Spec.Deadline = &past
	cr.Spec.OnExpiry = campaignv1alpha1.ExpiryRevoke
	ctx := context.Background()
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	// Keep dave: carol's revocation leaves dave in view-team.
	grants := loadGrants(t, e, cr)
	cr.Spec.Decisions = []campaignv1alpha1.ReviewDecision{{GrantID: findGrant(t, grants, "view-team", "dave").ID, Decision: campaignv1alpha1.DecisionApprove}}
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	ev := evidenceOf(t, e, cr)
	if ev == nil {
		t.Fatal("expired campaign must close")
	}
	g := outcomeOf(ev, "carol")
	if g.Outcome != report.OutcomeManualActionRequired || g.ReviewedBy != campaignv1alpha1.SystemReviewer {
		t.Fatalf("carol = %+v, want ManualActionRequired by %s", g, campaignv1alpha1.SystemReviewer)
	}
	if got := strings.Join(subjectsOf(t, e, "view-team"), ","); got != "carol,dave" {
		t.Fatalf("view-team = %s, want untouched", got)
	}
}

func TestNewRebindPolicyRefusesWildcardsAndEmptyNames(t *testing.T) {
	bad := []struct{ clusterRoles, roles []string }{
		{clusterRoles: []string{"*"}},
		{clusterRoles: []string{"krateo-role-*"}},
		{clusterRoles: []string{""}},
		{clusterRoles: []string{"  "}},
		{roles: []string{"tenant-a/*"}},
		{roles: []string{"*/editor"}},
		{roles: []string{"editor"}},
		{roles: []string{"tenant-a/"}},
		{roles: []string{"/editor"}},
		{roles: []string{"a/b/c"}},
	}
	for _, c := range bad {
		if _, err := newRebindPolicy(c.clusterRoles, c.roles); err == nil {
			t.Errorf("newRebindPolicy(%q, %q) accepted, want an error", c.clusterRoles, c.roles)
		}
	}
	p, err := newRebindPolicy([]string{"krateo-role-operator"}, []string{"tenant-a/app-editor"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ns   string
		ref  rbacv1.RoleRef
		want bool
	}{
		{"tenant-a", rbacv1.RoleRef{Kind: "ClusterRole", Name: "krateo-role-operator"}, true},
		{"", rbacv1.RoleRef{Kind: "ClusterRole", Name: "krateo-role-operator"}, true},
		{"tenant-a", rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}, false},
		{"tenant-a", rbacv1.RoleRef{Kind: "Role", Name: "app-editor"}, true},
		{"tenant-b", rbacv1.RoleRef{Kind: "Role", Name: "app-editor"}, false},
		{"tenant-a", rbacv1.RoleRef{Kind: "Role", Name: "krateo-role-operator"}, false},
	}
	for _, c := range cases {
		if got := p.allows(c.ns, c.ref); got != c.want {
			t.Errorf("allows(%q, %s/%s) = %v, want %v", c.ns, c.ref.Kind, c.ref.Name, got, c.want)
		}
	}
	if (rebindPolicy{}).allows("tenant-a", rbacv1.RoleRef{Kind: "ClusterRole", Name: "krateo-role-operator"}) {
		t.Error("the zero policy must allow nothing")
	}
}

// A binding that cannot be read does not hold the others: Observe reports a
// diff (so Update runs), Update applies the rest and reports the error.
func TestUnreadableBindingDoesNotHoldTheOthers(t *testing.T) {
	failing := true
	e := newRevokeFixture(t, &interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok && failing && key.Name == "admins" {
				return errors.New("injected: read timeout")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	cr := newRevokeCampaign()
	ctx := context.Background()
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	decide(t, e, cr, "root", "gina")

	obs, err := e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("Observe must not fail on one unreadable binding: %v", err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("Observe must report a diff so that Update applies the other revocations")
	}
	if err := e.Update(ctx, cr); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("Update must report the unreadable binding, got %v", err)
	}
	if got := subjectsOf(t, e, "solo"); got != nil {
		t.Fatalf("solo = %v: not revoked because another binding could not be read", got)
	}
	if evidenceOf(t, e, cr) != nil {
		t.Fatal("campaign must not close while a revocation is unresolved")
	}
	failing = false
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if ev := evidenceOf(t, e, cr); ev == nil || ev.Summary.Revoked != 2 {
		t.Fatalf("evidence after retry = %+v", ev)
	}
}
