//go:build integration

// Real-apiserver integration test for the AccessReviewCampaign controller,
// driven against an envtest control plane (kube-apiserver + etcd, no kubelet —
// the controller only touches RBAC bindings and ConfigMaps, never pods). It is
// excluded from the default build and only runs under `go test -tags
// integration` with KUBEBUILDER_ASSETS pointing at the envtest binaries
// (`make test-integration` wires this up via setup-envtest).
//
// Where the fake-client unit test proves the state-machine logic, this proves
// the same flow against real API semantics the fake client does not enforce:
// real RBAC list/namespace/label-selector, a real binding Update that drops one
// subject, a real binding Delete when the last subject is revoked, and the
// immutable, checksummed snapshot/evidence ConfigMaps surviving read-back with a
// sha256 that a reader can recompute — the tamper-evidence contract, end to end.
package campaign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/chartrender"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

const rbacAPIGroup = "rbac.authorization.k8s.io"

func TestCampaign_EnvtestRealAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}

	env := &envtest.Environment{CRDDirectoryPaths: []string{crdDir(t)}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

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
	kube, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	ctx := context.Background()

	// Namespaces.
	for _, ns := range []string{"krateo-system", "tenant-a", "tenant-b"} {
		if err := kube.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatalf("create namespace %s: %v", ns, err)
		}
	}

	// Grants in scope: a user grant (to be approved) and a multi-subject binding
	// (the group membership will be revoked, the user subject kept) in tenant-a,
	// plus a single-subject cluster binding (to be revoked -> deleted). One
	// out-of-scope binding in tenant-b must be untouched.
	// A real apiserver ships many bootstrap ClusterRoleBindings (system:*), so a
	// campaign targets the grants it cares about with a label selector ("only
	// capability-derived bindings", per CampaignScope.LabelSelector) rather than
	// snapshotting every binding on the cluster. Mark the seeded bindings and
	// scope the campaign to them.
	seedLabels := map[string]string{"accessreview.test/seed": "true"}
	mkRB := func(name, ns, role string, subs ...rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: seedLabels},
			Subjects:   subs,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: role},
		}
	}
	user := func(n string) rbacv1.Subject {
		return rbacv1.Subject{APIGroup: rbacAPIGroup, Kind: rbacv1.UserKind, Name: n}
	}
	group := func(n string) rbacv1.Subject {
		return rbacv1.Subject{APIGroup: rbacAPIGroup, Kind: rbacv1.GroupKind, Name: n}
	}

	viewerMario := mkRB("viewer-mario", "tenant-a", "view", user("mario.rossi"))
	editors := mkRB("editors", "tenant-a", "edit", group("team-alpha"), user("anna.bianchi"))
	outOfScope := mkRB("viewer-out-of-scope", "tenant-b", "view", user("someone.else"))
	orgAdmins := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "org-admins", Labels: seedLabels},
		Subjects:   []rbacv1.Subject{user("root")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: "cluster-admin"},
	}
	for _, o := range []client.Object{viewerMario, editors, outOfScope, orgAdmins} {
		if err := kube.Create(ctx, o); err != nil {
			t.Fatalf("seed %T: %v", o, err)
		}
	}

	// The controller may rebind "edit" (the role of the multi-subject
	// binding), so revoking one of its subjects is a binding update. This
	// test runs as cluster admin; TestCampaign_EnvtestRestrictedControllerRBAC
	// runs as the controller ServiceAccount with only the chart's RBAC.
	rebind, err := newRebindPolicy([]string{"edit"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &external{
		kube:   kube,
		log:    logging.NewNopLogger(),
		rec:    plumbingevent.NewNopRecorder(),
		now:    time.Now,
		rebind: rebind,
	}

	cr := &campaignv1alpha1.AccessReviewCampaign{
		ObjectMeta: metav1.ObjectMeta{Name: "q3-review"},
		Spec: campaignv1alpha1.AccessReviewCampaignSpec{
			Title: "Quarterly access review",
			Scope: campaignv1alpha1.CampaignScope{
				Namespaces:                 []string{"tenant-a"},
				IncludeClusterRoleBindings: true,
				LabelSelector:              &metav1.LabelSelector{MatchLabels: seedLabels},
			},
			Reviewers:        []campaignv1alpha1.ReviewerAssignment{{Name: "reviewer.one"}},
			StorageNamespace: "krateo-system",
		},
	}

	// 1. Open: no snapshot yet.
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatalf("observe (open): %v", err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseOpen {
		t.Fatalf("phase = %q, want Open", cr.Status.Phase)
	}

	// 2. Update takes the immutable snapshot.
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("update (snapshot): %v", err)
	}
	snap := &corev1.ConfigMap{}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "krateo-system", Name: "q3-review-snapshot"}, snap); err != nil {
		t.Fatalf("snapshot configmap missing: %v", err)
	}
	if snap.Immutable == nil || !*snap.Immutable {
		t.Fatalf("snapshot configmap must be immutable")
	}
	grants := loadGrants(t, e, cr)
	// tenant-a: viewer-mario(mario.rossi) + editors(team-alpha, anna.bianchi) = 3;
	// plus the in-scope cluster binding org-admins(root) = 4.
	if len(grants) != 4 {
		t.Fatalf("snapshot grants = %d, want 4 (mario, team-alpha, anna, root)", len(grants))
	}

	// 3. InReview: counts reflect the snapshot, nothing decided yet.
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatalf("observe (in-review): %v", err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseInReview {
		t.Fatalf("phase = %q, want InReview", cr.Status.Phase)
	}

	// 4. Reviewer decisions: revoke the group membership and the cluster grant,
	//    approve mario, approve anna.
	gTeam := findGrant(t, grants, "editors", "team-alpha")
	gRoot := findGrant(t, grants, "org-admins", "root")
	gMario := findGrant(t, grants, "viewer-mario", "mario.rossi")
	gAnna := findGrant(t, grants, "editors", "anna.bianchi")
	now := metav1.Now()
	cr.Spec.Decisions = []campaignv1alpha1.ReviewDecision{
		{GrantID: gTeam.ID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: gRoot.ID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: gMario.ID, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: gAnna.ID, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: "reviewer.one", ReviewedAt: &now},
	}

	// 5. Update applies revocations and closes the campaign.
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("update (apply + close): %v", err)
	}

	// --- Real API-server assertions ---
	// editors kept anna.bianchi, dropped team-alpha (real binding Update).
	gotEditors := &rbacv1.RoleBinding{}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "editors"}, gotEditors); err != nil {
		t.Fatalf("editors binding should still exist: %v", err)
	}
	if len(gotEditors.Subjects) != 1 || gotEditors.Subjects[0].Name != "anna.bianchi" {
		t.Fatalf("editors subjects = %+v, want only anna.bianchi", gotEditors.Subjects)
	}
	// org-admins had a single subject -> revoke deletes the whole binding.
	if err := kube.Get(ctx, types.NamespacedName{Name: "org-admins"}, &rbacv1.ClusterRoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("org-admins clusterrolebinding should be deleted, got err=%v", err)
	}
	// mario kept (approved); out-of-scope untouched.
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "viewer-mario"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("viewer-mario (approved) must survive: %v", err)
	}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "tenant-b", Name: "viewer-out-of-scope"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("out-of-scope binding must be untouched: %v", err)
	}

	// Evidence: immutable, checksummed, and the sha256 recomputes from the payload.
	ev := &corev1.ConfigMap{}
	if err := kube.Get(ctx, types.NamespacedName{Namespace: "krateo-system", Name: "q3-review-evidence"}, ev); err != nil {
		t.Fatalf("evidence configmap missing: %v", err)
	}
	if ev.Immutable == nil || !*ev.Immutable {
		t.Fatalf("evidence configmap must be immutable")
	}
	payload := ev.Data[report.EvidenceKey]
	sum := sha256.Sum256([]byte(payload))
	if got, want := ev.Annotations[report.ChecksumAnnotation], hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("evidence checksum annotation %q does not match payload sha256 %q (tamper-evidence broken)", got, want)
	}

	// 6. Observe reports Closed with the right tallies, and the recomputed sha is
	//    surfaced on status.
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatalf("observe (closed): %v", err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseClosed {
		t.Fatalf("phase = %q, want Closed", cr.Status.Phase)
	}
	if cr.Status.EvidenceSHA256 != ev.Annotations[report.ChecksumAnnotation] {
		t.Fatalf("status.evidenceSHA256 %q != annotation %q", cr.Status.EvidenceSHA256, ev.Annotations[report.ChecksumAnnotation])
	}
	if cr.Status.Revoked == nil || *cr.Status.Revoked != 2 {
		t.Fatalf("status.revoked = %v, want 2", cr.Status.Revoked)
	}

	// 7. Re-running Update after close is a no-op and does not fault on the
	//    immutable ConfigMaps.
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("update after close should be a no-op: %v", err)
	}
}

// controllerSA is the identity the chart runs the controller as.
const controllerSA = "system:serviceaccount:" + chartrender.Namespace + ":access-review-controller"

// applyChartRBAC renders the chart with args and applies its controller
// ClusterRole/ClusterRoleBinding (create or replace), returning the
// rendered objects.
func applyChartRBAC(ctx context.Context, t *testing.T, admin client.Client, args ...string) *chartrender.Objects {
	t.Helper()
	m, err := chartrender.Render(args...)
	if err != nil {
		t.Fatalf("render chart: %v", err)
	}
	o, err := chartrender.Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	upsert := func(obj client.Object) {
		existing := obj.DeepCopyObject().(client.Object)
		err := admin.Get(ctx, client.ObjectKeyFromObject(obj), existing)
		switch {
		case apierrors.IsNotFound(err):
			err = admin.Create(ctx, obj)
		case err == nil:
			obj.SetResourceVersion(existing.GetResourceVersion())
			err = admin.Update(ctx, obj)
		}
		if err != nil {
			t.Fatalf("apply %T %s: %v", obj, obj.GetName(), err)
		}
	}
	for i := range o.ClusterRoles {
		upsert(&o.ClusterRoles[i])
	}
	for i := range o.ClusterRoleBindings {
		upsert(&o.ClusterRoleBindings[i])
	}
	return o
}

// canI asks the apiserver (as admin) whether the controller SA may do verb on
// resource/name, so the test waits for RBAC changes to be visible to the
// authorizer before acting on them.
func canI(ctx context.Context, admin client.Client, verb, resource, name string) bool {
	sar := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{
		User:   controllerSA,
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + chartrender.Namespace, "system:authenticated"},
		ResourceAttributes: &authzv1.ResourceAttributes{
			Group: rbacAPIGroup, Resource: resource, Verb: verb, Name: name,
		},
	}}
	if err := admin.Create(ctx, sar); err != nil {
		return false
	}
	return sar.Status.Allowed
}

func waitCanI(ctx context.Context, t *testing.T, admin client.Client, want bool, verb, resource, name string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if canI(ctx, admin, verb, resource, name) == want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("controller SA %s %s/%s: allowed never became %v", verb, resource, name, want)
}

// TestCampaign_EnvtestRestrictedControllerRBAC runs the controller with a
// client impersonating its ServiceAccount and holding ONLY the RBAC the chart
// renders, against a real apiserver whose RBAC authorizer and escalation
// check are on. The other envtest test runs as cluster admin, which is how
// the refused partial revoke shipped unnoticed.
//
//  1. With the chart's ClusterRole minus bind (what 0.1.4 shipped), removing
//     one subject from a multi-subject binding is refused by the escalation
//     check (the live defect), and the controller turns the refusal into a
//     manual action, still applies the delete that follows and closes.
//  2. With the chart's default ClusterRole (bind on the six CMP roles only),
//     the same kind of update succeeds for a RoleBinding and a
//     ClusterRoleBinding referencing listed roles, a binding on an unlisted
//     role is reported as a manual action without being attempted, and the
//     campaign closes.
func TestCampaign_EnvtestRestrictedControllerRBAC(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}
	if _, err := chartrender.Render(); errors.Is(err, chartrender.ErrNoHelm) {
		t.Fatal("helm is required: this test runs the controller with the RBAC the chart renders")
	}

	env := &envtest.Environment{CRDDirectoryPaths: []string{crdDir(t)}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, authzv1.AddToScheme, campaignv1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	saCfg := rest.CopyConfig(cfg)
	saCfg.Impersonate = rest.ImpersonationConfig{
		UserName: controllerSA,
		Groups:   []string{"system:serviceaccounts", "system:serviceaccounts:" + chartrender.Namespace, "system:authenticated"},
	}
	asController, err := client.New(saCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	for _, ns := range []string{chartrender.Namespace, "tenant-a", "tenant-b"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	// Stand-ins for two CMP roles, with permissions the controller does not
	// hold (so only bind can authorize an update of their bindings).
	for _, n := range []string{"krateo-role-operator", "krateo-role-org-admin"} {
		if err := admin.Create(ctx, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: n},
			Rules:      []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods", "secrets"}, Verbs: []string{"get", "list", "delete"}}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	user := func(n string) rbacv1.Subject {
		return rbacv1.Subject{APIGroup: rbacAPIGroup, Kind: rbacv1.UserKind, Name: n}
	}
	seed := func(label string, objs ...client.Object) {
		for _, o := range objs {
			o.SetLabels(map[string]string{"accessreview.test/seed": label})
			if err := admin.Create(ctx, o); err != nil {
				t.Fatalf("seed %s: %v", o.GetName(), err)
			}
		}
	}
	rb := func(ns, name, role string, subs ...rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
			Subjects:   subs,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: role},
		}
	}
	campaign := func(name, ns, label string, crbs bool) *campaignv1alpha1.AccessReviewCampaign {
		return &campaignv1alpha1.AccessReviewCampaign{
			// Driven in memory (this envtest installs no CRD): the uid and
			// generation a real apiserver would have set, for cause_ref.
			ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("uid-" + name), Generation: 1},
			Spec: campaignv1alpha1.AccessReviewCampaignSpec{
				Scope: campaignv1alpha1.CampaignScope{
					Namespaces:                 []string{ns},
					IncludeClusterRoleBindings: crbs,
					LabelSelector:              &metav1.LabelSelector{MatchLabels: map[string]string{"accessreview.test/seed": label}},
				},
				Reviewers:        []campaignv1alpha1.ReviewerAssignment{{Name: "rev"}},
				StorageNamespace: chartrender.Namespace,
			},
		}
	}
	run := func(e *external, cr *campaignv1alpha1.AccessReviewCampaign, revoke ...string) *report.Evidence {
		t.Helper()
		if err := e.Update(ctx, cr); err != nil {
			t.Fatalf("%s: snapshot as the controller SA: %v", cr.Name, err)
		}
		decide(t, e, cr, revoke...)
		if _, err := e.Observe(ctx, cr); err != nil {
			t.Fatalf("%s: observe: %v", cr.Name, err)
		}
		if err := e.Update(ctx, cr); err != nil {
			t.Fatalf("%s: apply + close as the controller SA: %v", cr.Name, err)
		}
		ev := evidenceOf(t, e, cr)
		if ev == nil {
			t.Fatalf("%s: campaign did not close; manualActions %+v", cr.Name, cr.Status.ManualActions)
		}
		return ev
	}
	subjects := func(ns, name string) string {
		b := &rbacv1.RoleBinding{}
		if err := admin.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, b); apierrors.IsNotFound(err) {
			return "<deleted>"
		} else if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, s := range b.Subjects {
			out = append(out, s.Name)
		}
		return strings.Join(out, ",")
	}

	// --- 1. The 0.1.4 rules: no bind. ---
	o := applyChartRBAC(ctx, t, admin, "--set-json", "rbac.rebindableClusterRoles=[]")
	if len(o.ClusterRoles) == 0 {
		t.Fatal("chart rendered no ClusterRole")
	}
	waitCanI(ctx, t, admin, true, "update", "rolebindings", "")
	waitCanI(ctx, t, admin, false, "bind", "clusterroles", "krateo-role-operator")
	seed("nobind",
		rb("tenant-b", "ops-b", "krateo-role-operator", user("alice"), user("bob")),
		rb("tenant-b", "solo-b", "view", user("erin")))
	e := &external{kube: asController, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(), now: time.Now}
	// The controller is told it may bind the role (as a misconfigured install
	// would): the update is attempted and refused by the apiserver.
	if e.rebind, err = newRebindPolicy([]string{"krateo-role-operator"}, nil); err != nil {
		t.Fatal(err)
	}
	cr1 := campaign("nobind", "tenant-b", "nobind", false)
	ev := run(e, cr1, "alice", "erin")
	if got := subjects("tenant-b", "ops-b"); got != "alice,bob" {
		t.Fatalf("ops-b = %s, want unchanged (the update must have been refused)", got)
	}
	if got := subjects("tenant-b", "solo-b"); got != "<deleted>" {
		t.Fatalf("solo-b = %s: the delete after the refused update was not applied", got)
	}
	if g := outcomeOf(ev, "alice"); g.Outcome != report.OutcomeManualActionRequired || !strings.Contains(g.ManualActionReason, "not currently held") {
		t.Fatalf("alice = %+v, want ManualActionRequired with the apiserver's escalation-check message", g)
	}
	if g := outcomeOf(ev, "erin"); g.Outcome != report.OutcomeRevoked {
		t.Fatalf("erin = %+v, want Revoked", g)
	}

	// --- 2. The chart's default RBAC: bind on the six CMP roles. ---
	o = applyChartRBAC(ctx, t, admin)
	waitCanI(ctx, t, admin, true, "bind", "clusterroles", "krateo-role-operator")
	waitCanI(ctx, t, admin, false, "bind", "clusterroles", "edit")
	waitCanI(ctx, t, admin, false, "bind", "clusterroles", "")
	envList, _ := o.ControllerEnv("ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES")
	e.rebind, err = newRebindPolicy(strings.Split(envList, ","), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The audit trail, with the chart's RBAC: each record's preview key is
	// read from the target's Namespace, which only the chart's namespaces get
	// rule allows. A record the controller could not complete would be marked
	// krateo.audit.incomplete=preview and fail the conformance check.
	auditRec := audittest.NewRecorder(t)
	e.audit = auditing.NewEmitter(auditRec.Logger(auditing.Scope), controllerSA, nil)
	e.nsReader = asController
	seed("bind",
		rb("tenant-a", "ops-a", "krateo-role-operator", user("alice"), user("bob")),
		rb("tenant-a", "edit-a", "edit", user("carol"), user("dave")),
		rb("tenant-a", "solo-a", "view", user("erin")),
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "org-admins"},
			Subjects:   []rbacv1.Subject{user("frank"), user("gina")},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: "krateo-role-org-admin"},
		})
	cr2 := campaign("bind", "tenant-a", "bind", true)
	ev = run(e, cr2, "alice", "carol", "erin", "frank")
	if got := subjects("tenant-a", "ops-a"); got != "bob" {
		t.Fatalf("ops-a = %s, want bob (RoleBinding update authorized by bind)", got)
	}
	crb := &rbacv1.ClusterRoleBinding{}
	if err := admin.Get(ctx, types.NamespacedName{Name: "org-admins"}, crb); err != nil || len(crb.Subjects) != 1 || crb.Subjects[0].Name != "gina" {
		t.Fatalf("org-admins = %+v (err %v), want gina only (ClusterRoleBinding update authorized by bind)", crb.Subjects, err)
	}
	if got := subjects("tenant-a", "edit-a"); got != "carol,dave" {
		t.Fatalf("edit-a = %s, want untouched (edit is not rebindable)", got)
	}
	if got := subjects("tenant-a", "solo-a"); got != "<deleted>" {
		t.Fatalf("solo-a = %s, want deleted", got)
	}
	if g := outcomeOf(ev, "carol"); g.Outcome != report.OutcomeManualActionRequired || !strings.Contains(g.ManualActionReason, "rebindable") {
		t.Fatalf("carol = %+v, want ManualActionRequired (not in the list)", g)
	}
	if ev.Summary.Revoked != 3 || ev.Summary.ManualActionRequired != 1 {
		t.Fatalf("summary = %+v, want 3 revoked, 1 manual", ev.Summary)
	}
	if len(cr2.Status.ManualActions) != 1 || cr2.Status.ManualActions[0].Name != "edit-a" {
		t.Fatalf("status.manualActions = %+v", cr2.Status.ManualActions)
	}
	// snapshot, 3 revocations (2 updates and 1 delete), 1 denied, evidence, and one decision per grant (7).
	recs := auditRec.Records()
	perAction := map[string]int{}
	for _, r := range recs {
		perAction[attrMap(r)[audit.KeyAction]]++
	}
	wantPerAction := map[string]int{auditActionSnapshot: 1, auditActionRevoke: 3 + 1, auditActionEvidence: 1, audit.ActionCampaignDecide: 7}
	if len(perAction) != len(wantPerAction) {
		t.Fatalf("records per action = %v, want %v", perAction, wantPerAction)
	}
	for a, n := range wantPerAction {
		if perAction[a] != n {
			t.Fatalf("records per action = %v, want %v", perAction, wantPerAction)
		}
	}
	// The seven decisions as a set: one per grant (binding uid, subject, decision), no grant twice.
	type decisionKey struct{ bindingUID, subject, decision string }
	gotDecisions := map[decisionKey]bool{}
	for _, r := range decides(recs) {
		a := attrMap(r)
		k := decisionKey{a[audit.KeyObjectUID], a[audit.KeyReviewSubjectName], a[audit.KeyReviewDecision]}
		if k.bindingUID == "" {
			t.Fatalf("decision without a binding uid: %v", a)
		}
		if gotDecisions[k] {
			t.Fatalf("grant decided twice: %+v", k)
		}
		gotDecisions[k] = true
	}
	if len(gotDecisions) != 7 {
		t.Fatalf("%d distinct decisions, want 7: %v", len(gotDecisions), gotDecisions)
	}
	// They match the evidence's seven grants, by subject and decision (the reviewer's decision, also where the revocation needed a person).
	for _, g := range ev.Grants {
		want := "keep"
		if g.Decision == campaignv1alpha1.DecisionRevoke {
			want = "revoke"
		}
		n := 0
		for k := range gotDecisions {
			if k.subject == g.SubjectName && k.decision == want {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("grant %s (%s): %d decisions %q in the audit trail, want exactly 1", g.ID, g.SubjectName, n, want)
		}
	}
	if len(ev.Grants) != 7 {
		t.Fatalf("evidence has %d grants, want 7", len(ev.Grants))
	}
	// A second reconcile of the closed campaign, nothing changed: no record is added.
	if err := e.Update(ctx, cr2); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	if again := auditRec.Records(); len(again) != len(recs) {
		t.Fatalf("a second reconcile changed the audit trail from %d to %d records", len(recs), len(again))
	}
	if len(recs) != 13 {
		t.Fatalf("got %d audit records, want 13", len(recs))
	}
	for _, r := range recs {
		audittest.AssertConformant(t, audit.WriterController, r)
	}
}

// crdDir is the repository's generated CRDs: the controller reads AccessReviewDecision objects, so every
// envtest control plane that runs it installs them.
func crdDir(t *testing.T) string {
	t.Helper()
	root, err := chartrender.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "crds")
}
