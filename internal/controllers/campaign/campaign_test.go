package campaign

import (
	"context"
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
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testStorageNS = "krateo-system"

func newFixture(t *testing.T) *external {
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

	rbUser := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "viewer-mario", Namespace: "tenant-a"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "mario.rossi"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	rbGroup := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "editors", Namespace: "tenant-a"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.GroupKind, Name: "team-alpha"},
			{Kind: rbacv1.UserKind, Name: "anna.bianchi"},
		},
		RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "editor"},
	}
	rbOtherNS := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "viewer-out-of-scope", Namespace: "tenant-b"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "someone.else"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
	}
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "org-admins"},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "mario.rossi"}},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "org-admin"},
	}

	kube := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(rbUser, rbGroup, rbOtherNS, crb).
		Build()

	// The controller may bind "editor" (the role of the multi-subject
	// binding), so revoking one of its subjects is an update of the binding.
	rebind, err := newRebindPolicy([]string{"editor"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &external{
		kube:   kube,
		log:    logging.NewNopLogger(),
		rec:    plumbingevent.NewNopRecorder(),
		now:    time.Now,
		rebind: rebind,
	}
}

func newCampaign() *campaignv1alpha1.AccessReviewCampaign {
	return &campaignv1alpha1.AccessReviewCampaign{
		ObjectMeta: metav1.ObjectMeta{Name: "q3-review"},
		Spec: campaignv1alpha1.AccessReviewCampaignSpec{
			Title: "Quarterly access review",
			Scope: campaignv1alpha1.CampaignScope{
				Namespaces:                 []string{"tenant-a"},
				IncludeClusterRoleBindings: true,
			},
			Reviewers: []campaignv1alpha1.ReviewerAssignment{
				{Name: "reviewer.one"},
			},
			StorageNamespace: testStorageNS,
		},
	}
}

func loadGrants(t *testing.T, e *external, cr *campaignv1alpha1.AccessReviewCampaign) []report.GrantRecord {
	t.Helper()
	_, grants, err := e.getSnapshot(context.Background(), cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return grants
}

func findGrant(t *testing.T, grants []report.GrantRecord, bindingName, subjectName string) report.GrantRecord {
	t.Helper()
	for _, g := range grants {
		if g.Name == bindingName && g.SubjectName == subjectName {
			return g
		}
	}
	t.Fatalf("grant %s/%s not found in snapshot", bindingName, subjectName)
	return report.GrantRecord{}
}

func TestCampaignStateMachine(t *testing.T) {
	e := newFixture(t)
	cr := newCampaign()
	ctx := context.Background()

	// 1. Open: no snapshot yet.
	obs, err := e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("open campaign without snapshot must not be up-to-date")
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseOpen {
		t.Fatalf("expected phase %q, got %q", campaignv1alpha1.PhaseOpen, cr.Status.Phase)
	}

	// 2. Update takes the snapshot: 3 in-scope grants (user + group membership
	// in tenant-a, cluster-scoped admin), the tenant-b binding is out of scope.
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	grants := loadGrants(t, e, cr)
	if len(grants) != 4 {
		t.Fatalf("expected 4 grants in snapshot, got %d", len(grants))
	}
	for _, g := range grants {
		if g.Reviewer != "reviewer.one" {
			t.Fatalf("expected reviewer.one assigned to every grant, got %q", g.Reviewer)
		}
	}

	// 3. InReview: decisions pending, campaign stable.
	obs, err = e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseInReview {
		t.Fatalf("expected phase %q, got %q", campaignv1alpha1.PhaseInReview, cr.Status.Phase)
	}
	if !obs.ResourceUpToDate {
		t.Fatalf("in-review campaign with pending decisions must be up-to-date, diff: %s", obs.Diff)
	}
	if got := *cr.Status.TotalGrants; got != 4 {
		t.Fatalf("expected 4 total grants, got %d", got)
	}
	if got := *cr.Status.Pending; got != 4 {
		t.Fatalf("expected 4 pending grants, got %d", got)
	}

	// 4. Reviewers decide: revoke the group membership grant and the
	// cluster-scoped grant, keep the rest.
	now := metav1.Now()
	groupGrant := findGrant(t, grants, "editors", "team-alpha")
	clusterGrant := findGrant(t, grants, "org-admins", "mario.rossi")
	userGrant := findGrant(t, grants, "viewer-mario", "mario.rossi")
	annaGrant := findGrant(t, grants, "editors", "anna.bianchi")
	cr.Spec.Decisions = []campaignv1alpha1.ReviewDecision{
		{GrantID: groupGrant.ID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: clusterGrant.ID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: userGrant.ID, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: "reviewer.one", ReviewedAt: &now},
		{GrantID: annaGrant.ID, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: "reviewer.one", ReviewedAt: &now},
	}

	obs, err = e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if obs.ResourceUpToDate {
		t.Fatal("campaign with pending revocations must not be up-to-date")
	}

	// 5. Update applies revocations and closes the campaign.
	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// The group subject is removed but the binding survives (anna is approved).
	editors := &rbacv1.RoleBinding{}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "editors"}, editors); err != nil {
		t.Fatalf("editors binding must survive: %v", err)
	}
	if len(editors.Subjects) != 1 || editors.Subjects[0].Name != "anna.bianchi" {
		t.Fatalf("expected only anna.bianchi left in editors, got %+v", editors.Subjects)
	}
	// The cluster binding held a single subject: revoke = delete the binding.
	err = e.kube.Get(ctx, types.NamespacedName{Name: "org-admins"}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected org-admins clusterrolebinding deleted, got %v", err)
	}
	// The approved grant survives.
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "viewer-mario"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("approved grant must survive: %v", err)
	}
	// The out-of-scope binding is untouched.
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-b", Name: "viewer-out-of-scope"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("out-of-scope grant must survive: %v", err)
	}

	// 6. Closed: evidence report emitted.
	obs, err = e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !obs.ResourceUpToDate {
		t.Fatalf("closed campaign must be up-to-date, diff: %s", obs.Diff)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseClosed {
		t.Fatalf("expected phase %q, got %q", campaignv1alpha1.PhaseClosed, cr.Status.Phase)
	}
	if cr.Status.EvidenceRef == nil || cr.Status.EvidenceSHA256 == "" {
		t.Fatalf("expected evidence reference and checksum in status, got %+v", cr.Status)
	}

	ev := &corev1.ConfigMap{}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: "q3-review-evidence"}, ev); err != nil {
		t.Fatalf("expected evidence configmap: %v", err)
	}
	if ev.Annotations[report.ChecksumAnnotation] != cr.Status.EvidenceSHA256 {
		t.Fatal("evidence checksum mismatch between configmap and status")
	}
	if ev.Data[report.EvidenceKey] == "" {
		t.Fatal("expected evidence payload in configmap")
	}
}

func TestDeadlineExpiryKeepsUndecidedGrants(t *testing.T) {
	e := newFixture(t)
	cr := newCampaign()
	past := metav1.NewTime(time.Now().Add(-time.Hour))
	cr.Spec.Deadline = &past
	cr.Spec.OnExpiry = campaignv1alpha1.ExpiryKeep
	ctx := context.Background()

	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := e.Observe(ctx, cr); err != nil { // status (snapshotAt)
		t.Fatalf("unexpected error: %v", err)
	}
	if err := e.Update(ctx, cr); err != nil { // expired: close with no decisions
		t.Fatalf("unexpected error: %v", err)
	}

	// No grant was revoked.
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "viewer-mario"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("onExpiry=Keep must not revoke grants: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Name: "org-admins"}, &rbacv1.ClusterRoleBinding{}); err != nil {
		t.Fatalf("onExpiry=Keep must not revoke grants: %v", err)
	}

	obs, err := e.Observe(ctx, cr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cr.Status.Phase != campaignv1alpha1.PhaseClosed || !obs.ResourceUpToDate {
		t.Fatalf("expected closed campaign, got phase %q (diff: %s)", cr.Status.Phase, obs.Diff)
	}
}

func TestDeadlineExpiryRevokesUndecidedGrants(t *testing.T) {
	e := newFixture(t)
	cr := newCampaign()
	past := metav1.NewTime(time.Now().Add(-time.Hour))
	cr.Spec.Deadline = &past
	cr.Spec.OnExpiry = campaignv1alpha1.ExpiryRevoke
	ctx := context.Background()

	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := e.Update(ctx, cr); err != nil { // expired: revoke everything undecided
		t.Fatalf("unexpected error: %v", err)
	}

	err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "viewer-mario"}, &rbacv1.RoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("onExpiry=Revoke must revoke undecided grants, got %v", err)
	}
	err = e.kube.Get(ctx, types.NamespacedName{Name: "org-admins"}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("onExpiry=Revoke must revoke undecided grants, got %v", err)
	}
	// The out-of-scope binding survives.
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-b", Name: "viewer-out-of-scope"}, &rbacv1.RoleBinding{}); err != nil {
		t.Fatalf("out-of-scope grant must survive: %v", err)
	}
}

func TestDeleteLeavesEvidenceUntouched(t *testing.T) {
	e := newFixture(t)
	cr := newCampaign()
	ctx := context.Background()

	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatalf("unexpected error: %v", err)
	}
	if err := e.Delete(ctx, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: "q3-review-snapshot"}, &corev1.ConfigMap{}); err != nil {
		t.Fatalf("deleting the campaign must keep the snapshot for audit: %v", err)
	}
}

func TestPickReviewerNamespaceAffinity(t *testing.T) {
	reviewers := []campaignv1alpha1.ReviewerAssignment{
		{Name: "alpha.owner", Namespaces: []string{"tenant-a"}},
		{Name: "beta.owner", Namespaces: []string{"tenant-b"}},
		{Name: "cluster.owner"},
	}
	if got := pickReviewer(reviewers, "tenant-b", 0); got != "beta.owner" {
		t.Fatalf("expected beta.owner for tenant-b, got %q", got)
	}
	// Cluster-scoped grants only match unrestricted reviewers.
	if got := pickReviewer(reviewers, "", 0); got != "cluster.owner" {
		t.Fatalf("expected cluster.owner for cluster-scoped grant, got %q", got)
	}
	// tenant-a matches alpha.owner and cluster.owner, round-robin by index.
	if got := pickReviewer(reviewers, "tenant-a", 1); got != "cluster.owner" {
		t.Fatalf("expected cluster.owner at index 1 for tenant-a, got %q", got)
	}
}
