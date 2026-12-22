package campaign

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// A review whose finished report would not fit in a ConfigMap is refused when the snapshot would be taken, before
// anyone has reviewed anything, with a reason on the status. It is not an error (an error is retried with back-off
// and tells the person nothing), and no snapshot is written.
func TestReviewTooLargeIsRefusedAtTheSnapshot(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	long := strings.Repeat("n", 200)
	for i := 0; i < 1400; i++ {
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-%d", long, i), Namespace: "big"},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: fmt.Sprintf("%s-%d", long, i)}},
			RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "viewer"},
		}
		if err := e.kube.Create(ctx, rb); err != nil {
			t.Fatal(err)
		}
	}
	cr := newCampaign()
	cr.Spec.Scope = campaignv1alpha1.CampaignScope{Namespaces: []string{"big"}}

	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("a review that is too large is a state on the status, not an error to retry: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: snapshotName(cr)}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("no snapshot may be written for a review that is refused: %v", err)
	}
	reason := cr.Status.BlockedReason
	for _, want := range []string{"1400 grants in scope", "a report can hold about", "Split the review into smaller ones", "subject kinds"} {
		if !strings.Contains(reason, want) {
			t.Errorf("blockedReason %q lacks %q", reason, want)
		}
	}
	t.Logf("blockedReason: %s", reason)

	obs, err := e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate || cr.Status.Phase != campaignv1alpha1.PhaseOpen {
		t.Fatalf("the campaign stays Open and is looked at again at the poll interval; phase %q, upToDate %v", cr.Status.Phase, obs.ResourceUpToDate)
	}
	if msg := conditionMessage(cr); !strings.Contains(msg, "snapshot not taken") || !strings.Contains(msg, "Split the review into smaller ones") {
		t.Errorf("the condition does not carry the reason: %q", msg)
	}

	// Made smaller (the same campaign, a narrower scope), it moves on by itself and the reason is gone.
	cr.Spec.Scope = campaignv1alpha1.CampaignScope{Namespaces: []string{"tenant-a"}}
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.BlockedReason != "" {
		t.Errorf("the reason stays after the review fits: %q", cr.Status.BlockedReason)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: snapshotName(cr)}, &corev1.ConfigMap{}); err != nil {
		t.Fatalf("the smaller review has its snapshot: %v", err)
	}
}

// A review that fits can still end with a report that does not (a campaign that was running before the check
// existed, comments longer than it allows for). It used to try to create the ConfigMap on every poll and fail.
// Now the status says why, nothing is created, and the campaign moves on once the report fits.
func TestEvidenceTooLargeIsStatedNotRetried(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	cr := newCampaign()
	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatal(err)
	}
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	grants := loadGrants(t, e, cr)
	now := metav1.Now()
	decide := func(comment string) {
		cr.Spec.Decisions = nil
		for _, g := range grants {
			cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{GrantID: g.ID, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: "reviewer.one", ReviewedAt: &now, Comment: comment})
		}
	}
	decide(strings.Repeat("c", 300<<10)) // four comments of 300 KiB: a report of 1.2 MiB

	if err := e.Update(ctx, cr); err != nil {
		t.Fatalf("a report that does not fit is a state on the status, not an error to retry: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: evidenceName(cr)}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("no report ConfigMap may be attempted when it cannot fit: %v", err)
	}
	for _, want := range []string{"KiB", "cannot be recorded", "stand", "Keep this campaign as the record", "split by namespaces or by who is reviewed"} {
		if !strings.Contains(cr.Status.BlockedReason, want) {
			t.Errorf("blockedReason %q lacks %q", cr.Status.BlockedReason, want)
		}
	}
	obs, err := e.Observe(ctx, cr)
	if err != nil {
		t.Fatal(err)
	}
	if obs.ResourceUpToDate || cr.Status.Phase == campaignv1alpha1.PhaseClosed {
		t.Fatalf("the campaign is not closed (phase %q, upToDate %v)", cr.Status.Phase, obs.ResourceUpToDate)
	}
	if msg := conditionMessage(cr); !strings.Contains(msg, "evidence report cannot be recorded") {
		t.Errorf("the condition does not say so: %q", msg)
	}

	// With comments that fit, the same campaign closes and the reason is cleared.
	decide("ok")
	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.BlockedReason != "" {
		t.Errorf("the reason stays after the report was written: %q", cr.Status.BlockedReason)
	}
	cm := &corev1.ConfigMap{}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: evidenceName(cr)}, cm); err != nil {
		t.Fatalf("the report is written once it fits: %v", err)
	}
	if !report.FitsConfigMap([]byte(cm.Data[report.EvidenceKey])) {
		t.Error("the written report is over the limit")
	}
}

func conditionMessage(cr *campaignv1alpha1.AccessReviewCampaign) string {
	for _, c := range cr.Status.Conditions {
		if c.Message != "" {
			return c.Message
		}
	}
	return ""
}

// Access that should have ended is worse than a missing report: at a deadline with onExpiry Revoke, the grants
// nobody decided are revoked BEFORE the report is attempted (Update applies the revocations, then emits the
// evidence), so a report that does not fit never holds a revocation back.
func TestRevocationsAreAppliedEvenWhenTheReportCannotBeWritten(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	cr := newCampaign()
	past := metav1.NewTime(time.Now().Add(-time.Hour))
	cr.Spec.Deadline = &past
	cr.Spec.OnExpiry = campaignv1alpha1.ExpiryRevoke
	if err := e.Update(ctx, cr); err != nil { // snapshot
		t.Fatal(err)
	}
	if _, err := e.Observe(ctx, cr); err != nil {
		t.Fatal(err)
	}
	grants := loadGrants(t, e, cr)
	undecided := findGrant(t, grants, "viewer-mario", "mario.rossi") // the only subject of its binding
	now := metav1.Now()
	for _, g := range grants {
		if g.ID == undecided.ID {
			continue
		}
		cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{GrantID: g.ID, Decision: campaignv1alpha1.DecisionApprove,
			ReviewedBy: "reviewer.one", ReviewedAt: &now, Comment: strings.Repeat("c", 400<<10)}) // three of them: a report of 1.2 MiB
	}

	if err := e.Update(ctx, cr); err != nil {
		t.Fatal(err)
	}
	if cr.Status.BlockedReason == "" {
		t.Fatal("the report was meant not to fit")
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: testStorageNS, Name: evidenceName(cr)}, &corev1.ConfigMap{}); !apierrors.IsNotFound(err) {
		t.Fatalf("no report was meant to be written: %v", err)
	}
	if err := e.kube.Get(ctx, types.NamespacedName{Namespace: "tenant-a", Name: "viewer-mario"}, &rbacv1.RoleBinding{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the grant nobody decided is revoked at the deadline even though the report cannot be written: %v", err)
	}
	// And the ones that were approved are still there.
	if err := e.kube.Get(ctx, types.NamespacedName{Name: "org-admins"}, &rbacv1.ClusterRoleBinding{}); err != nil {
		t.Fatalf("an approved grant was touched: %v", err)
	}
}
