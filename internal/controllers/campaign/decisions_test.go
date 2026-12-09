package campaign

import (
	"context"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func decisionObj(campaign, grant, decision, by string, at time.Time) *campaignv1alpha1.AccessReviewDecision {
	return &campaignv1alpha1.AccessReviewDecision{
		ObjectMeta: metav1.ObjectMeta{Name: campaign + "-" + grant, CreationTimestamp: metav1.NewTime(at)},
		Spec:       campaignv1alpha1.AccessReviewDecisionSpec{Campaign: campaign, GrantID: grant, Decision: decision, ReviewedBy: by},
	}
}

func TestReviewDecisions(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: "q"}}
	grants := []report.GrantRecord{
		{ID: "g1", Reviewer: "carol"},
		{ID: "g2", Reviewer: "dan"},
		{ID: "g3", Reviewer: ""},
	}
	at := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	for _, d := range []*campaignv1alpha1.AccessReviewDecision{
		decisionObj("q", "g1", "Revoke", "carol", at),     // the assigned reviewer: counts
		decisionObj("q", "g2", "Approve", "carol", at),    // not the assigned reviewer: ignored
		decisionObj("q", "g3", "Approve", "anyone", at),   // no reviewer assigned to the grant: counts
		decisionObj("q", "gX", "Revoke", "carol", at),     // not in the snapshot: ignored
		decisionObj("other", "g1", "Revoke", "carol", at), // another campaign's: never read
	} {
		if err := e.kube.Create(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	// A decision written into the campaign itself is applied as written, until an object overrides it.
	cr.Spec.Decisions = []campaignv1alpha1.ReviewDecision{
		{GrantID: "g1", Decision: "Approve", ReviewedBy: "someone"},
		{GrantID: "g2", Decision: "Approve", ReviewedBy: "dan"},
	}

	got, ignored, err := e.reviewDecisions(ctx, cr, grants)
	if err != nil {
		t.Fatal(err)
	}
	if d := got["g1"]; d.Decision != "Revoke" || d.ReviewedBy != "carol" {
		t.Fatalf("g1 = %+v, want the object's Revoke by carol to override the campaign's Approve", d)
	}
	if d := got["g1"]; d.ReviewedAt == nil || !d.ReviewedAt.Time.Equal(at) {
		t.Fatalf("g1 reviewedAt = %v, want the object's creationTimestamp %v", d.ReviewedAt, at)
	}
	if d := got["g2"]; d.Decision != "Approve" || d.ReviewedBy != "dan" {
		t.Fatalf("g2 = %+v, want the campaign's own Approve by dan (the object by carol is not the assigned reviewer's)", d)
	}
	if d, ok := got["g3"]; !ok || d.Decision != "Approve" {
		t.Fatalf("g3 = %+v, want the decision of a grant with no assigned reviewer", d)
	}
	if _, ok := got["gX"]; ok {
		t.Fatal("a decision on a grant that is not in the snapshot was applied")
	}
	if len(ignored) != 2 || !strings.Contains(ignored[0], "q-g2: decided by carol, grant assigned to dan") || !strings.Contains(ignored[1], "q-gX") {
		t.Fatalf("ignored = %v, want the q-g2 and q-gX notes", ignored)
	}
}

func TestReviewDecisionsIgnoredNotesAreCapped(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: "q"}}
	for i := 0; i < maxIgnored+10; i++ {
		id := "x" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if err := e.kube.Create(ctx, decisionObj("q", id, "Revoke", "carol", time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	_, ignored, err := e.reviewDecisions(ctx, cr, nil)
	if err != nil || len(ignored) != maxIgnored {
		t.Fatalf("ignored = %d (err %v), want it capped at %d", len(ignored), err, maxIgnored)
	}
}
