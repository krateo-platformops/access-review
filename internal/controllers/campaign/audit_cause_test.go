package campaign

import (
	"context"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/audit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// decideByObjects writes one AccessReviewDecision object per grant of the snapshot (the way the portal decides),
// each with a uid of its own, and returns the uid by grant id.
func (f *auditFixture) decideByObjects(t *testing.T, cr *campaignv1alpha1.AccessReviewCampaign, decision string) map[string]string {
	t.Helper()
	_, grants, err := f.e.getSnapshot(context.Background(), cr)
	if err != nil {
		t.Fatal(err)
	}
	uids := map[string]string{}
	for i, g := range grants {
		uid := "uid-decision-" + string(rune('a'+i))
		d := &campaignv1alpha1.AccessReviewDecision{
			ObjectMeta: metav1.ObjectMeta{Name: cr.Name + "-" + g.ID, UID: types.UID(uid), Generation: 1},
			Spec: campaignv1alpha1.AccessReviewDecisionSpec{
				Campaign: cr.Name, GrantID: g.ID, Decision: decision, ReviewedBy: sentinelIdentity,
			},
		}
		if err := f.e.kube.Create(context.Background(), d); err != nil {
			t.Fatal(err)
		}
		uids[g.ID] = uid
	}
	return uids
}

// A revocation that a person decided names the decision, each grant its own: two subjects of one binding give two
// records with two different decisions. Control: the campaign's uid is not any of them (the old behaviour named the
// campaign on every record, which fails every assertion here).
func TestRevokeRecordNamesTheDecision(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	f.snapshot(t, cr)
	uids := f.decideByObjects(t, cr, campaignv1alpha1.DecisionRevoke)
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	recs := pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeSuccess)
	if len(recs) < 3 {
		t.Fatalf("%d revoke records, want at least 3", len(recs))
	}
	known := map[string]bool{}
	for _, u := range uids {
		known[u] = true
	}
	seenOnShared := map[string]bool{}
	for _, r := range recs {
		a := attrMap(r)
		uid := a[audit.KeyCauseUID]
		if a[audit.KeyCauseResource] != "accessreviewdecisions" || !known[uid] {
			t.Errorf("revoke of %s: cause_ref resource %q uid %q, want one of the decisions", a[audit.KeyObjectName], a[audit.KeyCauseResource], uid)
		}
		if uid == testCampaignUID {
			t.Errorf("revoke of %s still names the campaign", a[audit.KeyObjectName])
		}
		if a[audit.KeyCauseGeneration] != "1" || a[audit.KeyCauseName] == "" {
			t.Errorf("revoke of %s: cause_ref generation %q name %q", a[audit.KeyObjectName], a[audit.KeyCauseGeneration], a[audit.KeyCauseName])
		}
		if _, ok := a[audit.KeyCauseNamespace]; ok {
			t.Errorf("a decision is cluster-scoped, but cause_ref names a namespace")
		}
		if a[audit.KeyObjectName] == "shared" {
			seenOnShared[uid] = true
		}
	}
	if len(seenOnShared) != 2 {
		t.Errorf("the two subjects of the binding \"shared\" name %d distinct decisions, want 2", len(seenOnShared))
	}
	// the snapshot and the evidence report keep naming the campaign
	for _, r := range f.rec.Records() {
		a := attrMap(r)
		if a[audit.KeyAction] == auditActionRevoke || a[audit.KeyAction] == audit.ActionCampaignDecide {
			continue
		}
		if a[audit.KeyCauseResource] != "accessreviewcampaigns" || a[audit.KeyCauseUID] != testCampaignUID {
			t.Errorf("%s names cause %q %q, want the campaign", a[audit.KeyAction], a[audit.KeyCauseResource], a[audit.KeyCauseUID])
		}
	}
}

// A revocation by the deadline has no decision: the campaign stays the cause. A decision in spec.decisions has no
// object of its own: the campaign too.
func TestRevokeRecordNamesTheCampaignWithoutADecisionObject(t *testing.T) {
	check := func(t *testing.T, f *auditFixture) {
		t.Helper()
		recs := pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeSuccess)
		if len(recs) == 0 {
			t.Fatal("no revoke record")
		}
		for _, r := range recs {
			a := attrMap(r)
			if a[audit.KeyCauseResource] != "accessreviewcampaigns" || a[audit.KeyCauseUID] != testCampaignUID {
				t.Errorf("cause %q %q, want the campaign", a[audit.KeyCauseResource], a[audit.KeyCauseUID])
			}
		}
	}
	t.Run("deadline", func(t *testing.T) {
		f := newAuditFixture(t, nil, nil)
		cr := auditCampaign()
		f.snapshot(t, cr)
		past := metav1.NewTime(time.Now().Add(-time.Hour))
		cr.Spec.Deadline = &past
		cr.Spec.OnExpiry = campaignv1alpha1.ExpiryRevoke
		if err := f.e.Update(context.Background(), cr); err != nil {
			t.Fatal(err)
		}
		check(t, f)
	})
	t.Run("spec.decisions", func(t *testing.T) {
		f := newAuditFixture(t, nil, nil)
		if _, err := f.close(t); err != nil {
			t.Fatal(err)
		}
		check(t, f)
	})
}
