package campaign

import (
	"context"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// A review uses only its own snapshot, report and decisions. The names of all three are built from the campaign's
// name, which a later campaign can carry again.

const uidAnnotation = "accessreview.krateo.io/campaign-uid"

var reviewCreated = time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

// record is a ConfigMap that exists before the campaign's first pass. uid is its mark, "" for none.
type record struct {
	name, uid string
	created   time.Time
}

// firstPasses: the runtime adds its finalizer in the first pass and takes over what the apiserver stored, so a status
// is there from the second pass, which that write triggers.
func (f *reconcileFixture) firstPasses(t *testing.T) {
	t.Helper()
	f.pass(t)
	f.pass(t)
}

// newNamesFixture is a reconcileFixture whose campaign was created at reviewCreated, beside the given records.
// They hold one grant, the binding solo.
func newNamesFixture(t *testing.T, records ...record) *reconcileFixture {
	t.Helper()
	ctx := context.Background()
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	cr.CreationTimestamp = metav1.NewTime(reviewCreated)
	grant := report.GrantRecord{ID: soloID, BindingKind: kindRoleBinding, Namespace: sandboxNS, Name: "solo",
		RoleRef: report.RoleRef{Kind: "ClusterRole", Name: "view"}, SubjectKind: rbacv1.UserKind, SubjectName: sentinelAffected, Reviewer: sentinelIdentity}
	snapshot, err := report.MarshalGrants([]report.GrantRecord{grant})
	if err != nil {
		t.Fatal(err)
	}
	ev := &report.Evidence{Campaign: cr.Name, Grants: []report.EvidenceGrant{{GrantRecord: grant, Outcome: report.OutcomeKept}}}
	evidence, sha, err := ev.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: r.name, Namespace: testStorageNS, UID: types.UID("uid-" + r.name),
			CreationTimestamp: metav1.NewTime(r.created), Annotations: map[string]string{}},
			Data: map[string]string{report.SnapshotKey: string(snapshot)}}
		if strings.HasSuffix(r.name, "-evidence") {
			cm.Data = map[string]string{report.EvidenceKey: string(evidence)}
			cm.Annotations[report.ChecksumAnnotation] = sha
		}
		if r.uid != "" {
			cm.Annotations[uidAnnotation] = r.uid
		}
		if err := f.e.kube.Create(ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.e.kube.Create(ctx, cr); err != nil {
		t.Fatal(err)
	}
	r := reconciler.NewReconciler(stubMgr{c: f.e.kube, s: f.e.kube.Scheme()},
		resource.ManagedKind(campaignv1alpha1.AccessReviewCampaignGroupVersionKind),
		reconciler.WithExternalConnecter(freshConnector{f.e}))
	return &reconcileFixture{auditFixture: f, r: r, key: types.NamespacedName{Name: cr.Name}}
}

var soloID = report.GrantID(kindRoleBinding, sandboxNS, "solo", rbacv1.UserKind, "", sentinelAffected)

// stored is every ConfigMap of the storage namespace, as "name uid resourceVersion".
func (f *reconcileFixture) stored(t *testing.T) string {
	t.Helper()
	list := &corev1.ConfigMapList{}
	if err := f.e.kube.List(context.Background(), list, client.InNamespace(testStorageNS)); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, cm := range list.Items {
		out = append(out, cm.Name+" "+string(cm.UID)+" "+cm.ResourceVersion)
	}
	return strings.Join(out, ", ")
}

func (f *reconcileFixture) hasBinding(t *testing.T, name string) bool {
	t.Helper()
	err := f.e.kube.Get(context.Background(), types.NamespacedName{Namespace: sandboxNS, Name: name}, &rbacv1.RoleBinding{})
	if client.IgnoreNotFound(err) != nil {
		t.Fatal(err)
	}
	return err == nil
}

const (
	snapName = "q4-review-snapshot"
	evName   = "q4-review-evidence"
)

func TestReviewDoesNotStartOnTheRecordsOfAnother(t *testing.T) {
	before, after := reviewCreated.Add(-time.Second), reviewCreated.Add(time.Minute)
	for _, c := range []struct {
		name    string
		records []record
	}{
		{"snapshot", []record{{snapName, "another-uid", before}}},
		{"report", []record{{evName, "another-uid", before}}},
		{"both", []record{{snapName, "another-uid", before}, {evName, "another-uid", before}}},
		{"both, restored later", []record{{snapName, "another-uid", after}, {evName, "another-uid", after}}},
		{"snapshot of an earlier version", []record{{snapName, "", before}}},
		{"report of an earlier version", []record{{evName, "", before}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newNamesFixture(t, c.records...)
			// A revocation is asked for: it must not be applied.
			cr, _ := f.get(t)
			cr.Spec.Decisions = []campaignv1alpha1.ReviewDecision{{GrantID: soloID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: sentinelIdentity}}
			if err := f.e.kube.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			// Its status may already refer to them.
			ref := &campaignv1alpha1.ObjectRef{Namespace: testStorageNS, Name: evName}
			one, at := 1, metav1.NewTime(reviewCreated)
			cr.Status = campaignv1alpha1.AccessReviewCampaignStatus{Phase: campaignv1alpha1.PhaseClosed, SnapshotRef: ref, SnapshotAt: &at,
				EvidenceRef: ref, EvidenceSHA256: "x", ClosedAt: &at, TotalGrants: &one, Decided: &one}
			if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			records := f.stored(t)
			for i := 0; i < 3; i++ {
				f.pass(t)
			}

			cr, err := f.get(t)
			if err != nil {
				t.Fatal(err)
			}
			st := cr.Status
			if st.Phase != campaignv1alpha1.PhaseOpen || !strings.Contains(st.BlockedReason, "another name") {
				t.Errorf("phase %q, blockedReason %q, want Open and the advice to use another name", st.Phase, st.BlockedReason)
			}
			if st.SnapshotRef != nil || st.EvidenceRef != nil || st.EvidenceSHA256 != "" || st.ClosedAt != nil || st.TotalGrants != nil {
				t.Errorf("the status refers to the other review: %+v", st)
			}
			if got := f.stored(t); got != records {
				t.Errorf("ConfigMaps are %q, want them as before: %q", got, records)
			}
			if !f.hasBinding(t, "solo") {
				t.Error("a grant was revoked")
			}
			if n := len(f.rec.Records()); n != 0 {
				t.Errorf("%d audit records, want none: nothing was done", n)
			}

			// Its deletion ends, and leaves the other review's ConfigMaps alone.
			if err := f.e.kube.Delete(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				f.pass(t)
			}
			if _, err := f.get(t); !apierrors.IsNotFound(err) {
				t.Errorf("the campaign is still there: %v", err)
			}
			if got := f.stored(t); got != records {
				t.Errorf("after the deletion the ConfigMaps are %q, want %q", got, records)
			}
			if n := len(f.rec.Records()); n != 0 {
				t.Errorf("the deletion wrote %d audit records about another review's ConfigMaps", n)
			}
		})
	}
}

func TestReviewGoesOnWhenItsNameIsFree(t *testing.T) {
	another := record{evName, "another-uid", reviewCreated.Add(-time.Hour)}
	for _, c := range []struct {
		name    string
		records []record
	}{
		{"before its snapshot", []record{another}},
		{"after its snapshot", []record{another, {snapName, testCampaignUID, reviewCreated.Add(time.Second)}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newNamesFixture(t, c.records...)
			f.firstPasses(t)
			if cr, _ := f.get(t); cr.Status.BlockedReason == "" {
				t.Fatal("control: the review is not blocked")
			}
			if err := f.e.kube.Delete(context.Background(), &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: evName, Namespace: testStorageNS}}); err != nil {
				t.Fatal(err)
			}
			f.pass(t)
			f.pass(t)
			cr, _ := f.get(t)
			if cr.Status.Phase != campaignv1alpha1.PhaseInReview || cr.Status.BlockedReason != "" {
				t.Fatalf("phase %q, blockedReason %q, want InReview and no reason", cr.Status.Phase, cr.Status.BlockedReason)
			}
		})
	}
}

func TestReviewKeepsItsRecordsFromAnEarlierVersion(t *testing.T) {
	for _, c := range []struct {
		name    string
		created time.Time
	}{{"same second", reviewCreated}, {"later", reviewCreated.Add(time.Hour)}} {
		t.Run(c.name, func(t *testing.T) {
			running := newNamesFixture(t, record{snapName, "", c.created})
			running.firstPasses(t)
			if cr, _ := running.get(t); cr.Status.Phase != campaignv1alpha1.PhaseInReview || cr.Status.TotalGrants == nil || *cr.Status.TotalGrants != 1 {
				t.Errorf("a running review: %+v, want InReview on its one grant", cr.Status)
			}
			closed := newNamesFixture(t, record{snapName, "", c.created}, record{evName, "", c.created})
			records := closed.stored(t)
			closed.firstPasses(t)
			if cr, _ := closed.get(t); cr.Status.Phase != campaignv1alpha1.PhaseClosed || cr.Status.EvidenceRef == nil || cr.Status.BlockedReason != "" {
				t.Errorf("a closed review: %+v, want Closed with its report", cr.Status)
			}
			if got := closed.stored(t); got != records {
				t.Errorf("ConfigMaps are %q, want %q", got, records)
			}
		})
	}
}

func TestReviewMarksItsRecords(t *testing.T) {
	f := newNamesFixture(t)
	f.pass(t)
	f.decide(t, nil, everyBinding)
	f.pass(t)
	f.pass(t)
	if cr, _ := f.get(t); cr.Status.Phase != campaignv1alpha1.PhaseClosed {
		t.Fatalf("phase %q, want Closed", cr.Status.Phase)
	}
	for _, name := range []string{snapName, evName} {
		cm := &corev1.ConfigMap{}
		if err := f.e.kube.Get(context.Background(), types.NamespacedName{Namespace: testStorageNS, Name: name}, cm); err != nil {
			t.Fatal(err)
		}
		if got := cm.Annotations[uidAnnotation]; got != testCampaignUID {
			t.Errorf("%s carries the uid %q, want the campaign's", name, got)
		}
	}
}

func TestReviewDecisionsOlderThanTheReview(t *testing.T) {
	e := newFixture(t)
	ctx := context.Background()
	cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: "q", CreationTimestamp: metav1.NewTime(reviewCreated)}}
	for grant, at := range map[string]time.Time{"g1": reviewCreated.Add(-time.Second), "g2": reviewCreated, "g3": reviewCreated.Add(time.Second)} {
		if err := e.kube.Create(ctx, decisionObj("q", grant, "Revoke", "carol", at)); err != nil {
			t.Fatal(err)
		}
	}
	got, ignored, err := e.reviewDecisions(ctx, cr, []report.GrantRecord{{ID: "g1", Reviewer: "carol"}, {ID: "g2", Reviewer: "carol"}, {ID: "g3", Reviewer: "carol"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["g1"]; ok {
		t.Error("a decision older than the review counts")
	}
	if _, ok := got["g2"]; !ok {
		t.Error("a decision of the same second does not count")
	}
	if _, ok := got["g3"]; !ok {
		t.Error("a later decision does not count")
	}
	if len(ignored) != 1 || ignored[0] != "q-g1: created before this review" {
		t.Errorf("ignored = %v, want q-g1", ignored)
	}
}

func (f *reconcileFixture) add(t *testing.T, d *campaignv1alpha1.AccessReviewDecision) {
	t.Helper()
	if err := f.e.kube.Create(context.Background(), d); err != nil {
		t.Fatal(err)
	}
}

func TestReviewDoesNotStartAfterOlderDecisions(t *testing.T) {
	f := newNamesFixture(t)
	older := decisionObj("q4-review", soloID, campaignv1alpha1.DecisionRevoke, sentinelIdentity, reviewCreated.Add(-time.Second))
	f.add(t, older)
	f.firstPasses(t)
	f.pass(t)
	cr, _ := f.get(t)
	if cr.Status.Phase != campaignv1alpha1.PhaseOpen || !strings.Contains(cr.Status.BlockedReason, "another name") {
		t.Errorf("phase %q, blockedReason %q, want Open and the advice to use another name", cr.Status.Phase, cr.Status.BlockedReason)
	}
	if got := f.stored(t); got != "" || !f.hasBinding(t, "solo") || len(f.rec.Records()) != 0 {
		t.Errorf("ConfigMaps %q, binding there %v, %d audit records; want nothing done", got, f.hasBinding(t, "solo"), len(f.rec.Records()))
	}

	if err := f.e.kube.Delete(context.Background(), older); err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	f.pass(t)
	if cr, _ := f.get(t); cr.Status.Phase != campaignv1alpha1.PhaseInReview || cr.Status.BlockedReason != "" {
		t.Errorf("without the older decision: phase %q, blockedReason %q, want InReview and no reason", cr.Status.Phase, cr.Status.BlockedReason)
	}
}

func TestReviewStartsBesideOtherDecisions(t *testing.T) {
	for _, c := range []struct {
		name string
		d    *campaignv1alpha1.AccessReviewDecision
	}{
		{"same second", decisionObj("q4-review", soloID, campaignv1alpha1.DecisionApprove, sentinelIdentity, reviewCreated)},
		{"older, of another review", decisionObj("q3-review", soloID, campaignv1alpha1.DecisionApprove, sentinelIdentity, reviewCreated.Add(-time.Hour))},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newNamesFixture(t)
			f.add(t, c.d)
			f.firstPasses(t)
			f.pass(t)
			if cr, _ := f.get(t); cr.Status.Phase != campaignv1alpha1.PhaseInReview {
				t.Errorf("phase %q, blockedReason %q, want InReview", cr.Status.Phase, cr.Status.BlockedReason)
			}
		})
	}
}

func TestRunningReviewIgnoresOlderDecisions(t *testing.T) {
	f := newNamesFixture(t, record{snapName, testCampaignUID, reviewCreated.Add(time.Second)})
	f.add(t, decisionObj("q4-review", soloID, campaignv1alpha1.DecisionRevoke, sentinelIdentity, reviewCreated.Add(-time.Second)))
	f.firstPasses(t)
	f.pass(t)
	cr, _ := f.get(t)
	if cr.Status.Phase != campaignv1alpha1.PhaseInReview || len(cr.Status.IgnoredDecisions) != 1 || !f.hasBinding(t, "solo") {
		t.Errorf("phase %q, ignored %v, binding there %v; want InReview, one ignored decision and the binding", cr.Status.Phase, cr.Status.IgnoredDecisions, f.hasBinding(t, "solo"))
	}
}

// Update looks again right before the snapshot, at the apiserver and not in the cache, which does not have it yet.
func TestUpdateLooksForOlderDecisions(t *testing.T) {
	f, server := newNamesFixture(t), newNamesFixture(t)
	server.add(t, decisionObj("q4-review", soloID, campaignv1alpha1.DecisionRevoke, sentinelIdentity, reviewCreated.Add(-time.Second)))
	f.e.nsReader = server.e.kube
	cr, _ := f.get(t)
	if err := f.e.Update(context.Background(), cr); err == nil {
		t.Error("Update went on")
	}
	if got := f.stored(t); got != "" {
		t.Errorf("ConfigMaps %q, want none", got)
	}
}
