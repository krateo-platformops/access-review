package campaign

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// These tests drive the REAL provider-runtime Reconciler (v1.8.2, the version
// this module builds with) over the fake apiserver, so the order of Observe,
// Update and Delete, the finalizer, and the status the runtime writes back
// between passes are the runtime's own, not the test's.

type stubMgr struct {
	manager.Manager
	c client.Client
	s *runtime.Scheme
}

func (m stubMgr) GetClient() client.Client   { return m.c }
func (m stubMgr) GetScheme() *runtime.Scheme { return m.s }

// connector hands the runtime a fresh external per reconcile, as Connect does
// in the controller (so per-reconcile state, such as the preview memo, starts
// empty each pass).
type freshConnector struct{ e *external }

func (c freshConnector) Connect(context.Context, resource.Managed) (reconciler.ExternalClient, error) {
	e := *c.e
	e.previews = nil
	return &e, nil
}

// reconcileFixture is an auditFixture whose campaign lives in the fake
// apiserver and is reconciled by the runtime.
type reconcileFixture struct {
	*auditFixture
	r   *reconciler.Reconciler
	key types.NamespacedName
}

func newReconcileFixture(t *testing.T, funcs *interceptor.Funcs) *reconcileFixture {
	t.Helper()
	f := newAuditFixture(t, nil, funcs)
	cr := auditCampaign()
	if err := f.e.kube.Create(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	r := reconciler.NewReconciler(stubMgr{c: f.e.kube, s: f.e.kube.Scheme()},
		resource.ManagedKind(campaignv1alpha1.AccessReviewCampaignGroupVersionKind),
		reconciler.WithExternalConnecter(freshConnector{f.e}))
	return &reconcileFixture{auditFixture: f, r: r, key: types.NamespacedName{Name: cr.Name}}
}

func (f *reconcileFixture) pass(t *testing.T) {
	t.Helper()
	_, _ = f.r.Reconcile(context.Background(), reconcile.Request{NamespacedName: f.key})
}

func (f *reconcileFixture) get(t *testing.T) (*campaignv1alpha1.AccessReviewCampaign, error) {
	t.Helper()
	cr := &campaignv1alpha1.AccessReviewCampaign{}
	err := f.e.kube.Get(context.Background(), f.key, cr)
	return cr, err
}

// decide writes decisions on the campaign in the apiserver: Revoke on the
// grants whose binding is named in revoke, Approve on those named in approve,
// the others left undecided.
func (f *reconcileFixture) decide(t *testing.T, revoke, approve []string) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	_, grants, err := f.e.getSnapshot(context.Background(), cr)
	if err != nil || grants == nil {
		t.Fatalf("no snapshot yet (%v)", err)
	}
	now := metav1.Now()
	for _, g := range grants {
		d := ""
		switch {
		case contains(revoke, g.Name) && g.SubjectName != "keeper":
			d = campaignv1alpha1.DecisionRevoke
		case contains(approve, g.Name) || (contains(revoke, g.Name) && g.SubjectName == "keeper"):
			d = campaignv1alpha1.DecisionApprove
		default:
			continue
		}
		cr.Spec.Decisions = append(cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{
			GrantID: g.ID, Decision: d, ReviewedBy: sentinelIdentity, ReviewedAt: &now,
		})
	}
	if err := f.e.kube.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
}

var everyBinding = []string{"solo", "shared", "locked", "team", "org"}

// --- the deletion of a campaign ends, with one kept record per ConfigMap

// A deleting campaign used to call Delete on every requeue: its finalizer was
// never removed, and the kept records grew without end (one per pass).
func TestReconcileDeletionEndsWithOneKeptRecordPerConfigMap(t *testing.T) {
	for _, c := range []struct {
		name  string
		close bool
		kept  int
	}{
		{"in review (snapshot only)", false, 1},
		{"closed (snapshot and evidence)", true, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newReconcileFixture(t, nil)
			f.pass(t) // snapshot
			if c.close {
				f.decide(t, everyBinding, nil)
				f.pass(t) // revocations + evidence
				f.pass(t) // observes the closed campaign
				if cr, _ := f.get(t); cr.Status.Phase != campaignv1alpha1.PhaseClosed {
					t.Fatalf("campaign did not close: phase %q", cr.Status.Phase)
				}
			}
			cr, _ := f.get(t)
			if err := f.e.kube.Delete(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			f.rec.Reset()
			unchanged := f.excludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged)

			for i := 0; i < 5; i++ {
				f.pass(t)
			}

			if _, err := f.get(t); !apierrors.IsNotFound(err) {
				cr, _ := f.get(t)
				t.Fatalf("campaign still present after 5 passes (err %v, finalizers %v)", err, cr.Finalizers)
			}
			recs := f.rec.Records()
			f.assertRecords(t, pick(recs, auditActionRemove, verbDelete, audit.OutcomeDenied), c.kept)
			if len(recs) != c.kept {
				t.Fatalf("the deletion wrote %d records, want only the %d kept-deletion records", len(recs), c.kept)
			}
			if got := f.excludedCount(t, auditing.ActionReconcile, auditing.ReasonUnchanged); got != unchanged {
				t.Fatalf("the deleting passes counted %d unchanged reconciles", got-unchanged)
			}
		})
	}
}

// --- a kept ConfigMap that cannot be read is retried, never recorded blind

func TestDeletionRetriesAnUnreadableConfigMapWithoutRecording(t *testing.T) {
	var failGets atomic.Bool
	f := newReconcileFixture(t, &interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ConfigMap); ok && failGets.Load() && strings.HasSuffix(key.Name, "-snapshot") {
				return apierrors.NewInternalError(errors.New("etcd unavailable"))
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	f.pass(t) // snapshot
	cr, _ := f.get(t)
	if err := f.e.kube.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.rec.Reset()

	failGets.Store(true)
	f.pass(t)
	f.pass(t)
	if n := len(f.rec.Records()); n != 0 {
		t.Fatalf("%d records written while the kept ConfigMap could not be read", n)
	}
	if _, err := f.get(t); err != nil {
		t.Fatalf("the finalizer came off while the deletion had not been recorded: %v", err)
	}

	failGets.Store(false)
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	recs := pick(f.rec.Records(), auditActionRemove, verbDelete, audit.OutcomeDenied)
	f.assertRecords(t, recs, 1)
	if a := attrMap(recs[0]); a[audit.KeyObjectUID] == "" && a[audit.KeyObjectName] == "" {
		t.Error("the kept record does not name the ConfigMap")
	}
	if _, err := f.get(t); !apierrors.IsNotFound(err) {
		t.Fatalf("campaign still present once the read succeeded: %v", err)
	}
}

// --- a grant this controller revoked is not counted again as found gone

func TestRevokedGrantsAreNotRecountedOnLaterPasses(t *testing.T) {
	f := newReconcileFixture(t, nil)
	f.pass(t)                          // snapshot
	f.decide(t, []string{"solo"}, nil) // the rest undecided: the campaign stays open
	f.pass(t)                          // deletes solo, recorded
	if n := len(pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeSuccess)); n != 1 {
		t.Fatalf("%d revoke records, want 1", n)
	}
	f.decide(t, []string{"team"}, nil) // a new decision: Update runs again
	f.pass(t)
	f.pass(t)
	if n := f.excludedCount(t, auditActionRevoke, auditing.ReasonAlreadyApplied); n != 0 {
		t.Fatalf("excluded{revoke.binding,already_applied} = %d: the controller's own revocation was counted as found gone", n)
	}
	cr, _ := f.get(t)
	if !contains(cr.Status.AppliedRevocations, grantID(t, f, "solo")) {
		t.Fatalf("status.appliedRevocations = %v, want solo's grant", cr.Status.AppliedRevocations)
	}
}

// A grant someone else removed is still counted, by a pass that applies
// revocations (team's delete makes Update run).
func TestGrantsRemovedByOthersAreStillCounted(t *testing.T) {
	f := newReconcileFixture(t, nil)
	f.pass(t)
	if err := f.e.kube.Delete(context.Background(), &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "solo", Namespace: sandboxNS}}); err != nil {
		t.Fatal(err)
	}
	f.decide(t, []string{"solo", "team"}, nil)
	f.pass(t)
	if n := f.excludedCount(t, auditActionRevoke, auditing.ReasonAlreadyApplied); n != 1 {
		t.Fatalf("excluded{revoke.binding,already_applied} = %d, want 1", n)
	}
}

func grantID(t *testing.T, f *reconcileFixture, binding string) string {
	t.Helper()
	cr, _ := f.get(t)
	_, grants, _ := f.e.getSnapshot(context.Background(), cr)
	for _, g := range grants {
		if g.Name == binding && g.SubjectName != "keeper" {
			return g.ID
		}
	}
	t.Fatalf("no grant on %s", binding)
	return ""
}

// --- an update the apiserver refused is not attempted again ------------

func TestRefusedUpdateIsNotRetriedOrReRecorded(t *testing.T) {
	var updates atomic.Int32
	f := newReconcileFixture(t, &interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == "shared" {
				updates.Add(1)
				return upstreamErr(schema.GroupResource{Group: rbacGroup, Resource: "rolebindings"}, obj.GetName())
			}
			return c.Update(ctx, obj, opts...)
		},
	})
	f.pass(t)                            // snapshot
	f.decide(t, []string{"shared"}, nil) // others undecided: open
	f.pass(t)                            // refused once, recorded
	f.decide(t, []string{"team"}, nil)   // Update runs again
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	if n := updates.Load(); n != 1 {
		t.Fatalf("the refused update was sent %d times, want once", n)
	}
	f.assertRecords(t, pick(f.rec.Records(), auditActionRevoke, verbUpdate, audit.OutcomeFailure), 1)
	cr, _ := f.get(t)
	if len(cr.Status.ManualActions) != 1 || cr.Status.ManualActions[0].Name != "shared" ||
		!strings.Contains(cr.Status.ManualActions[0].Reason, "the apiserver refused") {
		t.Fatalf("status.manualActions = %+v, want the refused update on shared, with the apiserver's reason, kept across passes", cr.Status.ManualActions)
	}
}

// --- one Namespace read per namespace per reconcile ---------------------

func TestPreviewIsReadOncePerNamespacePerReconcile(t *testing.T) {
	var nsGets atomic.Int32
	f := newReconcileFixture(t, &interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Namespace); ok {
				nsGets.Add(1)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	f.pass(t)
	f.decide(t, everyBinding, nil)
	nsGets.Store(0)
	f.pass(t) // solo, shared, locked, team in tenant-a; org cluster-scoped; evidence in krateo-system
	if n := len(pick(f.rec.Records(), auditActionRevoke, verbDelete, audit.OutcomeSuccess)); n < 2 {
		t.Fatalf("the pass wrote %d deletes, want several records in one namespace", n)
	}
	if n := nsGets.Load(); n != 2 { // tenant-a and krateo-system
		t.Fatalf("%d Namespace reads in one reconcile, want 2 (one per namespace)", n)
	}
}

// --- http.request.method only on a write that was sent -----------------

func TestMethodOnlyOnWritesThatWereSent(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr, err := f.close(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.e.Delete(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	for _, r := range f.rec.Records() {
		a := attrMap(r)
		_, has := a[audit.KeyHTTPMethod]
		if a[audit.KeyAction] == audit.ActionCampaignDecide {
			if has {
				t.Errorf("a decision sends nothing, but carries http.request.method")
			}
			continue
		}
		if sent := a[audit.KeyOutcome] != audit.OutcomeDenied; has != sent {
			t.Errorf("%s %s %s: http.request.method present %v, want %v", a[audit.KeyAction], a[audit.KeyVerb], a[audit.KeyOutcome], has, sent)
		}
	}
}
