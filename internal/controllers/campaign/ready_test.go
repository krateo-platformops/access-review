package campaign

import (
	"context"
	"errors"
	"strings"
	"testing"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler/reconcilertest"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// provider-runtime v1.8.0's Ready contract: every Observe that succeeds sets Ready. One check per
// outcome of Observe, on the revocation fixture. Its three errors (reading the snapshot, reading
// the evidence, parsing it) come before any Ready write, so none is wrapped with
// reconciler.ReadyAssessed.

func observeReady(t *testing.T, e *external, cr *campaignv1alpha1.AccessReviewCampaign) commonv1.Condition {
	t.Helper()
	if _, err := reconcilertest.AssertObserveSetsReady(t, context.Background(), e, cr); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	return cr.GetCondition(commonv1.TypeReady)
}

// snapshotted returns the fixture and a campaign whose grants-in-scope snapshot is taken.
func snapshotted(t *testing.T, funcs *interceptor.Funcs) (*external, *campaignv1alpha1.AccessReviewCampaign) {
	t.Helper()
	e := newRevokeFixture(t, funcs)
	cr := newRevokeCampaign()
	if err := e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	return e, cr
}

func wantReady(t *testing.T, c commonv1.Condition, reason commonv1.ConditionReason, says string) {
	t.Helper()
	if c.Reason != reason || !strings.Contains(c.Message, says) {
		t.Fatalf("want Ready %s saying %q, got %s %q", reason, says, c.Reason, c.Message)
	}
}

func TestReadyWhileTheSnapshotIsPending(t *testing.T) {
	e := newRevokeFixture(t, nil)
	wantReady(t, observeReady(t, e, newRevokeCampaign()), commonv1.ReasonUnavailable, "snapshot")
}

func TestReadyInReview(t *testing.T) {
	e, cr := snapshotted(t, nil)
	wantReady(t, observeReady(t, e, cr), commonv1.ReasonAvailable, "awaiting a decision")
}

func TestReadyWithRevocationsToApply(t *testing.T) {
	e, cr := snapshotted(t, nil)
	decide(t, e, cr, "gina")
	wantReady(t, observeReady(t, e, cr), commonv1.ReasonUnavailable, "revocation(s) to apply")
}

func TestReadyWhenABindingCannotBeRead(t *testing.T) {
	e, cr := snapshotted(t, &interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*rbacv1.ClusterRoleBinding); ok && key.Name == "admins" {
				return errors.New("injected: read timeout")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	decide(t, e, cr, "root")
	wantReady(t, observeReady(t, e, cr), commonv1.ReasonUnavailable, "could not be read")
}

func TestReadyWhenReviewIsCompleteButEvidenceIsPending(t *testing.T) {
	e, cr := snapshotted(t, nil)
	decide(t, e, cr) // every grant approved: nothing to revoke
	wantReady(t, observeReady(t, e, cr), commonv1.ReasonUnavailable, "evidence report pending")
}

func TestReadyWhenClosed(t *testing.T) {
	e, cr := snapshotted(t, nil)
	decide(t, e, cr)
	if err := e.Update(context.Background(), cr); err != nil { // emits the evidence report
		t.Fatal(err)
	}
	wantReady(t, observeReady(t, e, cr), commonv1.ReasonAvailable, "campaign closed")
	if cr.Status.Phase != campaignv1alpha1.PhaseClosed {
		t.Fatalf("want phase %s, got %s", campaignv1alpha1.PhaseClosed, cr.Status.Phase)
	}
}
