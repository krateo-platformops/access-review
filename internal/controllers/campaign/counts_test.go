package campaign

import (
	"context"
	"errors"
	"testing"

	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// status.revoked counts only the revocations in effect, status.needsPerson the ones left to a person.

func (f *reconcileFixture) counts(t *testing.T) (revoked, needsPerson int) {
	t.Helper()
	cr, err := f.get(t)
	if err != nil {
		t.Fatal(err)
	}
	return ptr.Deref(cr.Status.Revoked, -1), ptr.Deref(cr.Status.NeedsPerson, -1)
}

func (f *reconcileFixture) assertCounts(t *testing.T, when string, revoked, needsPerson int) {
	t.Helper()
	if r, n := f.counts(t); r != revoked || n != needsPerson {
		t.Errorf("%s: status.revoked=%d needsPerson=%d, want %d and %d", when, r, n, revoked, needsPerson)
	}
}

func TestARevocationLeftToAPersonIsNotCountedAsRevoked(t *testing.T) {
	f := newReconcileFixture(t, nil)
	f.pass(t) // snapshot
	f.decide(t, []string{"solo", "locked"}, nil)
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	f.assertCounts(t, "in review", 1, 1)

	f.decide(t, nil, []string{"shared", "team", "org"})
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	cr, _ := f.get(t)
	if cr.Status.EvidenceRef == nil {
		t.Fatalf("the campaign did not close (phase %q)", cr.Status.Phase)
	}
	f.assertCounts(t, "closed", 1, 1)

	// A campaign closed by an earlier version has the number of decisions there, and no needsPerson.
	cr.Status.Revoked, cr.Status.NeedsPerson = ptr.To(2), nil
	if err := f.e.kube.Status().Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	f.pass(t)
	f.assertCounts(t, "closed, after a status written by an earlier version", 1, 1)
}

func TestARevocationThatFailsIsNotCountedAsRevoked(t *testing.T) {
	f := newReconcileFixture(t, &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			if obj.GetName() == "solo" {
				return errors.New("the apiserver is unavailable")
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	f.pass(t)
	f.decide(t, []string{"solo"}, nil)
	for i := 0; i < 3; i++ {
		f.pass(t)
	}
	f.assertCounts(t, "delete failing", 0, 0)
}
