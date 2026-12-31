package campaign

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/access-review/internal/controllers/common/option"
)

var (
	errPass    = errors.New("failed")
	pacingItem = reconcile.Request{NamespacedName: types.NamespacedName{Name: "a"}}
)

// pacing runs passes through what Setup gives the controller, and returns how long the controller would wait after each,
// the way controller-runtime decides it.
func pacing(t *testing.T) (func(res reconcile.Result, err error) time.Duration, *retryPauses) {
	t.Helper()
	var res reconcile.Result
	var err error
	o := option.ControllerOptions{MinErrorRetryInterval: time.Second, MaxErrorRetryInterval: time.Minute}
	o.GlobalRateLimiter = option.GlobalLimit(5)
	opts, r := paced("test", reconcile.Func(func(context.Context, reconcile.Request) (reconcile.Result, error) { return res, err }), o)
	return func(wantRes reconcile.Result, wantErr error) time.Duration {
		t.Helper()
		res, err = wantRes, wantErr
		got, gotErr := r.Reconcile(context.Background(), pacingItem)
		switch {
		case gotErr != nil:
			return opts.RateLimiter.When(pacingItem)
		case got.RequeueAfter > 0:
			opts.RateLimiter.Forget(pacingItem)
			return got.RequeueAfter
		case got.Requeue: //nolint:staticcheck // the runtime still returns it
			return opts.RateLimiter.When(pacingItem)
		}
		opts.RateLimiter.Forget(pacingItem)
		return 0
	}, opts.RateLimiter.(*retryPauses)
}

var (
	again = reconcile.Result{Requeue: true}
	done  = reconcile.Result{}
	// the doubling pauses, in seconds
	doubling = []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
)

func TestSuccessfulPassesAreNotSlowed(t *testing.T) {
	pass, _ := pacing(t)
	for i := range 30 {
		if d := pass(done, nil); d != 0 {
			t.Fatalf("pass %d: held back for %s", i+1, d)
		}
	}
}

func TestErrorsOnlyBackOff(t *testing.T) {
	pass, _ := pacing(t)
	for _, want := range doubling {
		if d := pass(done, errPass); d != want*time.Second {
			t.Fatalf("after an error: %s, want %ds", d, want)
		}
	}
	for _, success := range []reconcile.Result{done, {RequeueAfter: time.Minute}} {
		pass(success, nil)
		if d := pass(done, errPass); d != time.Second {
			t.Fatalf("the first error after %+v: %s, want 1s", success, d)
		}
	}
}

// A conflict, or a requested deletion of something that is still there, asks to run again with no error, pass after pass.
func TestRunningAgainOnlyBacksOff(t *testing.T) {
	pass, _ := pacing(t)
	for _, want := range doubling {
		if d := pass(again, nil); d != want*time.Second {
			t.Fatalf("a pass that asks to run again: %s, want %ds", d, want)
		}
	}
	pass(done, nil)
	if d := pass(again, nil); d != time.Second {
		t.Fatalf("after a success: %s, want 1s", d)
	}
}

func TestAfterErrorsTheNextRunsAreSoon(t *testing.T) {
	pass, _ := pacing(t)
	for range 5 {
		pass(done, errPass)
	}
	for _, want := range []time.Duration{1, 2} {
		if d := pass(again, nil); d != want*time.Second {
			t.Fatalf("a pass that asks to run again after errors: %s, want %ds", d, want)
		}
	}
}

func TestAlternatingStillBacksOff(t *testing.T) {
	pass, _ := pacing(t)
	for i, want := range doubling {
		if d := pass(done, errPass); d != time.Second {
			t.Fatalf("round %d, the error: %s, want 1s", i+1, d)
		}
		if d := pass(again, nil); d != want*time.Second {
			t.Fatalf("round %d, the pass that asks to run again: %s, want %ds", i+1, d, want)
		}
	}
}

// Above the global limit a pass is held back before it runs; that must change neither count.
func TestTheGlobalLimitChangesNoCount(t *testing.T) {
	for name, kind := range map[string]struct {
		res reconcile.Result
		err error
	}{"errors": {done, errPass}, "running again": {again, nil}} {
		pass, _ := pacing(t)
		held, last := 0, time.Duration(0)
		for range 60 {
			d := pass(kind.res, kind.err)
			if d > 0 && d < time.Second {
				held++
				continue
			}
			if d < last {
				t.Fatalf("%s: the pause went back from %s to %s", name, last, d)
			}
			last = d
		}
		if held == 0 || last != time.Minute {
			t.Fatalf("%s: held back %d times, last pause %s", name, held, last)
		}
	}
}

// The pass that removes the finalizer, and the one that finds the campaign gone, succeed: nothing stays of it.
func TestASuccessKeepsNothing(t *testing.T) {
	pass, p := pacing(t)
	pass(again, nil)
	pass(done, errPass)
	pass(done, nil)
	if n := p.NumRequeues(pacingItem); n != 0 || len(p.failed) != 0 {
		t.Fatalf("%d counts and %d entries are left", n, len(p.failed))
	}
}
