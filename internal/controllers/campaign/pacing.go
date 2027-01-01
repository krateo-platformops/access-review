package campaign

import (
	"context"
	"sync"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/ratelimiter"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/krateo-platformops/access-review/internal/controllers/common/option"
)

// retryPauses is the pause before a campaign's next pass after one that failed or asks to run again at once. The runtime
// asks to run again, with no error, after a write conflict and after each deletion it requested. The two are counted
// apart, and each pause doubles with its own count, from the minimum to the maximum:
//   - errors: a pass without an error starts the count over;
//   - runs asked for again: only a pass with neither an error nor that request starts the count over, so that a loop
//     which fails every other time still slows down.
//
// Forget does nothing, because the controller calls it for every pass that asks to come back later, also one the global
// limit holds back before anything was done; done says how a pass ended.
type retryPauses struct {
	errs, repeats workqueue.TypedRateLimiter[reconcile.Request]

	mu     sync.Mutex
	failed map[reconcile.Request]bool // the last pass ended with an error
}

func newRetryPauses(minPause, maxPause time.Duration) *retryPauses {
	counter := func() workqueue.TypedRateLimiter[reconcile.Request] {
		return workqueue.NewTypedItemExponentialFailureRateLimiter[reconcile.Request](minPause, maxPause)
	}
	return &retryPauses{errs: counter(), repeats: counter(), failed: map[reconcile.Request]bool{}}
}

func (p *retryPauses) done(req reconcile.Request, res reconcile.Result, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.failed[req] = true
		return
	}
	delete(p.failed, req)
	p.errs.Forget(req)
	if !res.Requeue { //nolint:staticcheck // the runtime still returns it
		p.repeats.Forget(req)
	}
}

// When counts one more pass of the kind the last one was, and returns its pause.
func (p *retryPauses) When(req reconcile.Request) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failed[req] {
		return p.errs.When(req)
	}
	return p.repeats.When(req)
}

func (p *retryPauses) Forget(reconcile.Request) {}

func (p *retryPauses) NumRequeues(req reconcile.Request) int {
	return p.errs.NumRequeues(req) + p.repeats.NumRequeues(req)
}

// paced returns the controller's options and the reconciler it runs: the global limit bounds how many passes start per
// second, and only errors and passes that ask to run again make a campaign wait longer.
func paced(name string, r reconcile.Reconciler, o option.ControllerOptions) (controller.Options, reconcile.Reconciler) {
	p := newRetryPauses(o.MinErrorRetryInterval, o.MaxErrorRetryInterval)
	opts := o.ForControllerRuntime()
	opts.RateLimiter = p
	return opts, ratelimiter.New(name, reconcile.Func(func(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
		res, err := r.Reconcile(ctx, req)
		p.done(req, res, err)
		return res, err
	}), o.GlobalRateLimiter)
}
