package campaign

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	otellogging "github.com/krateo-platformops/access-review/internal/logging"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The sender runs beside the reconciles and shares nothing with them but the stored objects, so an endpoint that does not
// answer holds up no campaign.
const (
	sendBatch   = 256
	sendTimeout = 30 * time.Second
	// The wait after a request that failed grows from sendRetryMin to sendRetryMax.
	sendRetryMin = time.Second
	sendRetryMax = time.Minute
	noticeEvery  = 10 * time.Minute
)

// errWaiting: the endpoint did not accept the records.
type errWaiting struct{ why otellogging.Failure }

func (e *errWaiting) Error() string {
	return "the OTLP endpoint did not accept the records: " + e.why.Text
}

// NeedLeaderElection makes the sender run only where the reconciles run.
func (t *trail) NeedLeaderElection() bool { return true }

// Start sends what waits until ctx ends. What is not sent by then is still stored.
func (t *trail) Start(ctx context.Context) error {
	var listed time.Time
	wait := sendRetryMin
	for {
		next := sendRetryMax
		// Again from time to time, for an object whose campaign went while this controller could not see to it.
		if t.now().Sub(listed) >= noticeEvery && t.list(ctx) {
			listed = t.now()
		}
		if err := t.round(ctx); err != nil {
			next, wait = wait, min(2*wait, sendRetryMax)
		} else {
			wait = sendRetryMin
		}
		// A new step wakes the sender, but does not shorten the wait after a failure.
		wake := t.wake
		if next != sendRetryMax || wait != sendRetryMin {
			wake = nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-time.After(next):
		}
	}
}

// list queues every stored object: those of a run that ended early, and those whose campaign is gone.
func (t *trail) list(ctx context.Context) bool {
	l := &metav1.PartialObjectMetadataList{}
	l.SetGroupVersionKind(campaignv1alpha1.SchemeGroupVersion.WithKind("AccessReviewAuditList"))
	if err := t.read.List(ctx, l); err != nil {
		t.log.Debug("The stored audit steps cannot be listed yet", "error", err.Error())
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, o := range l.Items {
		t.queue[o.Name] = true
	}
	return true
}

// round looks at every queued object. An object leaves the queue when nothing in it waits. The error is the first one
// that says to come back later.
func (t *trail) round(ctx context.Context) error {
	t.mu.Lock()
	names := make([]string, 0, len(t.queue))
	for n := range t.queue {
		names = append(names, n)
	}
	t.queue = map[string]bool{}
	t.mu.Unlock()
	sort.Strings(names)

	var first error
	waiting := false
	for _, n := range names {
		err := error(nil)
		// When the endpoint refused one, the others are not tried in the same round.
		if !waiting || t.courier == nil {
			err = t.deliver(ctx, n)
		} else {
			err = first
		}
		if err == nil {
			continue
		}
		var w *errWaiting
		waiting = waiting || errors.As(err, &w)
		if first == nil {
			first = err
		}
		t.mu.Lock()
		t.queue[n] = true
		t.mu.Unlock()
	}
	if first != nil && ctx.Err() == nil {
		t.notice(first)
	}
	return first
}

// notice says, at most once in noticeEvery, that records are waiting and why.
func (t *trail) notice(err error) {
	if !t.noticed.IsZero() && t.now().Sub(t.noticed) < noticeEvery {
		return
	}
	t.noticed = t.now()
	t.log.Info("Audit records are waiting and are sent again later", "reason", err.Error())
}

// deliver sends what waits in the object of that name, and ends the object when its campaign is gone.
func (t *trail) deliver(ctx context.Context, name string) error {
	obj, err := t.object(ctx, name)
	if err != nil {
		obj = nil // what is in memory is sent all the same
	}
	c, ok := t.campaignNamed(ctx, name, obj)
	if !ok {
		return err
	}
	// An object of an earlier campaign goes first; the present one has the name again after that.
	alive, deleting, lookErr := t.campaignState(ctx, c)
	if lookErr != nil {
		return lookErr
	}
	if t.courier == nil {
		return t.dropWaiting(ctx, c, "audit records are switched off")
	}
	if !alive {
		if err := t.resolve(ctx, c, true); err != nil {
			return err
		}
	}
	spec, _, _ := t.known(ctx, c)
	if err := t.send(ctx, c, spec); err != nil {
		if !alive && t.definitionEnds(ctx) {
			return t.dropWaiting(ctx, c, "the definition is being deleted")
		}
		return err
	}
	if err := t.change(ctx, c, func(*campaignv1alpha1.AccessReviewAuditSpec) {}); alive && err != nil {
		return err // what is only in memory is stored as soon as that works
	}
	if !alive {
		if err := t.remove(ctx, c); err != nil {
			return err
		}
		t.forget(c.UID)
		return nil
	}
	// The object itself is being deleted and its campaign is not: nothing in it waits, so it may go.
	if obj != nil && obj.DeletionTimestamp != nil && !deleting && obj.Spec.Campaign.UID == c.UID {
		if spec, memory, err := t.known(ctx, c); err == nil && memory == 0 {
			if _, _, waiting, announced := count(spec); waiting+announced == 0 {
				return t.remove(ctx, c)
			}
		}
	}
	return nil
}

// campaignNamed is the campaign whose records are to be looked at under that name: the one of the stored object, else one
// whose steps are in memory only.
func (t *trail) campaignNamed(ctx context.Context, name string, obj *campaignv1alpha1.AccessReviewAudit) (campaignv1alpha1.AuditCampaign, bool) {
	if obj != nil {
		return obj.Spec.Campaign, true
	}
	t.mu.Lock()
	states := make([]*trailState, 0, len(t.states))
	for _, s := range t.states {
		states = append(states, s)
	}
	t.mu.Unlock()
	for _, s := range states {
		s.mu.Lock()
		m := s.memory
		s.mu.Unlock()
		if m != nil && m.Campaign.Name == name {
			return m.Campaign, true
		}
	}
	return campaignv1alpha1.AuditCampaign{}, false
}

// campaignState says whether this very campaign still exists, and whether it is being deleted.
func (t *trail) campaignState(ctx context.Context, c campaignv1alpha1.AuditCampaign) (alive, deleting bool, err error) {
	cr := &campaignv1alpha1.AccessReviewCampaign{}
	err = t.read.Get(ctx, types.NamespacedName{Name: c.Name}, cr)
	if apierrors.IsNotFound(err) || (err == nil && string(cr.UID) != c.UID) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("cannot read the campaign: %w", err)
	}
	return true, cr.DeletionTimestamp != nil, nil
}

// send sends the finished steps that wait and marks each one when it is accepted.
func (t *trail) send(ctx context.Context, c campaignv1alpha1.AuditCampaign, spec *campaignv1alpha1.AccessReviewAuditSpec) error {
	var letters []auditing.Letter
	var notes []note
	eachStep(spec, func(n note, key string) {
		if n.step.Outcome == "" || n.step.Delivery != "" {
			return
		}
		ev := n.event(c)
		ev.RequestID, ev.RecordPhase = requestID(c, key, n.step), audit.RecordPhaseResult
		t.mu.Lock()
		span := t.spans[ev.RequestID]
		t.mu.Unlock()
		letters = append(letters, auditing.Letter{At: n.step.Time.Time, Span: span, Event: ev})
		notes = append(notes, n)
	})
	for from := 0; from < len(letters); from += sendBatch {
		to := min(from+sendBatch, len(letters))
		why := t.post(ctx, letters[from:to])
		switch {
		case why == nil:
			t.mark(ctx, c, notes[from:to], campaignv1alpha1.AuditDeliverySent)
		case !refusedRecords(*why):
			return &errWaiting{*why}
		default:
			// The endpoint refuses something in this request. One by one, so that it holds up nothing else.
			for i := from; i < to; i++ {
				why := t.post(ctx, letters[i:i+1])
				switch {
				case why == nil:
					t.mark(ctx, c, notes[i:i+1], campaignv1alpha1.AuditDeliverySent)
				case !refusedRecords(*why):
					return &errWaiting{*why}
				default:
					t.mark(ctx, c, notes[i:i+1], campaignv1alpha1.AuditDeliveryLost)
					t.lost.Add(ctx, why.Code, 1)
					t.log.Warn("The OTLP endpoint refuses an audit record; it is not sent again", "campaign", c.Name,
						"step", notes[i].step.Step, "reason", why.Text)
				}
			}
		}
	}
	return nil
}

// post sends one request. nil: accepted.
func (t *trail) post(ctx context.Context, letters []auditing.Letter) *otellogging.Failure {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	err := t.courier.Send(ctx, letters)
	if err == nil {
		return nil
	}
	why := otellogging.Classify(err)
	if why.Code == otellogging.CodeWarning {
		return nil // accepted, with a remark
	}
	return &why
}

// refusedRecords says that sending the same request again would get the same answer because of what is in it. Any other
// failure is about the endpoint or the way to it, and may pass.
func refusedRecords(f otellogging.Failure) bool {
	switch f.Code {
	case "http_400", "http_413", "http_422", otellogging.CodeRejected:
		return true
	}
	return false
}

// mark notes the delivery of steps. When it cannot be stored, they may be sent again, with the same request id.
func (t *trail) mark(ctx context.Context, c campaignv1alpha1.AuditCampaign, notes []note, delivery string) {
	t.mu.Lock()
	for _, n := range notes {
		delete(t.spans, requestID(c, n.key(), n.step))
	}
	t.mu.Unlock()
	if err := t.change(ctx, c, func(spec *campaignv1alpha1.AccessReviewAuditSpec) {
		for _, n := range notes {
			eachStepIn(spec, n, func(s *campaignv1alpha1.AuditStep) {
				if s.Time.Equal(&n.step.Time) {
					s.Delivery = delivery
				}
			})
		}
	}); err != nil {
		t.log.Debug("The delivery of audit records cannot be stored", "campaign", c.Name, "error", err.Error())
	}
}

// dropWaiting ends the campaign's object with what is still in it: the records are lost, which is said and counted.
func (t *trail) dropWaiting(ctx context.Context, c campaignv1alpha1.AuditCampaign, why string) error {
	spec, _, err := t.known(ctx, c)
	if err != nil {
		return err
	}
	if err := t.remove(ctx, c); err != nil {
		return err
	}
	t.forget(c.UID)
	t.mu.Lock()
	eachStep(spec, func(n note, key string) { delete(t.spans, requestID(c, key, n.step)) })
	t.mu.Unlock()
	_, _, waiting, announced := count(spec)
	if n := waiting + announced; n > 0 {
		t.lost.Add(ctx, "dropped", n)
		t.log.Warn("Audit records that were waiting are dropped", "campaign", c.Name, "records", n, "reason", why)
	}
	return nil
}

// resolve gives an outcome to steps that were announced by a run that ended before it knew the answer. ended says that the
// campaign will not run again: what was announced and not done is then taken away.
func (t *trail) resolve(ctx context.Context, c campaignv1alpha1.AuditCampaign, ended bool) error {
	spec, _, err := t.known(ctx, c)
	if err != nil {
		return err
	}
	if _, _, _, announced := count(spec); announced == 0 {
		return nil
	}
	var firstErr error
	exists := map[string]bool{}
	var notes []note
	for i := range spec.ConfigMaps {
		e := &spec.ConfigMaps[i]
		at := indexOfStep(e.Steps, campaignv1alpha1.AuditStepCreated)
		if at < 0 {
			continue
		}
		cm := &corev1.ConfigMap{}
		err := t.read.Get(ctx, types.NamespacedName{Namespace: e.Namespace, Name: e.Name}, cm)
		if client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("cannot read the %s ConfigMap: %w", e.Role, err)
		}
		// One that carries the uid of another campaign is not what this step announced.
		uid, marked := cm.Annotations[report.CampaignUIDAnnotation]
		there := err == nil && (!marked || uid == c.UID)
		exists[e.Role] = there
		if e.Steps[at].Outcome != "" {
			continue
		}
		n := note{configMap: e.DeepCopy(), step: e.Steps[at], drop: !there}
		if there {
			n.configMap.UID, n.configMap.ResourceVersion = string(cm.UID), cm.ResourceVersion
			n.step.Outcome, n.step.Time = audit.OutcomeSuccess, metav1.NewMicroTime(cm.CreationTimestamp.UTC())
		}
		if there || ended {
			notes = append(notes, n)
		}
	}
	for i := range spec.Grants {
		g := &spec.Grants[i]
		for _, s := range g.Steps {
			if s.Outcome != "" {
				continue
			}
			n := note{grant: g.DeepCopy(), step: s}
			switch s.Step {
			case campaignv1alpha1.AuditStepDecided, campaignv1alpha1.AuditStepDenied, campaignv1alpha1.AuditStepHeld:
				// All three are said by the report.
				switch s.Step {
				case campaignv1alpha1.AuditStepDenied:
					n.step.Outcome = audit.OutcomeDenied
				case campaignv1alpha1.AuditStepHeld:
					n.step.Outcome = audit.OutcomeFailure
				default:
					n.step.Outcome = audit.OutcomeSuccess
				}
				if n.drop = !exists[roleEvidence]; n.drop && !ended {
					continue
				}
			case campaignv1alpha1.AuditStepRevoked:
				if !ended {
					continue // the next pass over the bindings knows (external.announceRevocations)
				}
				n.step.Outcome = audit.OutcomeUnknown
				still, err := t.stillGranted(ctx, g)
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
				n.drop = still
			}
			notes = append(notes, n)
		}
	}
	if len(notes) == 0 {
		return firstErr
	}
	if err := t.change(ctx, c, func(spec *campaignv1alpha1.AccessReviewAuditSpec) { apply(spec, notes) }); err != nil {
		return err
	}
	return firstErr
}

// stillGranted says that the subject is still in the very binding: then the change that was announced was not made.
func (t *trail) stillGranted(ctx context.Context, g *campaignv1alpha1.AuditGrant) (bool, error) {
	var obj client.Object
	var subjects *[]rbacv1.Subject
	if g.Binding.Kind == kindClusterRoleBinding {
		b := &rbacv1.ClusterRoleBinding{}
		obj, subjects = b, &b.Subjects
	} else {
		b := &rbacv1.RoleBinding{}
		obj, subjects = b, &b.Subjects
	}
	err := t.read.Get(ctx, types.NamespacedName{Namespace: g.Binding.Namespace, Name: g.Binding.Name}, obj)
	if client.IgnoreNotFound(err) != nil {
		return false, fmt.Errorf("cannot read the binding of an announced revocation: %w", err)
	}
	if err != nil || string(obj.GetUID()) != g.Binding.UID {
		return false, nil
	}
	for _, s := range *subjects {
		if s.Kind == g.Subject.Kind && s.Name == g.Subject.Name && s.Namespace == g.Subject.Namespace {
			return true, nil
		}
	}
	return false, nil
}
