package campaign

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"go.opentelemetry.io/otel/trace"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// The order of everything the controller records: the step is stored in the campaign's AccessReviewAudit, the change is made,
// the record is sent (sender.go). So a record outlives a restart, and an endpoint that is away holds nothing up.
//
// Removing access comes first in the end: a revocation never fails because of a record. When the step cannot be stored,
// the change waits, at most for the limits below, and is then made without it.
const (
	// storeLimit is how long a campaign's changes wait for its first step that cannot be stored. It is counted once: until
	// a write works again, later changes of the campaign do not wait.
	storeLimit = 2 * time.Minute

	// decisionLimit is the age of a decision at which its revocation no longer waits. It is read from the decision itself,
	// so a controller that keeps restarting does not begin the wait again.
	decisionLimit = 10 * time.Minute

	// definitionLimit is how long the end of a campaign waits for its records when the definition is being deleted, or when
	// they cannot be stored.
	definitionLimit = 5 * time.Minute

	// removalLimit is how long a campaign whose records are done waits for its object when that cannot be deleted. An attempt
	// that fails after it is the last one: the time alone says nothing, as the attempts can be a minute apart.
	removalLimit = time.Minute

	writeAttempts = 5
)

// errOtherCampaign: the object of that name belongs to an earlier campaign. Nothing is added to it or read from it; the
// sender sends what it still holds and deletes it.
var errOtherCampaign = errors.New("an earlier review of this name still has audit records to send, so those of this one cannot be stored yet; " +
	"use every review name once")

// courier sends records and says whether they were accepted.
type courier interface {
	Send(ctx context.Context, letters []auditing.Letter) error
	Mark(ctx context.Context, ev audit.Event)
	Again(span trace.SpanContext, ev audit.Event)
}

// A trail holds the audit records of all campaigns until they are sent.
type trail struct {
	// read is not cached: what is decided on it (a step is there, a campaign is gone) must be true now.
	read  client.Reader
	write client.Client
	// courier is nil when audit records are off: what waits is then dropped (sender.go).
	courier  courier
	log      logging.Logger
	now      func() time.Time
	lost     *auditing.Lost
	unstored *auditing.Unstored

	mu     sync.Mutex
	states map[string]*trailState // by campaign uid
	queue  map[string]bool        // names of objects to look at
	// spans is where the steps of this run were made, by request id. A record sent by a later run names no trace.
	spans map[string]trace.SpanContext
	wake  chan struct{}

	noticed time.Time // when the log last said that records are waiting
	gone    time.Time // when the campaigns' definition was first seen missing
}

// trailState is what the controller knows about one campaign beyond the stored object.
type trailState struct {
	mu sync.Mutex
	// memory holds the steps that could not be stored. nil: everything is stored.
	memory *campaignv1alpha1.AccessReviewAuditSpec
	// failing is when the first write since the last good one failed.
	failing time.Time
	// unheld: the limit was reached, changes do not wait until a write works again.
	unheld bool
	// left: the object could not be deleted, the campaign goes without that.
	left bool
}

func newTrail(read client.Reader, write client.Client, c courier, log logging.Logger, lost *auditing.Lost, unstored *auditing.Unstored) *trail {
	return &trail{read: read, write: write, courier: c, log: log, now: time.Now, lost: lost, unstored: unstored,
		states: map[string]*trailState{}, queue: map[string]bool{}, spans: map[string]trace.SpanContext{}, wake: make(chan struct{}, 1)}
}

func (t *trail) state(uid string) *trailState {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.states[uid]
	if !ok {
		s = &trailState{}
		t.states[uid] = s
	}
	return s
}

// look asks the sender to look at the object of that name.
func (t *trail) look(name string) {
	t.mu.Lock()
	t.queue[name] = true
	t.mu.Unlock()
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func auditCampaignOf(cr *campaignv1alpha1.AccessReviewCampaign) campaignv1alpha1.AuditCampaign {
	return campaignv1alpha1.AuditCampaign{Name: cr.Name, UID: string(cr.UID)}
}

// remember keeps the span a step was made in until its record is sent.
func (t *trail) remember(c campaignv1alpha1.AuditCampaign, n note) {
	if n.span.IsValid() {
		t.mu.Lock()
		t.spans[requestID(c, n.key(), n.step)] = n.span
		t.mu.Unlock()
	}
}

// object reads the stored object of that name. nil: there is none, or its definition is not installed.
func (t *trail) object(ctx context.Context, name string) (*campaignv1alpha1.AccessReviewAudit, error) {
	obj := &campaignv1alpha1.AccessReviewAudit{}
	err := t.read.Get(ctx, types.NamespacedName{Name: name}, obj)
	if apierrors.IsNotFound(err) || meta.IsNoMatchError(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the AccessReviewAudit: %w", err)
	}
	return obj, nil
}

// of reads the object of this very campaign. nil: there is none.
func (t *trail) of(ctx context.Context, c campaignv1alpha1.AuditCampaign) (*campaignv1alpha1.AccessReviewAudit, error) {
	obj, err := t.object(ctx, c.Name)
	if err != nil || obj == nil {
		return nil, err
	}
	if obj.Spec.Campaign.UID != c.UID {
		t.look(c.Name)
		return nil, errOtherCampaign
	}
	return obj, nil
}

// known is everything known about the campaign's records, stored or not. The error says that the stored part is missing.
func (t *trail) known(ctx context.Context, c campaignv1alpha1.AuditCampaign) (*campaignv1alpha1.AccessReviewAuditSpec, int, error) {
	s := t.state(c.UID)
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, err := t.of(ctx, c)
	spec := &campaignv1alpha1.AccessReviewAuditSpec{Campaign: c}
	if obj != nil {
		spec = &obj.Spec
	}
	if s.memory == nil {
		return spec, 0, err
	}
	finished, _, _, _ := count(s.memory)
	return merge(spec, s.memory), finished, err
}

// change changes the campaign's object with fn and stores it. When that fails, the change is kept in memory and goes into the
// next write that works. fn runs more than once and must leave the same result each time.
func (t *trail) change(ctx context.Context, c campaignv1alpha1.AuditCampaign, fn func(*campaignv1alpha1.AccessReviewAuditSpec)) error {
	s := t.state(c.UID)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := t.try(ctx, s, c, fn)
	if err != nil {
		s.hold(c, fn)
	}
	return err
}

// hold keeps a change in memory.
func (s *trailState) hold(c campaignv1alpha1.AuditCampaign, fn func(*campaignv1alpha1.AccessReviewAuditSpec)) {
	if s.memory == nil {
		s.memory = &campaignv1alpha1.AccessReviewAuditSpec{Campaign: c}
	}
	fn(s.memory)
}

func (t *trail) try(ctx context.Context, s *trailState, c campaignv1alpha1.AuditCampaign, fn func(*campaignv1alpha1.AccessReviewAuditSpec)) error {
	var err error
	for range writeAttempts {
		if err = t.store(ctx, s, c, fn); !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) {
			break
		}
	}
	if err == nil {
		if s.unheld {
			t.log.Info("Audit steps can be stored again", "campaign", c.Name)
		}
		s.memory, s.failing, s.unheld = nil, time.Time{}, false
	} else if s.failing.IsZero() {
		s.failing = t.now()
	}
	return err
}

func (t *trail) store(ctx context.Context, s *trailState, c campaignv1alpha1.AuditCampaign, fn func(*campaignv1alpha1.AccessReviewAuditSpec)) error {
	obj, err := t.of(ctx, c)
	if err != nil {
		return err
	}
	if obj == nil {
		// Steps that are only in memory are never lost sight of, but an empty object is not worth a write.
		obj = &campaignv1alpha1.AccessReviewAudit{
			ObjectMeta: metav1.ObjectMeta{
				Name:       c.Name,
				Finalizers: []string{campaignv1alpha1.AuditFinalizer},
				// blockOwnerDeletion stays unset: it would need a right on the campaign's finalizers, and the campaign waits
				// for its records by itself.
				OwnerReferences: []metav1.OwnerReference{{APIVersion: campaignv1alpha1.SchemeGroupVersion.String(),
					Kind: campaignv1alpha1.AccessReviewCampaignKind, Name: c.Name, UID: types.UID(c.UID)}},
			},
			Spec: *merge(&campaignv1alpha1.AccessReviewAuditSpec{Campaign: c}, s.memory),
		}
		fn(&obj.Spec)
		prune(&obj.Spec)
		if len(obj.Spec.ConfigMaps)+len(obj.Spec.Grants) == 0 {
			return nil
		}
		if err := t.write.Create(ctx, obj); err != nil {
			return fmt.Errorf("cannot create the AccessReviewAudit: %w", err)
		}
		return nil
	}
	next := obj.DeepCopy()
	next.Spec = *merge(&obj.Spec, s.memory).DeepCopy()
	fn(&next.Spec)
	prune(&next.Spec)
	if equality.Semantic.DeepEqual(obj.Spec, next.Spec) {
		return nil
	}
	if err := t.write.Update(ctx, next); err != nil {
		return fmt.Errorf("cannot update the AccessReviewAudit: %w", err)
	}
	return nil
}

// announce stores steps before the change they are about. nil: make the change. An error: do not make it yet, try again.
// oldest is when the oldest decision among them was made; zero when there is none.
func (t *trail) announce(ctx context.Context, c campaignv1alpha1.AuditCampaign, oldest time.Time, steps int, fn func(*campaignv1alpha1.AccessReviewAuditSpec)) error {
	s := t.state(c.UID)
	s.mu.Lock()
	defer s.mu.Unlock()
	err := t.try(ctx, s, c, fn)
	if err == nil {
		return nil
	}
	if !s.unheld {
		waited := t.now().Sub(s.failing)
		if waited < storeLimit && (oldest.IsZero() || t.now().Sub(oldest) < decisionLimit) {
			return err // the change is not made, so the step is not kept either
		}
		s.unheld = true
		t.log.Warn("Audit steps cannot be stored; the campaign goes on, and its records are sent from memory",
			"campaign", c.Name, "waited", waited.Round(time.Second).String(), "error", err.Error())
	}
	s.hold(c, fn)
	t.unstored.Add(ctx, steps)
	return nil
}

// leave lets a campaign go before its object.
func (t *trail) leave(uid string) {
	s := t.state(uid)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.left = true
}

func (t *trail) leaves(uid string) bool {
	s := t.state(uid)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.left
}

// forget drops what is in memory about a campaign.
func (t *trail) forget(uid string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.states, uid)
}

// remove takes the controller's finalizer off the object and deletes it, whatever became of its owner.
func (t *trail) remove(ctx context.Context, c campaignv1alpha1.AuditCampaign) error {
	obj, err := t.object(ctx, c.Name)
	if err != nil || obj == nil || obj.Spec.Campaign.UID != c.UID {
		return err
	}
	if controllerutil.RemoveFinalizer(obj, campaignv1alpha1.AuditFinalizer) {
		if err := t.write.Update(ctx, obj); err != nil {
			return client.IgnoreNotFound(fmt.Errorf("cannot release the AccessReviewAudit: %w", err))
		}
	}
	err = t.write.Delete(ctx, obj, client.Preconditions{UID: &obj.UID})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("cannot delete the AccessReviewAudit: %w", err)
	}
	return nil
}

var campaignDefinition = types.NamespacedName{Name: "accessreviewcampaigns." + campaignv1alpha1.Group}

// definitionEnds reports whether the campaigns' definition has been going away for longer than definitionLimit. A
// definition that cannot be read counts as staying.
func (t *trail) definitionEnds(ctx context.Context) bool {
	crd := &metav1.PartialObjectMetadata{}
	crd.SetGroupVersionKind(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"})
	err := t.read.Get(ctx, campaignDefinition, crd)
	since := time.Time{}
	switch {
	case apierrors.IsNotFound(err):
		t.mu.Lock()
		if t.gone.IsZero() {
			t.gone = t.now()
		}
		since = t.gone
		t.mu.Unlock()
	case err != nil:
		t.log.Info("The definition of AccessReviewCampaign cannot be read, so it counts as not being deleted", "error", err.Error())
		return false
	case crd.DeletionTimestamp != nil:
		since = crd.DeletionTimestamp.Time
	}
	return !since.IsZero() && t.now().Sub(since) >= definitionLimit
}
