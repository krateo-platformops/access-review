package campaign

import (
	"context"
	"fmt"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
)

// What a reconcile does with its records (trail.go has the order and the limits).

const flushTimeout = 30 * time.Second

// tracked says that audit records are on and stored before they are sent.
func (e *external) tracked() bool { return e.trail != nil && e.trail.courier != nil }

// record takes one record: into the notes of this pass when they are stored (flush), else to the pipeline at once.
func (e *external) record(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, n note) {
	if !e.tracked() {
		e.audit.Emit(ctx, n.event(auditCampaignOf(cr)))
		return
	}
	n.span = trace.SpanContextFromContext(ctx)
	if n.step.Outcome != "" {
		e.trail.courier.Mark(ctx, n.event(auditCampaignOf(cr)))
		e.trail.remember(auditCampaignOf(cr), n)
	}
	e.notes = append(e.notes, n)
}

// flush stores the notes of this pass. What the object already holds, finished, is a second record of the same step (a
// revocation that fails again, a grant given back and revoked again): it goes to the pipeline at once, as it does not
// have a place of its own.
func (e *external) flush(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) {
	if len(e.notes) == 0 {
		return
	}
	// What was done is stored even when the time of this pass is over.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	notes := e.notes
	e.notes = nil
	c := auditCampaignOf(cr)
	var over []note
	if err := e.trail.change(ctx, c, func(spec *campaignv1alpha1.AccessReviewAuditSpec) { over = apply(spec, notes) }); err != nil {
		e.log.Info("Audit steps are kept in memory until they can be stored", "steps", len(notes), "error", err.Error())
	}
	for _, n := range over {
		switch n.step.Step {
		case campaignv1alpha1.AuditStepCreated, campaignv1alpha1.AuditStepKept:
			// The same step, found again.
		default:
			e.trail.courier.Again(n.span, n.event(c))
		}
	}
	e.trail.look(cr.Name)
}

// announce stores the notes of this pass, which have no outcome yet, before what they are about is done.
func (e *external) announce(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, oldest time.Time) error {
	notes := e.notes
	e.notes = nil
	if len(notes) == 0 {
		return nil
	}
	return e.trail.announce(ctx, auditCampaignOf(cr), oldest, len(notes), func(spec *campaignv1alpha1.AccessReviewAuditSpec) { apply(spec, notes) })
}

// announceRevocations stores a step for every revocation of the plan before any binding is changed, and settles those
// announced by a run that ended in between: the subject is still in the binding, so the revocation is made now with that
// step; or it is gone, and whether that run removed it is not known.
func (e *external) announceRevocations(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, plan *revocationPlan, decisions map[string]campaignv1alpha1.ReviewDecision, expired bool) error {
	var oldest time.Time
	older := func(t time.Time) {
		if !t.IsZero() && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	var notes []note
	for _, b := range plan.bindings {
		if b.op == opManual || b.op == opLeft {
			continue
		}
		verb := verbDelete
		if b.op == opUpdate {
			verb = verbUpdate
		}
		for _, g := range b.grants {
			notes = append(notes, e.grantNote(ctx, refOf(b, b.obj.GetResourceVersion()), g, e.decisionInEffect(g),
				e.step(cr, campaignv1alpha1.AuditStepRevoked, verb, "", 0)))
			// Only times the apiserver set, or the deadline: a time written by hand does not shorten the wait.
			if _, ok := e.decisionCauses[g.ID]; ok && decisions[g.ID].ReviewedAt != nil {
				older(decisions[g.ID].ReviewedAt.Time)
			} else if _, ok := decisions[g.ID]; !ok && expired && cr.Spec.Deadline != nil {
				older(cr.Spec.Deadline.Time)
			}
		}
	}
	c := auditCampaignOf(cr)
	planned := map[string]bool{}
	for _, n := range notes {
		planned[n.grant.ID] = true
	}
	there := e.readAnnounced(ctx, c, planned)
	settle := func(spec *campaignv1alpha1.AccessReviewAuditSpec) {
		e.carried = map[string]bool{}
		for i := range spec.Grants {
			g := &spec.Grants[i]
			at := indexOfStep(g.Steps, campaignv1alpha1.AuditStepRevoked)
			if at < 0 || g.Steps[at].Outcome != "" {
				continue
			}
			switch {
			case planned[g.ID]:
				e.carried[g.ID] = true
			default:
				// Gone, not wanted any more, or left to a person. The plan was made from the cache.
				still, read := there[g.ID]
				switch {
				case !read: // the next pass looks again
				case still:
					g.Steps = append(g.Steps[:at], g.Steps[at+1:]...)
				default:
					g.Steps[at].Outcome = audit.OutcomeUnknown
				}
			}
		}
	}
	if len(notes) == 0 {
		spec, _, err := e.trail.known(ctx, c)
		if err != nil {
			return nil // nothing is about to be changed
		}
		if _, _, _, announced := count(spec); announced == 0 {
			return nil
		}
		if err := e.trail.change(ctx, c, settle); err == nil {
			e.trail.look(cr.Name)
		}
		return nil
	}
	err := e.trail.announce(ctx, c, oldest, len(notes), func(spec *campaignv1alpha1.AccessReviewAuditSpec) {
		settle(spec) // what is there before this pass's notes is of an earlier run
		apply(spec, notes)
	})
	if err != nil {
		return fmt.Errorf("the revocations wait until their audit steps can be stored: %w", err)
	}
	return nil
}

// readsPerPass bounds the reads of one pass; the next pass goes on.
const readsPerPass = 200

// readAnnounced reads, not from the cache, the bindings of announced revocations that are not planned now: whether the
// subject is still in the very binding, by grant id. One that could not be read is not in the answer.
func (e *external) readAnnounced(ctx context.Context, c campaignv1alpha1.AuditCampaign, planned map[string]bool) map[string]bool {
	there := map[string]bool{}
	spec, _, err := e.trail.known(ctx, c)
	if err != nil {
		return there
	}
	reads := 0
	for i := range spec.Grants {
		g := &spec.Grants[i]
		at := indexOfStep(g.Steps, campaignv1alpha1.AuditStepRevoked)
		if at < 0 || g.Steps[at].Outcome != "" || planned[g.ID] || reads == readsPerPass {
			continue
		}
		reads++
		still, err := e.trail.stillGranted(ctx, g)
		if err != nil {
			e.log.Info("An announced revocation cannot be settled yet", "error", err.Error())
			continue
		}
		there[g.ID] = still
	}
	return there
}

// notChanged takes back the step of a revocation that found nothing to change. When an earlier run announced it, that run
// may have made the change: its outcome is then unknown.
func (e *external) notChanged(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, b bindingRef, g report.GrantRecord, verb string) {
	if !e.tracked() {
		return
	}
	n := e.grantNote(ctx, b, g, e.decisionInEffect(g), e.step(cr, campaignv1alpha1.AuditStepRevoked, verb, audit.OutcomeUnknown, 0))
	if n.drop = !e.carried[g.ID]; n.drop {
		e.notes = append(e.notes, n)
		return
	}
	e.record(ctx, cr, n)
}

// summary puts the counts of the campaign's records in its status. A failure to read them leaves the counts as they are.
func (e *external) summary(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) (announced int) {
	if !e.tracked() {
		cr.Status.Audit = nil
		return 0
	}
	spec, memory, err := e.trail.known(ctx, auditCampaignOf(cr))
	if err != nil {
		if memory > 0 {
			finished, sent, _, _ := count(spec)
			cr.Status.Audit = &campaignv1alpha1.AuditSummary{Stored: finished - memory, Sent: sent, NotStorable: memory}
		}
		return 0
	}
	finished, sent, waiting, announced := count(spec)
	if finished+announced == 0 && cr.Status.Audit == nil {
		return 0
	}
	cr.Status.Audit = &campaignv1alpha1.AuditSummary{Stored: finished - memory, Sent: sent, NotStorable: memory}
	if waiting > 0 {
		e.trail.look(cr.Name)
	}
	return announced
}

// end finishes the records of a campaign that is being deleted. nil: the campaign may go.
//
// It waits until every record is accepted, with three exceptions: the definition is being deleted, or the records cannot be
// stored, each for longer than definitionLimit; or audit records are switched off.
func (e *external) end(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, kept []*corev1.ConfigMap, roles []string) error {
	c := auditCampaignOf(cr)
	if !e.tracked() {
		if e.trail != nil {
			if err := e.letGo(ctx, cr, c, "audit records are switched off"); err != nil {
				return err
			}
		}
		for i, cm := range kept {
			e.emitKept(ctx, cr, cm, roles[i])
		}
		return nil
	}
	if spec, _, err := e.trail.known(ctx, c); err == nil && keptRecorded(spec) {
		kept = nil // an earlier pass recorded them
	}
	for i, cm := range kept {
		e.emitKept(ctx, cr, cm, roles[i])
	}
	late := cr.DeletionTimestamp != nil && e.now().Sub(cr.DeletionTimestamp.Time) >= definitionLimit
	e.flush(ctx, cr)
	resolveErr := e.trail.resolve(ctx, c, true)
	spec, memory, err := e.trail.known(ctx, c)
	if err == nil {
		err = resolveErr
	}
	finished, sent, waiting, announced := count(spec)
	if err == nil && waiting+announced == 0 {
		return nil
	}
	if (err != nil || memory > 0) && late {
		return e.letGo(ctx, cr, c, "they could not be stored")
	}
	if e.trail.definitionEnds(ctx) {
		return e.letGo(ctx, cr, c, "the definition is being deleted")
	}
	cr.Status.Audit = &campaignv1alpha1.AuditSummary{Stored: finished - memory, Sent: sent, NotStorable: memory}
	if waiting+announced == 0 {
		return fmt.Errorf("the audit records of this campaign cannot be read yet: %w", err)
	}
	return fmt.Errorf("%d audit records of this campaign are waiting for the OTLP endpoint", waiting+announced)
}

// keptRecorded says that the kept ConfigMaps are recorded already.
func keptRecorded(spec *campaignv1alpha1.AccessReviewAuditSpec) bool {
	for i := range spec.ConfigMaps {
		if indexOfStep(spec.ConfigMaps[i].Steps, campaignv1alpha1.AuditStepKept) >= 0 {
			return true
		}
	}
	return false
}

// letGo ends the campaign's records with what still waits, which is said and counted.
func (e *external) letGo(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, c campaignv1alpha1.AuditCampaign, why string) error {
	err := e.trail.dropWaiting(ctx, c, why)
	if err == nil || cr.DeletionTimestamp == nil || e.now().Sub(cr.DeletionTimestamp.Time) < definitionLimit {
		return err
	}
	// The object cannot be read or deleted. What it holds stays there, and the sender sends it when that works again. What is
	// in memory only ends here.
	_, memory, _ := e.trail.known(ctx, c)
	e.trail.lost.Add(ctx, "dropped", memory)
	e.log.Warn("The campaign goes; its stored audit records are sent when they can be read and deleted again",
		"droppedFromMemory", memory, "reason", why, "error", err.Error())
	e.trail.forget(c.UID)
	return nil
}
