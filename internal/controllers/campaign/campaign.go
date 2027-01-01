package campaign

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	"github.com/krateo-platformops/provider-runtime/pkg/meta"
	"github.com/krateo-platformops/provider-runtime/pkg/reconciler"
	"github.com/krateo-platformops/provider-runtime/pkg/resource"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/controllers/common/option"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/kubeutil/eventrecorder"
	"github.com/krateo-platformops/plumbing/ptr"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

var errNotCampaign = errors.New("managed resource is not an AccessReviewCampaign custom resource")

// Audit event reasons/actions: every campaign step emits a Kubernetes
// event so that the whole review flow is audited end-to-end.
const (
	reasonSnapshotTaken   plumbingevent.Reason = "SnapshotTaken"
	reasonGrantRevoked    plumbingevent.Reason = "GrantRevoked"
	reasonEvidenceEmitted plumbingevent.Reason = "EvidenceEmitted"
	reasonCampaignClosed  plumbingevent.Reason = "CampaignClosed"
	reasonCampaignRemoved plumbingevent.Reason = "CampaignRemoved"

	reasonRevocationNeedsManualAction plumbingevent.Reason = "RevocationNeedsManualAction"

	// The second look found a grant to revoke still granted; a later one, a revoked grant held again.
	reasonStillGranted plumbingevent.Reason = "AccessStillGranted"
	reasonHeldAgain    plumbingevent.Reason = "AccessHeldAgain"

	// The review is too large for its report to be recorded: refused when the snapshot would be taken, or, for a
	// campaign that was already running, when the finished report does not fit.
	reasonReviewTooLarge plumbingevent.Reason = "ReviewTooLarge"
	reasonReportTooLarge plumbingevent.Reason = "ReportTooLarge"

	// The review's name belongs to the kept records of another review.
	reasonNameUsed plumbingevent.Reason = "ReviewNameUsed"

	actionSnapshotGrants plumbingevent.Action = "SnapshotGrants"
	actionRevokeGrant    plumbingevent.Action = "RevokeGrant"
	actionCloseCampaign  plumbingevent.Action = "CloseCampaign"
	actionLookAgain      plumbingevent.Action = "LookAgain"
)

// Logical audit actions (krateo.action attribute) for the OTLP audit stream,
// one per emit site (see audit.go). campaign.close is retired: closing is the
// evidence ConfigMap's creation, recorded once as campaign.evidence.
const (
	auditActionSnapshot = "campaign.snapshot"
	auditActionRevoke   = "revoke.binding"
	auditActionEvidence = "campaign.evidence"
	auditActionRemove   = "campaign.remove"
)

const (
	defaultStorageNamespace = "krateo-system"

	kindRoleBinding        = "RoleBinding"
	kindClusterRoleBinding = "ClusterRoleBinding"

	// rbacGroup is the API group of the acted-on RBAC bindings, stamped as
	// k8s.resource.group on revocation audit events.
	rbacGroup   = rbacv1.GroupName
	rbacVersion = "v1"

	// tracerName is the instrumentation scope for the reconcile spans that
	// make TraceId/SpanId valid at each audit emit site.
	tracerName = "github.com/krateo-platformops/access-review/internal/controllers/campaign"
)

// Setup adds a controller that reconciles AccessReviewCampaign managed resources.
func Setup(mgr ctrl.Manager, o option.SetupOptions) error {
	name := reconciler.ControllerName(campaignv1alpha1.AccessReviewCampaignGroupKind)

	log := o.Controller.Logger.WithValues("controller", name)

	rebind, err := newRebindPolicy(o.RebindableClusterRoles, o.RebindableRoles)
	if err != nil {
		return err
	}

	recorder, err := eventrecorder.Create(context.Background(), mgr.GetConfig(), name, nil)
	if err != nil {
		return fmt.Errorf("failed to create event recorder: %w", err)
	}

	trail := newTrail(mgr.GetAPIReader(), mgr.GetClient(), nil, log, o.Lost, o.Unstored)
	if o.Courier != nil {
		trail.courier = o.Courier
	}
	if err := mgr.Add(trail); err != nil {
		return fmt.Errorf("cannot add the sender of the audit records: %w", err)
	}

	r := reconciler.NewReconciler(mgr,
		resource.ManagedKind(campaignv1alpha1.AccessReviewCampaignGroupVersionKind),
		reconciler.WithExternalConnecter(&connector{
			kube:     mgr.GetClient(),
			log:      log,
			rec:      plumbingevent.NewAPIRecorder(recorder),
			audit:    o.Audit,
			excluded: o.Excluded,
			nsReader: mgr.GetAPIReader(),
			rebind:   rebind,
			trail:    trail,
			lasting: lasting{
				confirmAfter: o.ConfirmAfter,
				laterPeriod:  o.LaterLookPeriod,
				detailKeys:   o.ManagedByDetailKeys,
			},
		}),
		reconciler.WithPollInterval(o.Controller.PollInterval),
		reconciler.WithPollIntervalHook(pollUntilDue(time.Now)),
		reconciler.WithLogger(log),
		reconciler.WithRecorder(plumbingevent.NewAPIRecorder(recorder)),
		reconciler.WithTimeout(o.Controller.Timeout),
	)

	opts, run := paced(name, r, o.Controller)
	return ctrl.NewControllerManagedBy(mgr).
		Named(name).
		WithOptions(opts).
		For(&campaignv1alpha1.AccessReviewCampaign{}).
		Complete(run)
}

type connector struct {
	kube     client.Client
	log      logging.Logger
	rec      plumbingevent.Recorder
	audit    *audit.Emitter
	excluded *auditing.Excluded
	nsReader client.Reader
	rebind   rebindPolicy
	trail    *trail
	lasting  lasting
}

func (c *connector) Connect(ctx context.Context, mg resource.Managed) (reconciler.ExternalClient, error) {
	cr, ok := mg.(*campaignv1alpha1.AccessReviewCampaign)
	if !ok {
		return nil, errNotCampaign
	}

	return &external{
		kube:     c.kube,
		log:      c.log.WithValues("campaign", cr.Name),
		rec:      c.rec,
		audit:    c.audit,
		excluded: c.excluded,
		nsReader: c.nsReader,
		tracer:   otel.Tracer(tracerName),
		now:      time.Now,
		rebind:   c.rebind,
		trail:    c.trail,
		lasting:  c.lasting,
	}, nil
}

// An external drives a campaign through its state machine:
// Open (snapshot the grants-in-scope) → InReview (apply reviewer
// decisions; revoke = delete the RoleBinding grant) → Closed (emit the
// evidence report).
type external struct {
	kube  client.Client
	log   logging.Logger
	rec   plumbingevent.Recorder
	audit *audit.Emitter
	// excluded counts what the excluded-writes predicate keeps out of the trail.
	excluded *auditing.Excluded
	// nsReader reads Namespaces from the apiserver (uncached) for the
	// records' preview key.
	nsReader client.Reader
	// decisionCauses is the cause_ref of the AccessReviewDecision in effect for each grant, by grant id, as the
	// last reviewDecisions read found it (audit.go, decisionOf).
	decisionCauses map[string]audit.CauseRef
	// actedBindings is the binding each revoked grant was removed from, by grant id, as it was read before the write
	// (its uid is what the decision record names, and the binding may be gone by the time the report closes).
	actedBindings map[string]bindingRef
	// previews memoizes the preview label per namespace for this reconcile.
	previews map[string]audit.Preview
	tracer   trace.Tracer
	now      func() time.Time
	// rebind: the roles the controller may bind, i.e. the bindings it may
	// update (see revoke.go). The zero value allows none.
	rebind rebindPolicy
	// lasting: when revoked grants are looked at again (lasting.go).
	lasting lasting

	// trail stores the audit records until they are sent. nil: they go to the pipeline at once.
	trail *trail
	// notes are the records of this reconcile that are not stored yet.
	notes []note
	// carried holds the grants whose revocation an earlier run announced and may have made.
	carried map[string]bool
	// decisions are the decisions in effect, by grant id, as the last reviewDecisions read found them.
	decisions map[string]campaignv1alpha1.ReviewDecision
}

// span starts a reconcile span so that trace.SpanContextFromContext(ctx) is
// valid at the audit emit sites: the Logs SDK stamps the record's
// TraceId/SpanId from it, joining the audit row to its trace in otel_logs.
// When OTel tracing is disabled otel.Tracer returns a no-op tracer
// and the span carries no SpanContext, so this is a zero-cost no-op. A nil
// tracer (unit tests construct external{} directly) is handled by falling
// back to the global tracer.
func (e *external) span(ctx context.Context, name string) (context.Context, trace.Span) {
	tr := e.tracer
	if tr == nil {
		tr = otel.Tracer(tracerName)
	}
	return tr.Start(ctx, name)
}

func (e *external) Observe(ctx context.Context, mg resource.Managed) (reconciler.ExternalObservation, error) {
	cr, ok := mg.(*campaignv1alpha1.AccessReviewCampaign)
	if !ok {
		return reconciler.ExternalObservation{}, errNotCampaign
	}

	// Being deleted: Delete has one thing to do, record the snapshot and
	// evidence it keeps, once. Until it has (status.removalRecordedAt), the
	// external state is reported as existing so that the runtime calls
	// Delete; after, as gone, so that the finalizer comes off. Nothing is
	// counted: a deletion is not an unchanged reconcile.
	if meta.WasDeleted(cr) {
		cr.SetConditions(commonv1.Deleting())
		exists := cr.Status.RemovalRecordedAt == nil
		if !exists && e.trail != nil {
			// The records are sent and that is written down: now the object that held them goes, before the campaign.
			obj, err := e.trail.object(ctx, cr.Name)
			exists = err == nil && obj != nil && obj.Spec.Campaign.UID == string(cr.UID) && !e.trail.leaves(string(cr.UID))
		}
		return reconciler.ExternalObservation{
			ResourceExists:   exists,
			ResourceUpToDate: true,
		}, nil
	}
	announced := e.summary(ctx, cr)

	snapCM, grants, evCM, err := e.ownRecords(ctx, cr)
	if errors.Is(err, errNameUsed) {
		return e.nameUsed(ctx, cr), nil
	}
	if err != nil {
		return reconciler.ExternalObservation{}, err
	}
	if cr.Status.BlockedReason == nameUsedReason {
		cr.Status.BlockedReason = "" // the other review's records are gone
	}
	if snapCM == nil {
		cr.Status.Phase = campaignv1alpha1.PhaseOpen
		msg := "campaign open: snapshot of grants-in-scope pending"
		if cr.Status.BlockedReason != "" {
			msg = "campaign open: snapshot not taken, " + cr.Status.BlockedReason
		}
		cr.SetConditions(commonv1.Unavailable().WithMessage(msg))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: false,
			Diff:             "grants-in-scope snapshot not yet taken",
		}, nil
	}

	cr.Status.SnapshotRef = &campaignv1alpha1.ObjectRef{Namespace: snapCM.Namespace, Name: snapCM.Name}
	cr.Status.SnapshotAt = ptr.To(snapCM.CreationTimestamp)

	decisions, ignored, err := e.reviewDecisions(ctx, cr, grants)
	if err != nil {
		return reconciler.ExternalObservation{}, err
	}
	cr.Status.IgnoredDecisions = ignored
	total := len(grants)
	decided, approved := 0, 0
	for _, g := range grants {
		d, ok := decisions[g.ID]
		if !ok {
			continue
		}
		decided++
		switch d.Decision {
		case campaignv1alpha1.DecisionApprove:
			approved++
		}
	}
	cr.Status.TotalGrants = ptr.To(total)
	cr.Status.Decided = ptr.To(decided)
	cr.Status.Approved = ptr.To(approved)
	cr.Status.Pending = ptr.To(total - decided)

	if evCM != nil {
		ev, err := report.UnmarshalEvidence([]byte(evCM.Data[report.EvidenceKey]))
		if err != nil {
			return reconciler.ExternalObservation{}, fmt.Errorf("cannot parse evidence configmap %s/%s: %w", evCM.Namespace, evCM.Name, err)
		}
		cr.Status.Phase = campaignv1alpha1.PhaseClosed
		cr.Status.BlockedReason = ""
		cr.Status.EvidenceRef = &campaignv1alpha1.ObjectRef{Namespace: evCM.Namespace, Name: evCM.Name}
		cr.Status.ClosedAt = ptr.To(evCM.CreationTimestamp)
		cr.Status.EvidenceSHA256 = evCM.Annotations[report.ChecksumAnnotation]
		cr.Status.ManualActions = manualActionsOf(ev)
		// The report's own count: a revocation left to a person is not in it.
		cr.Status.Revoked = ptr.To(ev.Summary.Revoked)
		cr.Status.NeedsPerson = ptr.To(len(cr.Status.ManualActions))
		cr.Status.Confirmation, cr.Status.StillGranted, cr.Status.NotConfirmed = nil, nil, nil
		if ev.RevocationCheck != nil {
			cr.Status.StillGranted, cr.Status.NotConfirmed = ptr.To(ev.Summary.StillGranted), ptr.To(ev.Summary.NotConfirmed)
		}
		e.lookLater(ctx, cr, ev, evCM.CreationTimestamp.Time)
		cr.SetConditions(commonv1.Available().WithMessage("campaign closed: evidence report emitted" + manualSuffix(len(cr.Status.ManualActions))))
		if announced > 0 {
			return reconciler.ExternalObservation{ResourceExists: true, Diff: "audit steps announced and not finished"}, nil
		}
		e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: true,
		}, nil
	}

	cr.Status.Phase = campaignv1alpha1.PhaseInReview
	expired := e.expired(cr)

	plan := e.planRevocations(ctx, cr, grants, decisions, expired)
	cr.Status.ManualActions = plan.manualActions()
	revoked := 0
	for _, g := range grants {
		if d, ok := decisions[g.ID]; ok && d.Decision == campaignv1alpha1.DecisionRevoke && plan.inEffect(g.ID) {
			revoked++
		}
	}
	cr.Status.Revoked = ptr.To(revoked)
	cr.Status.NeedsPerson = ptr.To(len(cr.Status.ManualActions))
	manual := manualSuffix(len(cr.Status.ManualActions))

	// A binding that cannot be read must not keep the others from being
	// revoked: report a diff so that Update runs, applies what it can and
	// returns the aggregated errors.
	if len(plan.errs) > 0 {
		msg := fmt.Sprintf("in review: %d binding(s) could not be read: %v", len(plan.errs), errors.Join(plan.errs...))
		cr.SetConditions(commonv1.Unavailable().WithMessage(msg + manual))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: false,
			Diff:             msg,
		}, nil
	}

	pendingRevokes := plan.pending()
	if pendingRevokes > 0 {
		cr.SetConditions(commonv1.Unavailable().WithMessage(
			fmt.Sprintf("in review: %d revocation(s) to apply", pendingRevokes) + manual))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: false,
			Diff:             fmt.Sprintf("%d revocation(s) pending application", pendingRevokes),
		}, nil
	}

	if decided == total || expired {
		if e.waitsForLook(cr, toConfirm(cr, grants, decisions, expired, plan)) {
			cr.SetConditions(commonv1.Unavailable().WithMessage(waitMessage(cr) + manual))
			if announced > 0 {
				return reconciler.ExternalObservation{ResourceExists: true, Diff: "audit steps announced and not finished"}, nil
			}
			e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
			return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}, nil
		}
		msg := "review complete: evidence report pending"
		if cr.Status.BlockedReason != "" {
			msg = "review complete: evidence report cannot be recorded, " + cr.Status.BlockedReason
		}
		cr.SetConditions(commonv1.Unavailable().WithMessage(msg + manual))
		return reconciler.ExternalObservation{
			ResourceExists:   true,
			ResourceUpToDate: false,
			Diff:             "evidence report not yet emitted",
		}, nil
	}

	cr.SetConditions(commonv1.Available().WithMessage(
		fmt.Sprintf("in review: %d of %d grant(s) awaiting a decision", total-decided, total) + manual))
	if announced > 0 {
		return reconciler.ExternalObservation{ResourceExists: true, Diff: "audit steps announced and not finished"}, nil
	}
	e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
	return reconciler.ExternalObservation{
		ResourceExists:   true,
		ResourceUpToDate: true,
	}, nil
}

// Create has nothing to do: the campaign external state (snapshot,
// revocations, evidence) is driven by Update. Observe always reports the
// external state as existing, so Create is never called.
func (e *external) Create(ctx context.Context, mg resource.Managed) error {
	return nil
}

// Update performs the next campaign step: take the snapshot of the
// grants-in-scope, apply the pending revocations (revoke = delete the
// RoleBinding grant) and, once every grant is decided or the deadline
// expired, look at the revoked grants a second time (lasting.go) and emit
// the evidence report.
//
// Every revocation is attempted, whatever happened to the others, and the
// errors are aggregated. Revocations the controller may not apply (see
// revoke.go) are listed in status.manualActions and do not hold the
// campaign; any other error does, so the campaign is retried rather than
// closed with evidence that records a live grant as revoked.
func (e *external) Update(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*campaignv1alpha1.AccessReviewCampaign)
	if !ok {
		return errNotCampaign
	}

	snapCM, grants, _, err := e.ownRecords(ctx, cr)
	if err != nil {
		return err
	}
	if snapCM == nil {
		return e.takeSnapshot(ctx, cr)
	}
	if e.tracked() {
		// Steps an earlier run announced and did not finish: the ConfigMaps say what became of them.
		if err := e.trail.resolve(ctx, auditCampaignOf(cr), false); err != nil {
			e.log.Info("Announced audit steps cannot be settled yet", "error", err.Error())
		}
		e.trail.look(cr.Name)
		evCM, err := e.getEvidence(ctx, cr)
		if err != nil {
			return err
		}
		if evCM != nil {
			// Closed. A revocation announced before the close and not finished: the report says it was in effect.
			return e.announceRevocations(ctx, cr, &revocationPlan{}, nil, false)
		}
	}

	decisions, ignored, err := e.reviewDecisions(ctx, cr, grants)
	if err != nil {
		return err
	}
	cr.Status.IgnoredDecisions = ignored
	expired := e.expired(cr)

	// Apply the pending revocations.
	plan := e.planRevocations(ctx, cr, grants, decisions, expired)
	if e.tracked() {
		if err := e.announceRevocations(ctx, cr, plan, decisions, expired); err != nil {
			return err
		}
	}
	err = e.applyRevocations(ctx, cr, plan, decisions)
	e.flush(ctx, cr)
	e.excluded.Add(ctx, auditActionRevoke, auditing.ReasonAlreadyApplied, plan.alreadyApplied)
	cr.Status.ManualActions = plan.manualActions()
	cr.Status.NeedsPerson = ptr.To(len(cr.Status.ManualActions))
	if err != nil {
		return err
	}

	// Close the campaign once every grant is decided or the deadline expired.
	allDecided := true
	for _, g := range grants {
		if _, ok := decisions[g.ID]; !ok {
			allDecided = false
			break
		}
	}
	if allDecided || expired {
		revoked := toConfirm(cr, grants, decisions, expired, plan)
		if e.waitsForLook(cr, revoked) {
			cr.SetConditions(commonv1.Unavailable().WithMessage(waitMessage(cr) + manualSuffix(len(cr.Status.ManualActions))))
			return nil
		}
		l, err := e.confirm(ctx, cr, revoked)
		if err != nil {
			return err
		}
		return e.emitEvidence(ctx, cr, grants, decisions, expired, plan, l)
	}
	return nil
}

// manualSuffix is appended to the condition messages when revocations are
// left to a human.
func manualSuffix(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("; %d revocation(s) need manual action (status.manualActions)", n)
}

// manualActionsOf lists the revocations an evidence report records as left
// to a human.
func manualActionsOf(ev *report.Evidence) []campaignv1alpha1.ManualAction {
	var out []campaignv1alpha1.ManualAction
	for _, g := range ev.Grants {
		if g.Outcome == report.OutcomeManualActionRequired {
			out = append(out, manualAction(g.GrantRecord, g.RoleRef.Kind, g.RoleRef.Name, g.ManualActionReason))
		}
	}
	return out
}

// Delete is called when the AccessReviewCampaign CR itself is deleted: the
// snapshot and the evidence report are kept for audit, nothing is touched.
//
// That is a deletion the controller declines. Each kept ConfigMap is recorded
// as one: verb delete, outcome denied, denial_reason kept_resource_policy. A
// ConfigMap that does not exist, or that belongs to another review, is not
// kept by this deletion, so it is not recorded. Both are
// read before anything is recorded: if either read fails, nothing is recorded
// and the error makes the runtime retry, so a retry cannot record one twice.
// Where records are stored, the campaign then waits until all of them are sent (announce.go, end).
// Once that is done, status.removalRecordedAt is set (the runtime writes status
// after Delete) and the next Observe lets the finalizer go: exactly one
// record per kept ConfigMap.
func (e *external) Delete(ctx context.Context, mg resource.Managed) error {
	cr, ok := mg.(*campaignv1alpha1.AccessReviewCampaign)
	if !ok {
		return errNotCampaign
	}
	if cr.Status.RemovalRecordedAt != nil {
		// Already recorded, and sent where records are stored.
		if e.trail == nil {
			return nil
		}
		if err := e.trail.remove(ctx, auditCampaignOf(cr)); err != nil {
			if e.now().Sub(cr.Status.RemovalRecordedAt.Time) < removalLimit {
				return err
			}
			// The campaign goes first, and the sender deletes the object when that works again.
			e.log.Info("The AccessReviewAudit of a deleted campaign cannot be deleted yet", "error", err.Error())
			e.trail.leave(string(cr.UID))
			return nil
		}
		e.trail.forget(string(cr.UID))
		return nil
	}
	ctx, sp := e.span(ctx, "campaign.remove")
	defer sp.End()

	var kept []*corev1.ConfigMap
	var roles []string
	for _, role := range []string{roleSnapshot, roleEvidence} {
		name := cr.Name + "-" + role
		cm := &corev1.ConfigMap{}
		err := e.kube.Get(ctx, types.NamespacedName{Namespace: storageNamespace(cr), Name: name}, cm)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cannot read the %s configmap kept on removal: %w", name, err)
		}
		if !owns(cr, cm) {
			continue
		}
		kept = append(kept, cm)
		roles = append(roles, role)
	}

	if err := e.end(ctx, cr, kept, roles); err != nil {
		return err
	}
	what := "snapshot and evidence report kept for audit"
	if len(kept) == 0 {
		what = "it had no snapshot or evidence report of its own"
	}
	e.log.Info("AccessReviewCampaign removed, "+what, "campaign", cr.Name)
	e.rec.Event(cr, plumbingevent.Normal(reasonCampaignRemoved, actionCloseCampaign,
		fmt.Sprintf("campaign %q removed, %s", cr.Name, what)))
	cr.Status.RemovalRecordedAt = ptr.To(metav1.NewTime(e.now()))
	return nil
}

func storageNamespace(cr *campaignv1alpha1.AccessReviewCampaign) string {
	if cr.Spec.StorageNamespace != "" {
		return cr.Spec.StorageNamespace
	}
	return defaultStorageNamespace
}

func snapshotName(cr *campaignv1alpha1.AccessReviewCampaign) string {
	return cr.Name + "-snapshot"
}

func evidenceName(cr *campaignv1alpha1.AccessReviewCampaign) string {
	return cr.Name + "-evidence"
}

// nameUsedReason is status.blockedReason of a review whose name belongs to the kept records of another one.
const nameUsedReason = "this name was already used for another review, whose records are kept, so this review does not go on: " +
	"start a new review with another name"

var errNameUsed = errors.New(nameUsedReason)

// owns says whether a snapshot or evidence ConfigMap was written for this very campaign. The names are built
// from the campaign's name, and the ConfigMaps outlive the campaign, so the name alone does not say it.
//
// The ConfigMap carries the uid of its campaign. One written by an earlier version of the controller carries
// none: it belongs to the campaign unless it is older than it.
func owns(cr *campaignv1alpha1.AccessReviewCampaign, cm *corev1.ConfigMap) bool {
	if uid, ok := cm.Annotations[report.CampaignUIDAnnotation]; ok {
		return uid == string(cr.UID)
	}
	return !cm.CreationTimestamp.Before(&cr.CreationTimestamp)
}

// ownRecords reads the campaign's snapshot and evidence report, each nil when it does not exist. If either
// name is taken by another review's ConfigMap the error is errNameUsed: both are looked at before anything
// is done, because a review that starts must also be able to record its report. The same holds before the
// snapshot for decisions older than the campaign: they hold the names that its own decisions need. A review
// that has its snapshot is not stopped by them, reviewDecisions ignores them.
func (e *external) ownRecords(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) (*corev1.ConfigMap, []report.GrantRecord, *corev1.ConfigMap, error) {
	snapCM, grants, err := e.getSnapshot(ctx, cr)
	if err != nil {
		return nil, nil, nil, err
	}
	evCM, err := e.getEvidence(ctx, cr)
	if err != nil {
		return nil, nil, nil, err
	}
	if snapCM == nil {
		older, err := e.olderDecisions(ctx, cr)
		if err != nil {
			return nil, nil, nil, err
		}
		if older {
			return nil, nil, nil, errNameUsed
		}
	}
	return snapCM, grants, evCM, nil
}

// nameUsed is the observation of a campaign whose name belongs to another review's records. Nothing is
// written, revoked or closed, and the status says why and refers to nothing of the other review. It is not an
// error: it is looked at again at the poll interval.
func (e *external) nameUsed(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) reconciler.ExternalObservation {
	st := &cr.Status
	if st.BlockedReason != nameUsedReason {
		e.log.Info("Review does not go on: its name belongs to the kept records of another review", "campaign", cr.Name)
		e.rec.Event(cr, plumbingevent.Warning(reasonNameUsed, actionSnapshotGrants, errNameUsed))
	}
	st.Phase = campaignv1alpha1.PhaseOpen
	st.BlockedReason = nameUsedReason
	st.SnapshotRef, st.SnapshotAt = nil, nil
	st.EvidenceRef, st.EvidenceSHA256, st.ClosedAt = nil, "", nil
	st.TotalGrants, st.Decided, st.Approved, st.Pending, st.Revoked, st.NeedsPerson = nil, nil, nil, nil, nil, nil
	st.ManualActions, st.IgnoredDecisions = nil, nil
	st.Confirmation, st.StillGranted, st.NotConfirmed, st.LaterLook = nil, nil, nil, nil
	cr.SetConditions(commonv1.Unavailable().WithMessage("campaign open: " + nameUsedReason))
	e.excluded.Add(ctx, auditing.ActionReconcile, auditing.ReasonUnchanged, 1)
	return reconciler.ExternalObservation{ResourceExists: true, ResourceUpToDate: true}
}

func (e *external) getSnapshot(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) (*corev1.ConfigMap, []report.GrantRecord, error) {
	cm := &corev1.ConfigMap{}
	err := e.kube.Get(ctx, types.NamespacedName{Namespace: storageNamespace(cr), Name: snapshotName(cr)}, cm)
	if apierrors.IsNotFound(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot get snapshot configmap: %w", err)
	}
	if !owns(cr, cm) {
		return nil, nil, errNameUsed
	}
	grants, err := report.UnmarshalGrants([]byte(cm.Data[report.SnapshotKey]))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot parse snapshot configmap %s/%s: %w", cm.Namespace, cm.Name, err)
	}
	return cm, grants, nil
}

func (e *external) getEvidence(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) (*corev1.ConfigMap, error) {
	cm := &corev1.ConfigMap{}
	err := e.kube.Get(ctx, types.NamespacedName{Namespace: storageNamespace(cr), Name: evidenceName(cr)}, cm)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot get evidence configmap: %w", err)
	}
	if !owns(cr, cm) {
		return nil, errNameUsed
	}
	return cm, nil
}

// pollUntilDue is the poll interval hook: a campaign whose deadline, or whose second look at the revoked grants, falls
// before its next pass is looked at one second after it, so that a review closes when its time has come and not
// up to a poll interval later. The poll interval stays when there is no such time, when it has passed, or when
// it is further away than the interval. The closing itself still compares with the clock (expired), and the
// result is never zero or negative, which would reconcile in a loop.
func pollUntilDue(now func() time.Time) reconciler.PollIntervalHook {
	return func(mg resource.Managed, poll time.Duration) time.Duration {
		cr, ok := mg.(*campaignv1alpha1.AccessReviewCampaign)
		if !ok {
			return poll
		}
		due := []*metav1.Time{cr.Spec.Deadline}
		if c := cr.Status.Confirmation; c != nil {
			due = append(due, c.CheckAfter)
		}
		next := poll
		for _, t := range due {
			if t == nil {
				continue
			}
			if until := t.Sub(now()); until > 0 && until < poll {
				next = min(next, until+time.Second)
			}
		}
		return next
	}
}

func (e *external) expired(cr *campaignv1alpha1.AccessReviewCampaign) bool {
	return cr.Spec.Deadline != nil && e.now().After(cr.Spec.Deadline.Time)
}

// decisionsByID indexes the recorded decisions by grant id (the last
// recorded decision for a grant wins).
func decisionsByID(cr *campaignv1alpha1.AccessReviewCampaign) map[string]campaignv1alpha1.ReviewDecision {
	out := make(map[string]campaignv1alpha1.ReviewDecision, len(cr.Spec.Decisions))
	for _, d := range cr.Spec.Decisions {
		out[d.GrantID] = d
	}
	return out
}

// wantRevoke returns true when the grant must be revoked: either an
// explicit Revoke decision, or no decision at all past the deadline with
// onExpiry=Revoke.
func wantRevoke(cr *campaignv1alpha1.AccessReviewCampaign, decisions map[string]campaignv1alpha1.ReviewDecision, g report.GrantRecord, expired bool) bool {
	if d, ok := decisions[g.ID]; ok {
		return d.Decision == campaignv1alpha1.DecisionRevoke
	}
	return expired && cr.Spec.OnExpiry == campaignv1alpha1.ExpiryRevoke
}

// takeSnapshot lists the grants-in-scope (RoleBinding and, optionally,
// ClusterRoleBinding subjects), assigns a reviewer to each grant and
// persists the snapshot as an immutable ConfigMap.
func (e *external) takeSnapshot(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) error {
	grants, err := e.listGrants(ctx, cr)
	if err != nil {
		return err
	}
	assignReviewers(cr.Spec.Reviewers, grants)

	// Refuse, before anyone has reviewed anything, a review whose finished report would not fit in a ConfigMap.
	// Not an error: an error is retried with a growing back-off and says nothing to the person who started the
	// review. The reason is on the campaign's status, which the page shows, and the check is made again at the
	// poll interval, so a review that has been made smaller (or a limit that was wrong) moves on by itself.
	check, err := report.CheckSize(evidenceBase(cr, e.now()), grants)
	if err != nil {
		return fmt.Errorf("cannot estimate the size of the report: %w", err)
	}
	if !check.OK() {
		cr.Status.BlockedReason = check.Message()
		e.log.Info("Review refused: its report would not fit in a ConfigMap", "grants", check.InScope, "fit", check.Fit)
		e.rec.Event(cr, plumbingevent.Warning(reasonReviewTooLarge, actionSnapshotGrants, errors.New(check.Message())))
		return nil
	}
	cr.Status.BlockedReason = ""

	payload, err := report.MarshalGrants(grants)
	if err != nil {
		return fmt.Errorf("cannot serialize snapshot: %w", err)
	}

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: storageNamespace(cr),
			Name:      snapshotName(cr),
			Labels: map[string]string{
				report.CampaignLabel: cr.Name,
			},
			Annotations: map[string]string{
				report.CampaignUIDAnnotation: string(cr.UID),
			},
		},
		Immutable: ptr.To(true),
		Data: map[string]string{
			report.SnapshotKey: string(payload),
		},
	}
	ctx, sp := e.span(ctx, "campaign.snapshot")
	defer sp.End()

	sum := contentSHA256(cm) // what is sent, before the apiserver touches the object
	if e.tracked() {
		e.emitConfigMap(ctx, cr, cm, roleSnapshot, "", 0, sum)
		if err := e.announce(ctx, cr, time.Time{}); err != nil {
			return fmt.Errorf("the snapshot waits until its audit step can be stored: %w", err)
		}
	}
	defer e.flush(ctx, cr)
	if err := e.kube.Create(ctx, cm); err != nil {
		outcome, status := writeOutcome(err)
		e.emitConfigMap(ctx, cr, cm, roleSnapshot, outcome, status, sum)
		return fmt.Errorf("cannot create snapshot configmap: %w", err)
	}

	e.log.Info("Snapshot taken", "grants", len(grants), "configmap", cm.Namespace+"/"+cm.Name)
	e.rec.Event(cr, plumbingevent.Normal(reasonSnapshotTaken, actionSnapshotGrants,
		fmt.Sprintf("snapshotted %d grant(s) in scope into ConfigMap %s/%s", len(grants), cm.Namespace, cm.Name)))

	// Trace-correlated OTLP audit event for the snapshot
	// transition, emitted alongside the K8s Event and the immutable
	// snapshot ConfigMap.
	e.emitConfigMap(ctx, cr, cm, roleSnapshot, audit.OutcomeSuccess, 0, sum)
	return nil
}

// listGrants builds one GrantRecord per (binding, subject) pair in scope.
func (e *external) listGrants(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) ([]report.GrantRecord, error) {
	scope := cr.Spec.Scope

	kinds := scope.SubjectKinds
	if len(kinds) == 0 {
		kinds = []string{rbacv1.UserKind, rbacv1.GroupKind}
	}
	wanted := make(map[string]bool, len(kinds))
	for _, k := range kinds {
		wanted[k] = true
	}

	listOpts := []client.ListOption{}
	if scope.LabelSelector != nil {
		selector, err := metav1.LabelSelectorAsSelector(scope.LabelSelector)
		if err != nil {
			return nil, fmt.Errorf("invalid scope label selector: %w", err)
		}
		listOpts = append(listOpts, client.MatchingLabelsSelector{Selector: selector})
	}

	out := []report.GrantRecord{}

	namespaces := scope.Namespaces
	if len(namespaces) == 0 {
		namespaces = []string{""} // all namespaces
	}
	for _, ns := range namespaces {
		opts := listOpts
		if ns != "" {
			opts = append(append([]client.ListOption{}, listOpts...), client.InNamespace(ns))
		}
		rbs := &rbacv1.RoleBindingList{}
		if err := e.kube.List(ctx, rbs, opts...); err != nil {
			return nil, fmt.Errorf("cannot list rolebindings: %w", err)
		}
		for i := range rbs.Items {
			rb := &rbs.Items[i]
			out = append(out, grantsOf(kindRoleBinding, rb, e.lasting.managedBy(rb), rb.RoleRef, rb.Subjects, wanted)...)
		}
	}

	if scope.IncludeClusterRoleBindings {
		crbs := &rbacv1.ClusterRoleBindingList{}
		if err := e.kube.List(ctx, crbs, listOpts...); err != nil {
			return nil, fmt.Errorf("cannot list clusterrolebindings: %w", err)
		}
		for i := range crbs.Items {
			crb := &crbs.Items[i]
			out = append(out, grantsOf(kindClusterRoleBinding, crb, e.lasting.managedBy(crb), crb.RoleRef, crb.Subjects, wanted)...)
		}
	}

	return out, nil
}

func grantsOf(bindingKind string, binding client.Object, managedBy *report.ManagedBy, roleRef rbacv1.RoleRef, subjects []rbacv1.Subject, wanted map[string]bool) []report.GrantRecord {
	out := []report.GrantRecord{}
	namespace, name := binding.GetNamespace(), binding.GetName()
	for _, s := range subjects {
		if !wanted[s.Kind] {
			continue
		}
		out = append(out, report.GrantRecord{
			ID:          report.GrantID(bindingKind, namespace, name, s.Kind, s.Namespace, s.Name),
			BindingKind: bindingKind,
			Namespace:   namespace,
			Name:        name,
			RoleRef: report.RoleRef{
				APIGroup: roleRef.APIGroup,
				Kind:     roleRef.Kind,
				Name:     roleRef.Name,
			},
			SubjectKind:      s.Kind,
			SubjectName:      s.Name,
			SubjectNamespace: s.Namespace,
			ManagedBy:        managedBy,
		})
	}
	return out
}

// assignReviewers distributes the grants deterministically (round-robin)
// among the reviewers whose namespace restriction matches each grant.
func assignReviewers(reviewers []campaignv1alpha1.ReviewerAssignment, grants []report.GrantRecord) {
	sort.Slice(grants, func(i, j int) bool { return grants[i].ID < grants[j].ID })
	for i := range grants {
		grants[i].Reviewer = pickReviewer(reviewers, grants[i].Namespace, i)
	}
}

func pickReviewer(reviewers []campaignv1alpha1.ReviewerAssignment, namespace string, idx int) string {
	matches := []string{}
	for _, r := range reviewers {
		if len(r.Namespaces) == 0 || contains(r.Namespaces, namespace) {
			matches = append(matches, r.Name)
		}
	}
	if len(matches) == 0 {
		// No reviewer matches the grant namespace: fall back to all.
		for _, r := range reviewers {
			matches = append(matches, r.Name)
		}
	}
	if len(matches) == 0 {
		return ""
	}
	return matches[idx%len(matches)]
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (e *external) getBindingSubjects(ctx context.Context, g report.GrantRecord) ([]rbacv1.Subject, client.Object, error) {
	if g.BindingKind == kindClusterRoleBinding {
		crb := &rbacv1.ClusterRoleBinding{}
		err := e.kube.Get(ctx, types.NamespacedName{Name: g.Name}, crb)
		if apierrors.IsNotFound(err) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("cannot get clusterrolebinding %s: %w", g.Name, err)
		}
		return crb.Subjects, crb, nil
	}
	rb := &rbacv1.RoleBinding{}
	err := e.kube.Get(ctx, types.NamespacedName{Namespace: g.Namespace, Name: g.Name}, rb)
	if apierrors.IsNotFound(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("cannot get rolebinding %s/%s: %w", g.Namespace, g.Name, err)
	}
	return rb.Subjects, rb, nil
}

// bindingResource maps the binding Kind to its plural resource name for the
// k8s.resource.resource attribute.
func bindingResource(bindingKind string) string {
	if bindingKind == kindClusterRoleBinding {
		return "clusterrolebindings"
	}
	return "rolebindings"
}

// emitEvidence builds the report and persists it as
// a checksummed ConfigMap; its creation closes the campaign.
func (e *external) emitEvidence(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, grants []report.GrantRecord, decisions map[string]campaignv1alpha1.ReviewDecision, expired bool, plan *revocationPlan, l *look) error {
	existing, err := e.getEvidence(ctx, cr)
	if err != nil {
		return err
	}
	if existing != nil {
		e.excluded.Add(ctx, auditActionEvidence, auditing.ReasonAlreadyApplied, 1)
		return nil // already closed
	}

	ev := buildEvidence(cr, grants, decisions, expired, e.now(), plan.manualReasons())
	judge(ev, l)
	payload, sha, err := ev.Marshal()
	if err != nil {
		return fmt.Errorf("cannot serialize evidence report: %w", err)
	}
	if !report.FitsConfigMap(payload) {
		// A campaign that was already running when the size check came in (or whose comments are longer than
		// the check allows for) can get here. Retrying would never help: say why on the status instead.
		cr.Status.BlockedReason = fmt.Sprintf("the report of this review is %d KiB and a ConfigMap holds at most %d KiB, so it cannot be recorded "+
			"and the campaign cannot close. The decisions made and the revocations applied stand, and the snapshot and every AccessReviewDecision stay as the record. "+
			"Keep this campaign as the record. To get a report, review the same scope again in smaller parts, split by namespaces or by who is reviewed",
			(len(payload)+1023)/1024, report.MaxConfigMapBytes/1024)
		e.log.Info("Evidence report does not fit in a ConfigMap", "bytes", len(payload), "grants", len(grants))
		e.rec.Event(cr, plumbingevent.Warning(reasonReportTooLarge, actionCloseCampaign, errors.New(cr.Status.BlockedReason)))
		return nil
	}
	cr.Status.BlockedReason = ""

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: storageNamespace(cr),
			Name:      evidenceName(cr),
			Labels: map[string]string{
				report.CampaignLabel: cr.Name,
			},
			Annotations: map[string]string{
				report.ChecksumAnnotation:    sha,
				report.CampaignUIDAnnotation: string(cr.UID),
			},
		},
		Immutable: ptr.To(true),
		Data: map[string]string{
			report.EvidenceKey: string(payload),
		},
	}
	ctx, sp := e.span(ctx, "campaign.close")
	defer sp.End()

	sum := contentSHA256(cm) // what is sent, before the apiserver touches the object
	denied := plan.deniedByPolicy()
	if e.tracked() {
		// Everything the close says is stored before the report exists: the report is created once, and so are they.
		e.emitConfigMap(ctx, cr, cm, roleEvidence, "", 0, sum)
		for _, g := range ev.Grants {
			if g.Outcome == report.OutcomeStillGranted {
				e.record(ctx, cr, e.heldNote(ctx, cr, g, ""))
			} else {
				e.notes = append(e.notes, note{drop: true, grant: &campaignv1alpha1.AuditGrant{ID: g.ID},
					step: campaignv1alpha1.AuditStep{Step: campaignv1alpha1.AuditStepHeld}})
			}
			if b, ok := denied[g.ID]; ok && g.Outcome == report.OutcomeManualActionRequired {
				n := e.grantNote(ctx, b, g.GrantRecord, e.decisionOf(g), e.step(cr, campaignv1alpha1.AuditStepDenied, verbUpdate, "", 0))
				e.notes = append(e.notes, n)
				continue
			}
			// One announced for a close that did not happen, by a controller that could not change this binding.
			e.notes = append(e.notes, note{drop: true, grant: &campaignv1alpha1.AuditGrant{ID: g.ID},
				step: campaignv1alpha1.AuditStep{Step: campaignv1alpha1.AuditStepDenied}})
		}
		e.emitDecisions(ctx, cr, ev, "")
		if err := e.announce(ctx, cr, time.Time{}); err != nil {
			return fmt.Errorf("the close waits until its audit steps can be stored: %w", err)
		}
	}
	defer e.flush(ctx, cr)
	if err := e.kube.Create(ctx, cm); err != nil {
		outcome, status := writeOutcome(err)
		e.emitConfigMap(ctx, cr, cm, roleEvidence, outcome, status, sum)
		return fmt.Errorf("cannot create evidence configmap: %w", err)
	}

	e.log.Info("Evidence report emitted", "configmap", cm.Namespace+"/"+cm.Name, "sha256", sha)
	e.rec.Event(cr, plumbingevent.Normal(reasonEvidenceEmitted, actionCloseCampaign,
		fmt.Sprintf("evidence report emitted to ConfigMap %s/%s (sha256 %s)", cm.Namespace, cm.Name, sha)))
	e.rec.Event(cr, plumbingevent.Normal(reasonCampaignClosed, actionCloseCampaign,
		fmt.Sprintf("campaign closed: %d kept, %d revoked, %d expired-kept, %d expired-revoked, %d need manual action, %d still granted, %d not confirmed",
			ev.Summary.Kept, ev.Summary.Revoked, ev.Summary.ExpiredKept, ev.Summary.ExpiredRevoked, ev.Summary.ManualActionRequired,
			ev.Summary.StillGranted, ev.Summary.NotConfirmed)))

	// One warning event and one audit record for each grant that the second look found.
	for _, g := range ev.Grants {
		if g.Outcome != report.OutcomeStillGranted {
			continue
		}
		h := l.held[g.ID]
		e.rec.Event(cr, plumbingevent.Warning(reasonStillGranted, actionLookAgain,
			fmt.Errorf("grant %s (%s %q, role %s) was to be revoked and is still granted through %s%s",
				g.ID, g.SubjectKind, g.SubjectName, g.RoleRef.Name, h, keptBy(h.managedBy))))
		e.record(ctx, cr, e.heldNote(ctx, cr, g, audit.OutcomeFailure))
	}

	// Revocations left to a human: one warning event each, emitted once (the
	// evidence ConfigMap is created exactly once). The ones the controller
	// declined itself (the role is not rebindable) also get one audit record
	// each: verb update, outcome denied. A revocation the apiserver refused
	// was already recorded, as the failed update it was.
	for _, g := range ev.Grants {
		if g.Outcome != report.OutcomeManualActionRequired {
			continue
		}
		msg := fmt.Sprintf("grant %s (%s %q in %s %s/%s) not revoked, manual action required: %s",
			g.ID, g.SubjectKind, g.SubjectName, g.BindingKind, g.Namespace, g.Name, g.ManualActionReason)
		e.rec.Event(cr, plumbingevent.Warning(reasonRevocationNeedsManualAction, actionRevokeGrant, errors.New(msg)))
		if b, ok := denied[g.ID]; ok {
			e.emitRevoke(ctx, cr, b, g.GrantRecord, verbUpdate, audit.OutcomeDenied, 0)
		}
	}

	// Trace-correlated OTLP audit event for the evidence
	// report, which closes the campaign. The checksummed evidence
	// ConfigMap is kept as-is; the audit stream is emitted alongside it.
	e.emitConfigMap(ctx, cr, cm, roleEvidence, audit.OutcomeSuccess, 0, sum)

	// One record per decided grant: the decision itself (keep or revoke, who, on whom), written once, at the
	// close, because the evidence ConfigMap is created exactly once.
	e.emitDecisions(ctx, cr, ev, audit.OutcomeSuccess)
	return nil
}

// evidenceBase is the part of an evidence report that does not depend on the decisions: the campaign's title,
// description, reviewers and dates. The size check at the snapshot builds its estimate on the same header.
func evidenceBase(cr *campaignv1alpha1.AccessReviewCampaign, now time.Time) report.Evidence {
	reviewers := make([]string, 0, len(cr.Spec.Reviewers))
	for _, r := range cr.Spec.Reviewers {
		reviewers = append(reviewers, r.Name)
	}

	ev := report.Evidence{
		Campaign:    cr.Name,
		Title:       cr.Spec.Title,
		Description: cr.Spec.Description,
		Reviewers:   reviewers,
		OnExpiry:    cr.Spec.OnExpiry,
		ClosedAt:    now.UTC().Format(time.RFC3339),
	}
	if ev.OnExpiry == "" {
		ev.OnExpiry = campaignv1alpha1.ExpiryKeep
	}
	if cr.Status.SnapshotAt != nil {
		ev.SnapshotAt = cr.Status.SnapshotAt.UTC().Format(time.RFC3339)
	}
	if cr.Spec.Deadline != nil {
		ev.Deadline = cr.Spec.Deadline.UTC().Format(time.RFC3339)
	}

	return ev
}

// buildEvidence computes the final outcome of every grant of the snapshot.
// manual maps the grant id of each revocation left to a human to its reason.
func buildEvidence(cr *campaignv1alpha1.AccessReviewCampaign, grants []report.GrantRecord, decisions map[string]campaignv1alpha1.ReviewDecision, expired bool, now time.Time, manual map[string]string) *report.Evidence {
	base := evidenceBase(cr, now)
	ev := &base
	ev.Summary.TotalGrants = len(grants)
	for _, g := range grants {
		item := report.EvidenceGrant{GrantRecord: g}
		if d, ok := decisions[g.ID]; ok {
			item.Decision = d.Decision
			item.ReviewedBy = d.ReviewedBy
			item.Comment = d.Comment
			if d.ReviewedAt != nil {
				item.ReviewedAt = d.ReviewedAt.UTC().Format(time.RFC3339)
			}
			if d.Decision == campaignv1alpha1.DecisionRevoke {
				item.Outcome = report.OutcomeRevoked
			} else {
				item.Outcome = report.OutcomeKept
			}
		} else if expired && cr.Spec.OnExpiry == campaignv1alpha1.ExpiryRevoke {
			item.Decision = campaignv1alpha1.DecisionRevoke
			item.ReviewedBy = campaignv1alpha1.SystemReviewer
			item.Outcome = report.OutcomeExpiredRevoked
		} else {
			item.Outcome = report.OutcomeExpiredKept
		}
		if reason, ok := manual[g.ID]; ok && item.Decision == campaignv1alpha1.DecisionRevoke {
			item.Outcome = report.OutcomeManualActionRequired
			item.ManualActionReason = reason
		}

		switch item.Outcome {
		case report.OutcomeKept:
			ev.Summary.Kept++
		case report.OutcomeRevoked:
			ev.Summary.Revoked++
		case report.OutcomeExpiredKept:
			ev.Summary.ExpiredKept++
		case report.OutcomeExpiredRevoked:
			ev.Summary.ExpiredRevoked++
		case report.OutcomeManualActionRequired:
			ev.Summary.ManualActionRequired++
		}
		ev.Grants = append(ev.Grants, item)
	}
	return ev
}
