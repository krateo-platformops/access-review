package campaign

import (
	"context"
	"net/http"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// The audit record of each emit site, schema v1 (krateo-platformops/audit
// v0.4.0, writer class controller).
//
// The actor (user.name) is always the controller's own ServiceAccount, set on
// the Emitter. A revoked subject is the AFFECTED user, never the actor. Each
// body is a closed-set literal below: no name, no count, no upstream error
// text. Identity goes only in the identity attributes; the rest is in the
// evidence report and in the Kubernetes Events.
//
// The excluded-writes predicate is applied at the
// emit sites. A write is recorded when it changed something: a ConfigMap
// created, a binding deleted, or subjects removed from a binding. RBAC writes
// are in scope under the named exception to condition 1. A planned write
// found already in effect, and a reconcile that writes nothing, are counted
// under auditing.MetricExcluded and not recorded.

// Closed-set record bodies.
const (
	bodySnapshotRecorded = "snapshot recorded"
	bodySnapshotFailed   = "snapshot failed"
	bodyEvidenceRecorded = "evidence report recorded"
	bodyEvidenceFailed   = "evidence report failed"
	bodyGrantRevoked     = "grant revoked"
	bodyRevokeFailed     = "grant revocation failed"
	bodyRevokeDenied     = "denied: role not rebindable"
	bodyRevokeUnknown    = "grant revocation: outcome unknown"
	bodyGrantHeld        = "role still held after the grant was revoked"
)

// Verbs this controller sends to the apiserver.
const (
	verbCreate = "create"
	verbUpdate = "update"
	verbDelete = "delete"
)

// sentMethod is the HTTP method client-go sent for verb, or "" for a write
// that was never sent: a denied record is a write the controller declined
// (a kept ConfigMap, a role it may not bind), so it carries no method. A
// success or a failure is the answer to a call made to the apiserver.
func sentMethod(verb, outcome string) string {
	if outcome == audit.OutcomeDenied {
		return ""
	}
	return methodOf(verb)
}

// methodOf is the HTTP method client-go sends for verb.
func methodOf(verb string) string {
	switch verb {
	case verbCreate:
		return http.MethodPost
	case verbUpdate:
		return http.MethodPut
	case verbDelete:
		return http.MethodDelete
	}
	return ""
}

// writeOutcome maps a write's error to the record's outcome and status code. The
// status code is the apiserver's, when it answered with an error; a success is
// recorded without one, because the client does not surface it.
func writeOutcome(err error) (string, int) {
	if err == nil {
		return audit.OutcomeSuccess, 0
	}
	return audit.OutcomeFailure, auditing.StatusCode(err)
}

// preview reads the namespace's preview label, only when there is a trail to
// write it to.
//
// Memoized per namespace for the life of the external, which is one
// reconcile: a pass that writes many records in one namespace reads its
// Namespace once. A failed read (PreviewUnknown) is not memoized.
func (e *external) preview(ctx context.Context, namespace string) audit.Preview {
	if e.audit == nil {
		return audit.PreviewUnknown
	}
	if p, ok := e.previews[namespace]; ok {
		return p
	}
	p := auditing.Preview(ctx, e.nsReader, namespace)
	if p != audit.PreviewUnknown {
		if e.previews == nil {
			e.previews = map[string]audit.Preview{}
		}
		e.previews[namespace] = p
	}
	return p
}

// decisionCauseOf is the cause_ref of a revocation that a person decided through an AccessReviewDecision: that
// object, at the generation it was read. A reader joins it over its uid to the signed request row of the write that
// created it, which names the person who decided. AccessReviewDecision is cluster-scoped: no namespace.
func decisionCauseOf(d *campaignv1alpha1.AccessReviewDecision) audit.CauseRef {
	return audit.CauseRef{
		Group:      campaignv1alpha1.Group,
		Version:    campaignv1alpha1.Version,
		Resource:   "accessreviewdecisions",
		Name:       d.Name,
		UID:        string(d.UID),
		Generation: d.Generation,
	}
}

// contentSHA256 is the content hash (audit v0.6.0,
// krateo.audit.object_ref.content_sha256) of the ConfigMap as this controller
// sends it, computed by the library's canonicaliser (form c1: its data and
// binaryData, plus authorization annotations) BEFORE the create, from the
// object written, never read back. "" when the object has no canonical form.
// A ConfigMap is never a credential target; the library would refuse a Secret.
func contentSHA256(cm *corev1.ConfigMap) string {
	sum, err := audit.ContentSHA256("", "configmaps", "", cm)
	if err != nil {
		return ""
	}
	return sum
}

// noStatusIfDenied: a denied record is the controller's own refusal, so no
// authority answered and it carries no status code (audit v0.6.0: "never on a
// denied record").
func noStatusIfDenied(outcome string, status int) int {
	if outcome == audit.OutcomeDenied {
		return 0
	}
	return status
}

// emitConfigMap records a write of the snapshot or evidence ConfigMap, with
// the content hash of what was sent (sum, from contentSHA256).
func (e *external) emitConfigMap(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, cm *corev1.ConfigMap, role, outcome string, status int, sum string) {
	step := campaignv1alpha1.AuditStepCreated
	if outcome != "" && outcome != audit.OutcomeSuccess {
		step = campaignv1alpha1.AuditStepFailed
	}
	e.record(ctx, cr, e.configMapNote(ctx, cr, cm, role, sum, e.step(cr, step, verbCreate, outcome, status)))
}

// emitKept records the kept-deletion arm: the campaign CR is deleted and cm
// is deliberately kept. One record per kept ConfigMap, in the shape of audit
// v0.5.0's kept deletion (docs/schema.md, "Kept deletions"): verb delete,
// outcome denied, denial_reason kept_resource_policy; no request was sent, so
// no HTTP method and no status code; no Message, because the reason is the
// key, not the body. object_ref is the kept ConfigMap, cause_ref the campaign.
func (e *external) emitKept(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, cm *corev1.ConfigMap, role string) {
	e.record(ctx, cr, e.configMapNote(ctx, cr, cm, role, "", e.step(cr, campaignv1alpha1.AuditStepKept, verbDelete, audit.OutcomeDenied, 0)))
}

// bindingRef names the binding a revocation record is about.
type bindingRef struct {
	kind, namespace, name string
	uid, resourceVersion  string
}

func refOf(b *bindingRevocation, resourceVersion string) bindingRef {
	return bindingRef{kind: b.kind, namespace: b.namespace, name: b.name,
		uid: string(b.obj.GetUID()), resourceVersion: resourceVersion}
}

// emitRevoke records one revoked grant: the binding written (or left alone,
// for a denied revocation) and its subject as the affected user.
func (e *external) emitRevoke(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, b bindingRef, g report.GrantRecord, verb, outcome string, status int) {
	e.record(ctx, cr, e.grantNote(ctx, b, g, e.decisionInEffect(g), e.step(cr, revokeStep(verb, outcome, status), verb, outcome, status)))
}

// heldNote is the record of a grant that the second look found still granted. It names the binding the revocation acted on;
// the one that grants the role now is in the report.
func (e *external) heldNote(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, g report.EvidenceGrant, outcome string) note {
	return e.grantNote(ctx, e.bindingOf(ctx, g.GrantRecord), g.GrantRecord, e.decisionOf(g),
		e.step(cr, campaignv1alpha1.AuditStepHeld, verbDelete, outcome, 0))
}

// revokeStep names what became of a revocation. An update the apiserver forbids is not tried again; any other failure is.
func revokeStep(verb, outcome string, status int) string {
	switch {
	case outcome == audit.OutcomeDenied:
		return campaignv1alpha1.AuditStepDenied
	case outcome == audit.OutcomeFailure && verb == verbUpdate && status == http.StatusForbidden:
		return campaignv1alpha1.AuditStepRefused
	case outcome == audit.OutcomeFailure:
		return campaignv1alpha1.AuditStepFailed
	}
	return campaignv1alpha1.AuditStepRevoked
}

// affectedUser is the Kubernetes username of a grant's subject: a User's
// name, or a ServiceAccount's system:serviceaccount:<ns>:<name>. A Group is
// not a user, so a group grant names none (the binding still identifies it,
// and the evidence report records the group).
func affectedUser(g report.GrantRecord) string {
	switch g.SubjectKind {
	case rbacv1.UserKind:
		return g.SubjectName
	case rbacv1.ServiceAccountKind:
		return "system:serviceaccount:" + g.SubjectNamespace + ":" + g.SubjectName
	}
	return ""
}

// rememberBinding keeps the binding a grant was removed from, for the decision record the close writes.
func (e *external) rememberBinding(grantID string, b bindingRef) {
	if e.actedBindings == nil {
		e.actedBindings = map[string]bindingRef{}
	}
	e.actedBindings[grantID] = b
}

// bindingOf is the binding a decision record names as its object: the one a revocation removed the grant from, else the
// binding as it stands now. A binding that is gone and was not removed by this controller has no uid to name; the record
// then carries its kind, namespace and name only.
func (e *external) bindingOf(ctx context.Context, g report.GrantRecord) bindingRef {
	if b, ok := e.actedBindings[g.ID]; ok {
		return b
	}
	ref := bindingRef{kind: g.BindingKind, namespace: g.Namespace, name: g.Name}
	if _, obj, err := e.getBindingSubjects(ctx, g); err == nil && obj != nil {
		ref.uid = string(obj.GetUID())
		ref.resourceVersion = obj.GetResourceVersion()
	}
	return ref
}

// decidedBy says who decided a grant, from the closed set of the audit schema (krateo.audit.review.decided_by):
//
//   - person: an AccessReviewDecision object, attested at admission (the reviewer is the authenticated requester);
//     the actor of the record is that person and the cause is that object.
//   - person_unattested: the decision was written into spec.decisions of the campaign; the actor is the controller
//     and the cause is the campaign. The name written there is the client's word and goes nowhere in the record.
//   - deadline: nobody decided and the deadline did (onExpiry), the actor is the controller, the cause the campaign.
func (e *external) decidedBy(g report.EvidenceGrant) (by, person string) {
	if _, ok := e.decisionCauses[g.ID]; ok && g.ReviewedBy != "" && g.ReviewedBy != campaignv1alpha1.SystemReviewer {
		return decidedByPerson, g.ReviewedBy
	}
	if g.Decision == "" || g.ReviewedBy == campaignv1alpha1.SystemReviewer {
		return decidedByDeadline, ""
	}
	return decidedByPersonUnattested, ""
}

// emitDecisions writes one campaign.decide record per grant of the report, the decision in effect when the campaign
// closed: keep or revoke, by whom, about which subject of which binding. A grant nobody decided at a deadline with
// onExpiry=Keep is recorded as a decision of the deadline to keep it.
func (e *external) emitDecisions(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, ev *report.Evidence, outcome string) {
	for _, g := range ev.Grants {
		// The schema requires a verb; the library's own tests use update (a decision sends no request).
		e.record(ctx, cr, e.grantNote(ctx, e.bindingOf(ctx, g.GrantRecord), g.GrantRecord, e.decisionOf(g),
			e.step(cr, campaignv1alpha1.AuditStepDecided, verbUpdate, outcome, 0)))
	}
}

// decisionOf is the decision in effect on a grant of the report.
func (e *external) decisionOf(g report.EvidenceGrant) campaignv1alpha1.AuditDecision {
	d := campaignv1alpha1.AuditDecision{Value: "keep"}
	if g.Decision == campaignv1alpha1.DecisionRevoke {
		d.Value = "revoke"
	}
	d.By, d.Person = e.decidedBy(g)
	if d.By == decidedByPerson {
		c := e.decisionCauses[g.ID]
		d.Name, d.UID, d.Generation = c.Name, c.UID, c.Generation
	}
	return d
}

// decisionInEffect is the decision a revocation is made on.
func (e *external) decisionInEffect(g report.GrantRecord) campaignv1alpha1.AuditDecision {
	d := e.decisions[g.ID]
	return e.decisionOf(report.EvidenceGrant{GrantRecord: g, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: reviewedByOf(d)})
}

// reviewedByOf is who wrote a decision; the deadline when there is none.
func reviewedByOf(d campaignv1alpha1.ReviewDecision) string {
	if d.ReviewedBy != "" {
		return d.ReviewedBy
	}
	return campaignv1alpha1.SystemReviewer
}
