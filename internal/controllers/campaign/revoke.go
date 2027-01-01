package campaign

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/auditing"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/ptr"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Why revocations are planned per binding, and why some are left to a human.
//
// Revoking a grant removes its subject from the binding. When no subject is
// left the binding is deleted, and a Delete is not subject to RBAC escalation
// prevention. When other subjects remain the binding is updated, and the
// apiserver allows an update of a (Cluster)RoleBinding only to an identity
// that may `bind` the referenced role, or that already holds every
// permission in it. The controller is granted `bind` only on a listed set of
// roles (chart values rbac.rebindableClusterRoles / rbac.rebindableRoles,
// never all roles). For a binding that references any other role, the
// revocation is not attempted: it is recorded as a manual action and the
// campaign goes on.
//
// Planning per binding (rather than per grant) also means a binding whose
// in-scope subjects are all revoked is deleted outright, whatever its role,
// instead of being updated subject by subject.

type revokeOp int

const (
	// opDelete: every subject of the binding is revoked, delete it.
	opDelete revokeOp = iota
	// opUpdate: other subjects remain and the controller may bind the role.
	opUpdate
	// opManual: other subjects remain and the controller may not bind the role.
	opManual
	// opLeft: every grant was revoked twice and is there again. Something
	// keeps it, so it is not revoked a third time; the report says so.
	opLeft
)

// rebindPolicy is the set of roles the controller holds RBAC `bind` on.
type rebindPolicy struct {
	clusterRoles map[string]bool
	roles        map[string]bool // "<namespace>/<name>"
}

// newRebindPolicy validates the configured role lists. A wildcard or an
// empty name is refused: `bind` must stay scoped to named roles.
func newRebindPolicy(clusterRoles, roles []string) (rebindPolicy, error) {
	p := rebindPolicy{clusterRoles: map[string]bool{}, roles: map[string]bool{}}
	for _, n := range clusterRoles {
		if err := validRoleName(n); err != nil {
			return rebindPolicy{}, fmt.Errorf("rebindable ClusterRole %q: %w", n, err)
		}
		p.clusterRoles[n] = true
	}
	for _, r := range roles {
		ns, n, ok := strings.Cut(r, "/")
		if !ok || strings.Contains(n, "/") {
			return rebindPolicy{}, fmt.Errorf("rebindable Role %q: want <namespace>/<name>", r)
		}
		if err := validRoleName(ns); err != nil {
			return rebindPolicy{}, fmt.Errorf("rebindable Role %q: namespace: %w", r, err)
		}
		if err := validRoleName(n); err != nil {
			return rebindPolicy{}, fmt.Errorf("rebindable Role %q: name: %w", r, err)
		}
		p.roles[r] = true
	}
	return p, nil
}

func validRoleName(n string) error {
	if strings.TrimSpace(n) == "" {
		return errors.New("empty name")
	}
	if strings.Contains(n, "*") {
		return errors.New("wildcards are not allowed, bind must be scoped to named roles")
	}
	return nil
}

// allows reports whether the controller may bind the role referenced by a
// binding in bindingNamespace (empty for a ClusterRoleBinding).
func (p rebindPolicy) allows(bindingNamespace string, ref rbacv1.RoleRef) bool {
	switch ref.Kind {
	case "ClusterRole":
		return p.clusterRoles[ref.Name]
	case "Role":
		return p.roles[bindingNamespace+"/"+ref.Name]
	}
	return false
}

// A bindingRevocation is what one binding needs for the revocations decided
// on its subjects.
type bindingRevocation struct {
	kind, namespace, name string
	obj                   client.Object
	roleRef               rbacv1.RoleRef
	// grants: the revoked grants whose subject is still in the binding.
	grants []report.GrantRecord
	// remaining: the subjects the binding keeps.
	remaining []rbacv1.Subject
	op        revokeOp
	// reason: why the revocation needs a human (opManual only).
	reason string
	// refusedByAPIServer: the manual action comes from an update the
	// apiserver refused, not from the controller's own rebind policy.
	refusedByAPIServer bool
}

func (b *bindingRevocation) ref() string {
	if b.namespace == "" {
		return b.kind + " " + b.name
	}
	return b.kind + " " + b.namespace + "/" + b.name
}

// A revocationPlan lists, per binding, the revocations still to apply.
type revocationPlan struct {
	bindings []*bindingRevocation
	// errs: bindings that could not be read; the others are still planned.
	errs []error
	// unread: ids of revoked grants in a binding that could not be read, not applied by this controller: whether the
	// subject still has the access is not known.
	unread []string
	// alreadyApplied counts the revoked grants found already in effect (the
	// binding or the subject gone): nothing to write, so nothing to record.
	alreadyApplied int
}

// pending counts the revocations the controller will apply.
func (p *revocationPlan) pending() int {
	n := 0
	for _, b := range p.bindings {
		if b.op != opManual && b.op != opLeft {
			n += len(b.grants)
		}
	}
	return n
}

// inEffect reports whether the revocation of a grant the plan was made for is in effect: its subject was found no
// longer in the binding. A grant still to apply, left to a person, back after two revocations or unread is not.
func (p *revocationPlan) inEffect(id string) bool {
	for _, b := range p.bindings {
		for _, g := range b.grants {
			if g.ID == id {
				return false
			}
		}
	}
	return !contains(p.unread, id)
}

// manualReasons maps the grant id of each revocation left to a human to its reason.
func (p *revocationPlan) manualReasons() map[string]string {
	out := map[string]string{}
	if p == nil {
		return out
	}
	for _, b := range p.bindings {
		if b.op != opManual {
			continue
		}
		for _, g := range b.grants {
			out[g.ID] = b.reason
		}
	}
	return out
}

// deniedByPolicy maps the grant id of each revocation the controller declined
// itself (the role is not rebindable) to its binding.
func (p *revocationPlan) deniedByPolicy() map[string]bindingRef {
	out := map[string]bindingRef{}
	if p == nil {
		return out
	}
	for _, b := range p.bindings {
		if b.op != opManual || b.refusedByAPIServer {
			continue
		}
		for _, g := range b.grants {
			out[g.ID] = refOf(b, b.obj.GetResourceVersion())
		}
	}
	return out
}

// manualActions lists the revocations left to a human, sorted by grant id.
func (p *revocationPlan) manualActions() []campaignv1alpha1.ManualAction {
	out := []campaignv1alpha1.ManualAction{}
	for _, b := range p.bindings {
		if b.op != opManual {
			continue
		}
		for _, g := range b.grants {
			out = append(out, manualAction(g, b.roleRef.Kind, b.roleRef.Name, b.reason))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	if len(out) == 0 {
		return nil
	}
	return out
}

func manualAction(g report.GrantRecord, roleKind, roleName, reason string) campaignv1alpha1.ManualAction {
	return campaignv1alpha1.ManualAction{
		GrantID:          g.ID,
		BindingKind:      g.BindingKind,
		Namespace:        g.Namespace,
		Name:             g.Name,
		RoleKind:         roleKind,
		RoleName:         roleName,
		SubjectKind:      g.SubjectKind,
		SubjectName:      g.SubjectName,
		SubjectNamespace: g.SubjectNamespace,
		Reason:           reason,
	}
}

func sameSubject(s rbacv1.Subject, g report.GrantRecord) bool {
	return s.Kind == g.SubjectKind && s.Name == g.SubjectName && s.Namespace == g.SubjectNamespace
}

// planRevocations reads every binding holding a grant to revoke and decides,
// per binding, whether to delete it, update it or leave it to a human. A
// binding that cannot be read is recorded in errs and the others are still
// planned. Grants already gone (binding deleted, subject removed) are skipped.
func (e *external) planRevocations(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, grants []report.GrantRecord, decisions map[string]campaignv1alpha1.ReviewDecision, expired bool) *revocationPlan {
	byBinding := map[string][]report.GrantRecord{}
	keys := []string{}
	for _, g := range grants {
		if !wantRevoke(cr, decisions, g, expired) {
			continue
		}
		k := g.BindingKind + "|" + g.Namespace + "|" + g.Name
		if _, ok := byBinding[k]; !ok {
			keys = append(keys, k)
		}
		byBinding[k] = append(byBinding[k], g)
	}
	sort.Strings(keys)

	plan := &revocationPlan{}
	for _, k := range keys {
		gs := byBinding[k]
		subjects, obj, err := e.getBindingSubjects(ctx, gs[0])
		if err != nil {
			plan.errs = append(plan.errs, err)
			for _, g := range gs {
				if !contains(cr.Status.AppliedRevocations, g.ID) {
					plan.unread = append(plan.unread, g.ID)
				}
			}
			continue
		}
		if obj == nil {
			plan.alreadyApplied += notAppliedByUs(cr, gs)
			continue // binding already gone
		}

		b := &bindingRevocation{kind: gs[0].BindingKind, namespace: gs[0].Namespace, name: gs[0].Name, obj: obj}
		switch o := obj.(type) {
		case *rbacv1.RoleBinding:
			b.roleRef = o.RoleRef
		case *rbacv1.ClusterRoleBinding:
			b.roleRef = o.RoleRef
		}

		seen := map[string]bool{}
		for _, s := range subjects {
			revoked := false
			for _, g := range gs {
				if sameSubject(s, g) {
					revoked = true
					if !seen[g.ID] {
						seen[g.ID] = true
						b.grants = append(b.grants, g)
					}
					break
				}
			}
			if !revoked {
				b.remaining = append(b.remaining, s)
			}
		}
		plan.alreadyApplied += notAppliedByUs(cr, without(gs, b.grants))
		if len(b.grants) == 0 {
			continue // subjects already removed
		}

		switch {
		case len(b.remaining) == 0:
			b.op = opDelete
		case e.rebind.allows(b.namespace, b.roleRef):
			b.op = opUpdate
		default:
			b.op = opManual
			b.reason = fmt.Sprintf(
				"%s keeps %d other subject(s), so revoking means updating it, and the apiserver allows that only to an identity that may bind %s %q. "+
					"The controller may not bind that role: it is not in its rebindable roles (chart values rbac.rebindableClusterRoles / rbac.rebindableRoles). "+
					"Remove the subject from the binding by hand, or add the role to the list.",
				b.ref(), len(b.remaining), b.roleRef.Kind, b.roleRef.Name)
		}
		// An update the apiserver already refused stays a manual action: it is
		// not attempted (and recorded) again on every poll.
		if b.op == opUpdate && anyIn(b.grants, cr.Status.RefusedRevocations) {
			b.op = opManual
			b.refusedByAPIServer = true
			b.reason = refusedReason(cr, b)
		}
		if b.op != opManual && allIn(b.grants, cr.Status.RepeatedRevocations) {
			b.op = opLeft
		}
		plan.bindings = append(plan.bindings, b)
	}
	return plan
}

// notAppliedByUs counts the grants of gs this controller did not revoke
// itself. Those it did were recorded when it applied them, and finding them
// gone on a later pass is not a write found already in effect.
func notAppliedByUs(cr *campaignv1alpha1.AccessReviewCampaign, gs []report.GrantRecord) int {
	n := 0
	for _, g := range gs {
		if !contains(cr.Status.AppliedRevocations, g.ID) {
			n++
		}
	}
	return n
}

// without returns the grants of gs not in drop.
func without(gs, drop []report.GrantRecord) []report.GrantRecord {
	var out []report.GrantRecord
	for _, g := range gs {
		found := false
		for _, d := range drop {
			if d.ID == g.ID {
				found = true
				break
			}
		}
		if !found {
			out = append(out, g)
		}
	}
	return out
}

func anyIn(gs []report.GrantRecord, ids []string) bool {
	for _, g := range gs {
		if contains(ids, g.ID) {
			return true
		}
	}
	return false
}

func allIn(gs []report.GrantRecord, ids []string) bool {
	for _, g := range gs {
		if !contains(ids, g.ID) {
			return false
		}
	}
	return true
}

// applied notes the grants of a binding that was changed. One that was revoked before had come back.
func (e *external) applied(cr *campaignv1alpha1.AccessReviewCampaign, gs []report.GrantRecord) {
	var again []report.GrantRecord
	for _, g := range gs {
		if contains(cr.Status.AppliedRevocations, g.ID) {
			again = append(again, g)
		}
	}
	cr.Status.RepeatedRevocations = addIDs(cr.Status.RepeatedRevocations, again)
	cr.Status.AppliedRevocations = addIDs(cr.Status.AppliedRevocations, gs)
	cr.Status.LastRevocationAt = ptr.To(metav1.NewTime(e.now()))
}

// refusedReason is the reason recorded when the apiserver refused the update,
// kept in status.manualActions; a generic one if status lost it.
func refusedReason(cr *campaignv1alpha1.AccessReviewCampaign, b *bindingRevocation) string {
	for _, ma := range cr.Status.ManualActions {
		for _, g := range b.grants {
			if ma.GrantID == g.ID && ma.Reason != "" {
				return ma.Reason
			}
		}
	}
	return fmt.Sprintf("the apiserver refused to update %s. Remove the subject from the binding by hand, or grant the controller bind on %s %q.",
		b.ref(), b.roleRef.Kind, b.roleRef.Name)
}

// addIDs appends the grants' ids to list, once each.
func addIDs(list []string, gs []report.GrantRecord) []string {
	for _, g := range gs {
		if !contains(list, g.ID) {
			list = append(list, g.ID)
		}
	}
	return list
}

// applyRevocations applies every planned delete and update. Each binding is
// attempted whatever happened to the others, and the errors are aggregated.
// An update the apiserver refuses (Forbidden) is turned into a manual action
// with the apiserver's reason: it will not succeed on retry, so it must not
// hold the campaign. Any other error is returned, and the caller does not
// close the campaign, so that the evidence never records as revoked a grant
// that is still live.
func (e *external) applyRevocations(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, plan *revocationPlan, decisions map[string]campaignv1alpha1.ReviewDecision) error {
	errs := append([]error{}, plan.errs...)
	for _, b := range plan.bindings {
		switch b.op {
		case opDelete:
			if err := e.deleteBinding(ctx, cr, b, decisions); err != nil {
				errs = append(errs, err)
			}
		case opUpdate:
			err := e.updateBinding(ctx, cr, b, decisions)
			if apierrors.IsForbidden(err) {
				b.op = opManual
				b.refusedByAPIServer = true
				// The apiserver's own words, first line only: the escalation-check message
				// goes on to list every rule of the role, which does not belong in status.
				text := err.Error()
				if s := apierrors.APIStatus(nil); errors.As(err, &s) {
					text = s.Status().Message
				}
				msg, _, _ := strings.Cut(text, "\n")
				b.reason = fmt.Sprintf("the apiserver refused to update %s: %s Remove the subject from the binding by hand, or grant the controller bind on %s %q.",
					b.ref(), strings.TrimSuffix(msg, ":"), b.roleRef.Kind, b.roleRef.Name)
				e.log.Info("Revocation refused by the apiserver, left as a manual action", "binding", b.ref(), "error", err.Error())
				cr.Status.RefusedRevocations = addIDs(cr.Status.RefusedRevocations, b.grants)
				continue
			}
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func reviewedBy(g report.GrantRecord, decisions map[string]campaignv1alpha1.ReviewDecision) string {
	if d, ok := decisions[g.ID]; ok && d.ReviewedBy != "" {
		return d.ReviewedBy
	}
	return campaignv1alpha1.SystemReviewer
}

// deleteBinding deletes a binding whose every subject is revoked.
//
// Audit: one record per revoked grant, verb delete. A binding already gone
// (NotFound) changed nothing: counted as excluded, not recorded.
func (e *external) deleteBinding(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, b *bindingRevocation, decisions map[string]campaignv1alpha1.ReviewDecision) error {
	ctx, sp := e.span(ctx, "revoke.binding")
	defer sp.End()

	ref := refOf(b, b.obj.GetResourceVersion())
	// Only the binding as it was read: by now another one may have its name, or it may have another subject. The apiserver
	// then answers with a conflict, and the next pass reads the binding again.
	uid, version := b.obj.GetUID(), b.obj.GetResourceVersion()
	err := e.kube.Delete(ctx, b.obj, client.Preconditions{UID: &uid, ResourceVersion: &version})
	if apierrors.IsNotFound(err) {
		for _, g := range b.grants {
			e.notChanged(ctx, cr, ref, g, verbDelete)
		}
		e.excluded.Add(ctx, auditActionRevoke, auditing.ReasonAlreadyApplied, len(b.grants))
		return nil
	}
	if err != nil {
		outcome, status := writeOutcome(err)
		for _, g := range b.grants {
			e.emitRevoke(ctx, cr, ref, g, verbDelete, outcome, status)
		}
		return fmt.Errorf("cannot delete %s: %w", b.ref(), err)
	}
	for _, g := range b.grants {
		by := reviewedBy(g, decisions)
		msg := fmt.Sprintf("deleted %s (grant %s to %s %q revoked, decision by %q)", b.ref(), g.ID, g.SubjectKind, g.SubjectName, by)
		e.log.Info("Revoked grant", "kind", g.BindingKind, "namespace", g.Namespace, "name", g.Name,
			"subject", g.SubjectKind+"/"+g.SubjectName)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant, msg))
		e.rememberBinding(g.ID, ref)
		e.emitRevoke(ctx, cr, ref, g, verbDelete, audit.OutcomeSuccess, 0)
	}
	e.applied(cr, b.grants)
	return nil
}

// updateBinding removes the revoked subjects from a binding that keeps others.
//
// Audit: one record per revoked grant, verb update, naming the
// resourceVersion that was read. A refused update (Forbidden included) is a
// failure record with the apiserver's status code.
func (e *external) updateBinding(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, b *bindingRevocation, decisions map[string]campaignv1alpha1.ReviewDecision) error {
	ctx, sp := e.span(ctx, "revoke.binding")
	defer sp.End()

	ref := refOf(b, b.obj.GetResourceVersion())
	switch o := b.obj.(type) {
	case *rbacv1.RoleBinding:
		o.Subjects = b.remaining
	case *rbacv1.ClusterRoleBinding:
		o.Subjects = b.remaining
	}
	if err := e.kube.Update(ctx, b.obj); err != nil {
		outcome, status := writeOutcome(err)
		for _, g := range b.grants {
			e.emitRevoke(ctx, cr, ref, g, verbUpdate, outcome, status)
		}
		return fmt.Errorf("cannot update %s: %w", b.ref(), err)
	}
	for _, g := range b.grants {
		by := reviewedBy(g, decisions)
		msg := fmt.Sprintf("removed %s %q from %s (grant %s revoked, decision by %q)", g.SubjectKind, g.SubjectName, b.ref(), g.ID, by)
		e.log.Info("Revoked grant subject", "kind", g.BindingKind, "namespace", g.Namespace, "name", g.Name,
			"subject", g.SubjectKind+"/"+g.SubjectName)
		e.rec.Event(cr, plumbingevent.Normal(reasonGrantRevoked, actionRevokeGrant, msg))
		e.rememberBinding(g.ID, ref)
		e.emitRevoke(ctx, cr, ref, g, verbUpdate, audit.OutcomeSuccess, 0)
	}
	e.applied(cr, b.grants)
	return nil
}
