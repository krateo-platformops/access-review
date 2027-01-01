package campaign

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/plumbing/ptr"
	commonv1 "github.com/krateo-platformops/provider-runtime/apis/common/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Whether a revocation lasts.
//
// A binding can be kept by something that makes it again when it is deleted: a policy, a release, another controller. So
// that the binding was deleted does not say that the access is gone. Before the report is written the cluster is looked at
// a second time, some minutes after the last deletion, and what is compared is the access (who, which role, where), not
// the binding's name. What is still there is recorded as StillGranted, what cannot be read as NotConfirmed.
//
// A grant that comes back while the review runs is revoked once more, and then left. After the campaign is closed nothing
// is deleted and the report is not changed: a later look only says in the status that a grant is held again.

const (
	// confirmLimit is how long a review waits for bindings that cannot be read, before it is closed with NotConfirmed.
	confirmLimit = time.Hour

	// laterLookEvery is the time between two looks at the grants of a closed campaign.
	laterLookEvery = time.Hour

	// maxNamespaceLists: for more namespaces than this, the bindings of all are listed at once.
	maxNamespaceLists = 20

	managedByLabel = "app.kubernetes.io/managed-by"
)

// lasting holds the settings. The zero value looks a second time at once, and never after the close.
type lasting struct {
	// confirmAfter is the time from the last revocation to the second look.
	confirmAfter time.Duration
	// laterPeriod is how long after its close a campaign is looked at.
	laterPeriod time.Duration
	// detailKeys are the labels and annotations that say what in the managing tool made a binding.
	detailKeys []string
}

// managedBy reads from a binding what keeps it: its controlling owner, else the managed-by label.
func (l lasting) managedBy(obj client.Object) *report.ManagedBy {
	if o := metav1.GetControllerOf(obj); o != nil {
		return report.NewManagedBy(o.Kind, o.Name)
	}
	detail := ""
	for _, k := range l.detailKeys {
		if detail = obj.GetLabels()[k]; detail == "" {
			detail = obj.GetAnnotations()[k]
		}
		if detail != "" {
			break
		}
	}
	return report.NewManagedBy(obj.GetLabels()[managedByLabel], detail)
}

// A holder is a binding that grants a role to a subject.
type holder struct {
	kind, namespace, name string
	created               time.Time
	managedBy             *report.ManagedBy
}

func (h holder) is(g report.GrantRecord) bool {
	return h.kind == g.BindingKind && h.namespace == g.Namespace && h.name == g.Name
}

func (h holder) String() string {
	if h.namespace == "" {
		return h.kind + " " + h.name
	}
	return h.kind + " " + h.namespace + "/" + h.name
}

// access is what is compared: a subject that has a role in a namespace, or cluster-wide when namespace is empty.
type access struct {
	namespace, roleKind, roleName, subjectKind, subject string
}

func accessOf(namespace, roleKind, roleName string, s rbacv1.Subject) access {
	a := access{namespace: namespace, roleKind: roleKind, roleName: roleName, subjectKind: s.Kind, subject: s.Name}
	if s.Kind == rbacv1.ServiceAccountKind {
		// The same account can be named as a user.
		a.subjectKind, a.subject = rbacv1.UserKind, "system:serviceaccount:"+s.Namespace+":"+s.Name
	}
	return a
}

// A look is what the cluster said about a set of grants.
type look struct {
	at time.Time
	// held: a binding that grants it, by grant id.
	held map[string]holder
	// free: grants that no binding grants.
	free map[string]bool
	// unread says why the others are in neither; nil when there are none.
	unread error
}

// lookAt reads, never from the cache, whether each grant's subject has its role in its place, through any binding.
//
// A grant of a RoleBinding is held through a RoleBinding of that namespace, or, when its role is a ClusterRole, through a
// ClusterRoleBinding, which grants it everywhere. A grant of a ClusterRoleBinding is held through a ClusterRoleBinding.
func (e *external) lookAt(ctx context.Context, grants []report.GrantRecord) look {
	var reader client.Reader = e.kube
	if e.nsReader != nil {
		reader = e.nsReader
	}
	out := look{at: e.now(), held: map[string]holder{}, free: map[string]bool{}}
	holders := map[access][]holder{}
	add := func(h holder, ref rbacv1.RoleRef, subjects []rbacv1.Subject) {
		for _, s := range subjects {
			a := accessOf(h.namespace, ref.Kind, ref.Name, s)
			holders[a] = append(holders[a], h)
		}
	}

	namespaces, clusterWide := map[string]bool{}, false
	for _, g := range grants {
		if g.BindingKind == kindRoleBinding {
			namespaces[g.Namespace] = true
		}
		clusterWide = clusterWide || g.RoleRef.Kind == "ClusterRole"
	}
	lists := make([]string, 0, len(namespaces))
	for ns := range namespaces {
		lists = append(lists, ns)
	}
	sort.Strings(lists)
	together := len(lists) > maxNamespaceLists
	if together {
		lists = []string{metav1.NamespaceAll}
	}
	failed := map[string]error{}
	for _, ns := range lists {
		l := &rbacv1.RoleBindingList{}
		if err := reader.List(ctx, l, client.InNamespace(ns)); err != nil {
			failed[ns] = fmt.Errorf("cannot list rolebindings: %w", err)
			continue
		}
		for i := range l.Items {
			b := &l.Items[i]
			add(holder{kindRoleBinding, b.Namespace, b.Name, b.CreationTimestamp.Time, e.lasting.managedBy(b)}, b.RoleRef, b.Subjects)
		}
	}
	var clusterFailed error
	if clusterWide {
		l := &rbacv1.ClusterRoleBindingList{}
		if err := reader.List(ctx, l); err != nil {
			clusterFailed = fmt.Errorf("cannot list clusterrolebindings: %w", err)
		}
		for i := range l.Items {
			b := &l.Items[i]
			add(holder{kindClusterRoleBinding, "", b.Name, b.CreationTimestamp.Time, e.lasting.managedBy(b)}, b.RoleRef, b.Subjects)
		}
	}

	why := map[string]error{}
	for _, g := range grants {
		s := rbacv1.Subject{Kind: g.SubjectKind, Namespace: g.SubjectNamespace, Name: g.SubjectName}
		found := append([]holder{}, holders[accessOf(g.Namespace, g.RoleRef.Kind, g.RoleRef.Name, s)]...)
		var errs []error
		if g.BindingKind == kindRoleBinding {
			ns := g.Namespace
			if together {
				ns = metav1.NamespaceAll
			}
			errs = append(errs, failed[ns])
		}
		if g.RoleRef.Kind == "ClusterRole" {
			errs = append(errs, clusterFailed)
			if g.Namespace != "" {
				found = append(found, holders[accessOf("", g.RoleRef.Kind, g.RoleRef.Name, s)]...)
			}
		}
		if len(found) > 0 {
			// The binding that was reviewed first, then by name: the same answer every time.
			sort.Slice(found, func(i, j int) bool {
				if a, b := found[i].is(g), found[j].is(g); a != b {
					return a
				}
				return found[i].String() < found[j].String()
			})
			out.held[g.ID] = found[0]
			continue
		}
		if err := errors.Join(errs...); err != nil {
			why[err.Error()] = err
			continue
		}
		out.free[g.ID] = true
	}
	texts := make([]string, 0, len(why))
	for t := range why {
		texts = append(texts, t)
	}
	sort.Strings(texts)
	for _, t := range texts {
		out.unread = errors.Join(out.unread, why[t])
	}
	return out
}

// toConfirm lists the grants to revoke, without those that are left to a person.
func toConfirm(cr *campaignv1alpha1.AccessReviewCampaign, grants []report.GrantRecord, decisions map[string]campaignv1alpha1.ReviewDecision, expired bool, plan *revocationPlan) []report.GrantRecord {
	manual := plan.manualReasons()
	var out []report.GrantRecord
	for _, g := range grants {
		if _, ok := manual[g.ID]; !ok && wantRevoke(cr, decisions, g, expired) {
			out = append(out, g)
		}
	}
	return out
}

// waitsForLook says that a complete review waits for its second look, and puts the time in the status.
func (e *external) waitsForLook(cr *campaignv1alpha1.AccessReviewCampaign, revoked []report.GrantRecord) bool {
	if len(revoked) == 0 {
		cr.Status.Confirmation = nil
		return false
	}
	if cr.Status.LastRevocationAt == nil {
		// All found in effect, or an earlier run ended before it could write the time down.
		cr.Status.LastRevocationAt = ptr.To(metav1.NewTime(e.now()))
	}
	if cr.Status.Confirmation == nil {
		cr.Status.Confirmation = &campaignv1alpha1.Confirmation{}
	}
	after := cr.Status.LastRevocationAt.Add(e.lasting.confirmAfter)
	cr.Status.Confirmation.CheckAfter = ptr.To(metav1.NewTime(after))
	return e.now().Before(after)
}

func waitMessage(cr *campaignv1alpha1.AccessReviewCampaign) string {
	return "review complete: the revoked grants are looked at again at " + cr.Status.Confirmation.CheckAfter.UTC().Format(time.RFC3339) +
		", then the evidence report is written"
}

// confirm makes the second look. An error: some bindings cannot be read, so the report is not written yet.
func (e *external) confirm(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, revoked []report.GrantRecord) (*look, error) {
	if len(revoked) == 0 {
		return nil, nil
	}
	l := e.lookAt(ctx, revoked)
	c := cr.Status.Confirmation
	if l.unread == nil {
		c.FailingSince, c.Message = nil, ""
		return &l, nil
	}
	if c.FailingSince == nil {
		c.FailingSince = ptr.To(metav1.NewTime(l.at))
	}
	c.Message = firstLine(l.unread)
	if l.at.Sub(c.FailingSince.Time) < confirmLimit {
		err := fmt.Errorf("cannot read whether the revoked grants are gone: %w", l.unread)
		cr.SetConditions(commonv1.Unavailable().WithMessage(fmt.Sprintf("review complete: %s. The evidence report waits for it until %s",
			firstLine(err), c.FailingSince.Add(confirmLimit).UTC().Format(time.RFC3339)) + manualSuffix(len(cr.Status.ManualActions))))
		return nil, err
	}
	return &l, nil
}

// firstLine is the start of an error's text, for a status or a report.
func firstLine(err error) string {
	s, _, _ := strings.Cut(err.Error(), "\n")
	if r := []rune(s); len(r) > 256 {
		s = string(r[:255]) + "…"
	}
	return s
}

// judge puts what the second look found into the report. Only a grant that was seen to be gone stays revoked.
func judge(ev *report.Evidence, l *look) {
	if l != nil {
		ev.RevocationCheck = &report.RevocationCheck{CheckedAt: l.at.UTC().Format(time.RFC3339), Note: report.RevocationNote}
		if l.unread != nil {
			ev.RevocationCheck.Unread = firstLine(l.unread)
		}
	}
	for i := range ev.Grants {
		g := &ev.Grants[i]
		count := &ev.Summary.Revoked
		switch g.Outcome {
		case report.OutcomeRevoked:
		case report.OutcomeExpiredRevoked:
			count = &ev.Summary.ExpiredRevoked
		default:
			continue
		}
		if l != nil && l.free[g.ID] {
			continue
		}
		*count--
		if l != nil {
			if h, ok := l.held[g.ID]; ok {
				g.Outcome = report.OutcomeStillGranted
				ev.Summary.StillGranted++
				if !h.is(g.GrantRecord) {
					g.GrantedBy = &report.Binding{Kind: h.kind, Namespace: h.namespace, Name: h.name, ManagedBy: h.managedBy}
				}
				continue
			}
		}
		g.Outcome = report.OutcomeNotConfirmed
		ev.Summary.NotConfirmed++
	}
}

func keptBy(m *report.ManagedBy) string {
	if m == nil || (m.By == "" && m.Detail == "") {
		return ""
	}
	return ", managed by " + strings.TrimSpace(m.By+" "+m.Detail)
}

// lookLater looks at the revoked grants of a closed campaign and says in the status which are held again. It only reads.
func (e *external) lookLater(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, ev *report.Evidence, closed time.Time) {
	now := e.now()
	last := closed
	if s := cr.Status.LaterLook; s != nil && s.TriedAt != nil {
		last = s.TriedAt.Time
	}
	if now.Sub(closed) >= e.lasting.laterPeriod || now.Sub(last) < laterLookEvery {
		return
	}
	var grants []report.GrantRecord
	outcomes := map[string]string{}
	for _, g := range ev.Grants {
		switch g.Outcome {
		case report.OutcomeRevoked, report.OutcomeExpiredRevoked, report.OutcomeNotConfirmed:
			outcomes[g.ID] = g.Outcome
			grants = append(grants, g.GrantRecord)
		}
	}
	if len(grants) == 0 {
		return
	}
	// unseen is the last time a grant was not there, as far as it is known: the check in the report saw it gone. Without
	// such a check, a binding newer than the snapshot is one that came back.
	unseen := func(g report.GrantRecord) time.Time {
		at := ev.SnapshotAt
		if ev.RevocationCheck != nil && outcomes[g.ID] != report.OutcomeNotConfirmed {
			at = ev.RevocationCheck.CheckedAt
		}
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			return t
		}
		return closed
	}
	before := map[string]campaignv1alpha1.HeldGrant{}
	next := &campaignv1alpha1.LaterLook{TriedAt: ptr.To(metav1.NewTime(now))}
	if s := cr.Status.LaterLook; s != nil {
		next.At = s.At
		for _, h := range s.HeldAgain {
			before[h.GrantID] = h
		}
	}
	l := e.lookAt(ctx, grants)
	if l.unread == nil {
		next.At = ptr.To(metav1.NewTime(now))
	} else {
		next.Message = firstLine(l.unread)
		e.log.Info("The revoked grants of a closed campaign cannot all be read", "error", l.unread.Error())
	}
	for _, g := range grants {
		old, known := before[g.ID]
		h, held := l.held[g.ID]
		switch {
		case held:
			n := campaignv1alpha1.HeldGrant{GrantID: g.ID, Since: old.Since, BindingKind: h.kind, Namespace: h.namespace, Name: h.name}
			if m := h.managedBy; m != nil && (m.By != "" || m.Detail != "") {
				n.ManagedBy = &campaignv1alpha1.ManagedBy{By: m.By, Detail: m.Detail}
			}
			if !known {
				n.Since = metav1.NewTime(now)
				if h.created.After(unseen(g)) {
					n.Since = metav1.NewTime(h.created)
				}
				e.rec.Event(cr, plumbingevent.Normal(reasonHeldAgain, actionLookAgain,
					fmt.Sprintf("grant %s (%s %q, role %s) is held again since %s through %s%s", g.ID, g.SubjectKind, g.SubjectName, g.RoleRef.Name,
						n.Since.UTC().Format(time.RFC3339), h, keptBy(h.managedBy))))
			}
			next.HeldAgain = append(next.HeldAgain, n)
		case known && !l.free[g.ID]:
			next.HeldAgain = append(next.HeldAgain, old) // not read: as it was
		}
	}
	cr.Status.LaterLook = next
}
