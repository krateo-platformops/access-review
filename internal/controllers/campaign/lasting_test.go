package campaign

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// heard keeps the events.
type heard struct{ events []plumbingevent.Event }

func (h *heard) Event(_ runtime.Object, e plumbingevent.Event) { h.events = append(h.events, e) }
func (h *heard) count(r plumbingevent.Reason) int {
	n := 0
	for _, e := range h.events {
		if e.Reason == r {
			n++
		}
	}
	return n
}

// direct is the reader that is not the cache: it can fail, or see other bindings than the cache does.
type direct struct {
	client.Reader
	err   error
	extra []rbacv1.RoleBinding
	lists int
}

func (d *direct) List(ctx context.Context, l client.ObjectList, opts ...client.ListOption) error {
	switch x := l.(type) {
	case *rbacv1.RoleBindingList:
		d.lists++
		if d.err != nil {
			return d.err
		}
		if err := d.Reader.List(ctx, l, opts...); err != nil {
			return err
		}
		x.Items = append(x.Items, d.extra...)
		return nil
	case *rbacv1.ClusterRoleBindingList:
		if d.err != nil {
			return d.err
		}
	}
	return d.Reader.List(ctx, l, opts...)
}

// lastingFixture is a review over the bindings of newRevokeFixture with a clock, a direct reader and a tool that makes
// the bindings in `kept` again as soon as they are deleted.
type lastingFixture struct {
	t       *testing.T
	e       *external
	cr      *campaignv1alpha1.AccessReviewCampaign
	at      time.Time
	direct  *direct
	heard   *heard
	kept    map[string]bool
	deletes map[string]int
}

func newLasting(t *testing.T, kept ...string) *lastingFixture {
	t.Helper()
	f := &lastingFixture{t: t, at: time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC), heard: &heard{}, kept: map[string]bool{}, deletes: map[string]int{}}
	for _, k := range kept {
		f.kept[k] = true
	}
	f.e = newRevokeFixture(t, &interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.CreateOption) error {
			if o.GetCreationTimestamp().Time.IsZero() {
				o.SetCreationTimestamp(metav1.NewTime(f.at)) // as the apiserver does
			}
			return c.Create(ctx, o, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if err := c.Delete(ctx, o, opts...); err != nil {
				return err
			}
			f.deletes[o.GetName()]++
			if b, ok := o.(*rbacv1.RoleBinding); ok && f.kept[b.Name] {
				return c.Create(ctx, f.binding(b.Name, b.RoleRef.Name, b.Subjects...))
			}
			return nil
		},
	})
	f.direct = &direct{Reader: f.e.kube}
	f.e.nsReader, f.e.rec = f.direct, f.heard
	f.e.now = func() time.Time { return f.at }
	f.e.lasting = lasting{confirmAfter: 5 * time.Minute, laterPeriod: 30 * 24 * time.Hour, detailKeys: []string{"tool.example/policy"}}
	f.cr = newRevokeCampaign()
	f.pass()
	return f
}

func (f *lastingFixture) binding(name, role string, subjects ...rbacv1.Subject) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "tenant-a", CreationTimestamp: metav1.NewTime(f.at),
			Labels: map[string]string{managedByLabel: "tool", "tool.example/policy": "readers"}},
		Subjects: subjects, RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role},
	}
}

// pass is what the runtime does in one reconcile: observe, and update when that says so. Each pass has its own external.
func (f *lastingFixture) pass() error {
	f.t.Helper()
	e := *f.e
	o, err := e.Observe(context.Background(), f.cr)
	if err != nil {
		f.t.Fatalf("observe: %v", err)
	}
	if o.ResourceUpToDate {
		return nil
	}
	return e.Update(context.Background(), f.cr)
}

func (f *lastingFixture) passes(n int) {
	f.t.Helper()
	for range n {
		if err := f.pass(); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *lastingFixture) after(d time.Duration) { f.at = f.at.Add(d) }

// evidence is the report, nil while there is none.
func (f *lastingFixture) evidence() (*report.Evidence, string) {
	f.t.Helper()
	cm := &corev1.ConfigMap{}
	err := f.e.kube.Get(context.Background(), types.NamespacedName{Namespace: testStorageNS, Name: "rv-evidence"}, cm)
	if apierrors.IsNotFound(err) {
		return nil, ""
	}
	if err != nil {
		f.t.Fatal(err)
	}
	ev, err := report.UnmarshalEvidence([]byte(cm.Data[report.EvidenceKey]))
	if err != nil {
		f.t.Fatal(err)
	}
	return ev, cm.Data[report.EvidenceKey]
}

func (f *lastingFixture) grant(ev *report.Evidence, subject string) report.EvidenceGrant {
	f.t.Helper()
	for _, g := range ev.Grants {
		if g.SubjectName == subject {
			return g
		}
	}
	f.t.Fatalf("no grant of %s in the report", subject)
	return report.EvidenceGrant{}
}

func (f *lastingFixture) want(ev *report.Evidence, subject, outcome string) report.EvidenceGrant {
	f.t.Helper()
	g := f.grant(ev, subject)
	if g.Outcome != outcome {
		f.t.Errorf("%s: outcome %s, want %s", subject, g.Outcome, outcome)
	}
	return g
}

func (f *lastingFixture) noReport(when string) {
	f.t.Helper()
	if ev, _ := f.evidence(); ev != nil {
		f.t.Fatalf("%s: there is a report already: %+v", when, ev.Summary)
	}
}

func user(n string) rbacv1.Subject { return rbacv1.Subject{Kind: rbacv1.UserKind, Name: n} }

func TestReportWaitsForTheSecondLook(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "gina", "root")
	f.passes(1)
	f.noReport("just after the revocations")
	c := f.cr.Status.Confirmation
	if c == nil || !c.CheckAfter.Time.Equal(f.at.Add(5*time.Minute)) {
		t.Fatalf("the status does not say when the second look is: %+v", c)
	}
	if m := conditionMessage(f.cr); !strings.Contains(m, "2030-01-01T12:05:00Z") {
		t.Errorf("the condition does not say when: %q", m)
	}
	hook := pollUntilDue(f.e.now)
	if got := hook(f.cr, 2*time.Minute); got != 2*time.Minute {
		t.Errorf("five minutes before the look the next pass is in %v", got)
	}
	f.after(4 * time.Minute)
	f.passes(2)
	f.noReport("a minute before the second look")
	if got := hook(f.cr, 2*time.Minute); got != time.Minute+time.Second {
		t.Errorf("a minute before the look the next pass is in %v, want a second after it", got)
	}
	f.after(time.Minute)
	f.passes(1)
	ev, _ := f.evidence()
	if ev == nil {
		t.Fatal("no report after the second look")
	}
	f.want(ev, "gina", report.OutcomeRevoked)
	f.want(ev, "root", report.OutcomeRevoked)
	rc := ev.RevocationCheck
	if rc == nil || rc.CheckedAt != "2030-01-01T12:05:00Z" || rc.Note != report.RevocationNote || rc.Unread != "" {
		t.Errorf("the report does not say what was checked and when: %+v", rc)
	}
	if ev.Summary.Revoked != 2 || ev.Summary.StillGranted != 0 || ev.Summary.NotConfirmed != 0 {
		t.Errorf("summary %+v", ev.Summary)
	}
	f.passes(1)
	if s := f.cr.Status; s.Phase != campaignv1alpha1.PhaseClosed || s.Confirmation != nil || *s.StillGranted != 0 || *s.Revoked != 2 {
		t.Errorf("status after the close: %+v", s)
	}
}

func TestReviewWithoutRevocationsDoesNotWait(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr)
	f.passes(1)
	ev, _ := f.evidence()
	if ev == nil || ev.RevocationCheck != nil || f.cr.Status.Confirmation != nil {
		t.Fatalf("a review with nothing to revoke closes at once, and says nothing of a check: %+v", ev)
	}
	if f.direct.lists != 0 {
		t.Error("nothing was revoked, so there is nothing to look at")
	}
}

// A tool that keeps a binding: the grant is revoked once more, then left, and the report says that it is still granted.
func TestGrantThatComesBackIsNotRevoked(t *testing.T) {
	f := newLasting(t, "solo")
	decide(t, f.e, f.cr, "gina", "root")
	f.passes(1) // both deleted, solo is back
	f.passes(1) // solo deleted a second time, back again
	first := f.cr.Status.Confirmation.CheckAfter.Time
	f.after(2 * time.Minute)
	f.passes(3)
	if f.deletes["solo"] != 2 {
		t.Fatalf("the binding was deleted %d times, want 2", f.deletes["solo"])
	}
	if !f.cr.Status.Confirmation.CheckAfter.Time.Equal(first) {
		t.Error("the second look moves on although nothing was revoked")
	}
	if *f.cr.Status.Revoked != 1 {
		t.Errorf("status.revoked is %d while a grant is back, want 1", *f.cr.Status.Revoked)
	}
	f.after(3 * time.Minute)
	f.passes(2)
	ev, _ := f.evidence()
	g := f.want(ev, "gina", report.OutcomeStillGranted)
	f.want(ev, "root", report.OutcomeRevoked)
	if g.GrantedBy != nil {
		t.Errorf("it is the binding that was reviewed, so no other one is named: %+v", g.GrantedBy)
	}
	if ev.Summary.Revoked != 1 || ev.Summary.StillGranted != 1 || *f.cr.Status.Revoked != 1 || *f.cr.Status.StillGranted != 1 {
		t.Errorf("a grant that is back counts as revoked: report %+v, status revoked %d", ev.Summary, *f.cr.Status.Revoked)
	}
	if f.heard.count(reasonStillGranted) != 1 || f.heard.count(reasonGrantRevoked) != 3 {
		t.Errorf("events: still granted %d, revoked %d, want 1 and 3", f.heard.count(reasonStillGranted), f.heard.count(reasonGrantRevoked))
	}
	for _, e := range f.heard.events {
		if e.Reason == reasonStillGranted && !strings.Contains(e.Message, "RoleBinding tenant-a/solo, managed by tool readers") {
			t.Errorf("the event does not name the binding and what manages it: %q", e.Message)
		}
	}
}

// The binding's name is not the access: another binding with the same role for the same person counts, another role does not.
func TestSameAccessThroughAnotherBinding(t *testing.T) {
	sa := rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: "tenant-a", Name: "robot"}
	cases := []struct {
		name string
		add  client.Object
		held string // the binding the report names; empty: revoked
	}{
		{"another name", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "other"}, Subjects: []rbacv1.Subject{user("x"), user("gina")},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}}, "other"},
		{"cluster-wide", &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "everywhere"}, Subjects: []rbacv1.Subject{user("gina")},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}}, "everywhere"},
		{"another role", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "other"}, Subjects: []rbacv1.Subject{user("gina")},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "edit"}}, ""},
		{"a Role of the same name", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "other"}, Subjects: []rbacv1.Subject{user("gina")},
			RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "view"}}, ""},
		{"another namespace", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-b", Name: "other"}, Subjects: []rbacv1.Subject{user("gina")},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}}, ""},
		{"a group of that name", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "other"}, Subjects: []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "gina"}},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}}, ""},
		{"another person", &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: "tenant-a", Name: "other"}, Subjects: []rbacv1.Subject{user("x"), sa},
			RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newLasting(t)
			decide(t, f.e, f.cr, "gina")
			if err := f.e.kube.Create(context.Background(), c.add); err != nil {
				t.Fatal(err)
			}
			f.passes(1)
			f.after(5 * time.Minute)
			f.passes(1)
			ev, _ := f.evidence()
			if c.held == "" {
				f.want(ev, "gina", report.OutcomeRevoked)
				return
			}
			g := f.want(ev, "gina", report.OutcomeStillGranted)
			if g.GrantedBy == nil || g.GrantedBy.Name != c.held {
				t.Errorf("the report does not name the binding that grants it: %+v", g.GrantedBy)
			}
			if f.deletes[c.held] != 0 {
				t.Error("a binding that was not reviewed was deleted")
			}
		})
	}
	if accessOf("n", "ClusterRole", "view", sa) != accessOf("n", "ClusterRole", "view", user("system:serviceaccount:tenant-a:robot")) {
		t.Error("a service account named as a user is the same account")
	}
}

// A revocation of a cluster-wide grant is not undone by a binding in one namespace.
func TestClusterWideGrantAgainstNamespaceBinding(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "root")
	if err := f.e.kube.Create(context.Background(), f.binding("root-here", "cluster-admin", user("root"))); err != nil {
		t.Fatal(err)
	}
	f.passes(1)
	f.after(5 * time.Minute)
	f.passes(1)
	ev, _ := f.evidence()
	f.want(ev, "root", report.OutcomeRevoked)
}

// The cache can be behind. What decides is a read that does not go through it.
func TestSecondLookIsNotFromTheCache(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "gina")
	f.passes(1)
	f.direct.extra = []rbacv1.RoleBinding{*f.binding("solo", "view", user("gina"))} // the cache does not have it
	f.after(5 * time.Minute)
	f.passes(1)
	ev, _ := f.evidence()
	f.want(ev, "gina", report.OutcomeStillGranted)
}

func TestUnreadableBindings(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "gina", "root")
	f.passes(1)
	f.direct.err = errors.New("the server is away")
	f.after(5 * time.Minute)
	since := f.at
	for range 5 {
		if err := f.pass(); err == nil || !strings.Contains(err.Error(), "the server is away") {
			t.Fatalf("a look that fails is an error, so that it is tried again: %v", err)
		}
		f.noReport("while the bindings cannot be read")
		f.after(11 * time.Minute)
	}
	c := f.cr.Status.Confirmation
	if c.FailingSince == nil || !c.FailingSince.Time.Equal(since) || !strings.Contains(c.Message, "the server is away") {
		t.Errorf("the status does not say since when and why: %+v", c)
	}
	if m := conditionMessage(f.cr); !strings.Contains(m, "the server is away") || !strings.Contains(m, "2030-01-01T13:05:00Z") {
		t.Errorf("the condition does not say why and until when: %q", m)
	}

	t.Run("readable again", func(t *testing.T) {
		g := *f
		g.cr = f.cr.DeepCopy()
		g.direct.err = nil
		defer func() { f.direct.err = errors.New("the server is away") }()
		e := *f.e
		l, err := e.confirm(context.Background(), g.cr, loadGrants(t, &e, g.cr)[:1])
		if err != nil || l.unread != nil || g.cr.Status.Confirmation.FailingSince != nil {
			t.Errorf("a look that works ends the wait: %v, %+v", err, g.cr.Status.Confirmation)
		}
	})

	f.at = since.Add(time.Hour)
	f.passes(1)
	ev, _ := f.evidence()
	if ev == nil {
		t.Fatal("after an hour the review closes")
	}
	f.want(ev, "gina", report.OutcomeNotConfirmed)
	f.want(ev, "root", report.OutcomeNotConfirmed)
	if ev.Summary.Revoked != 0 || ev.Summary.NotConfirmed != 2 || !strings.Contains(ev.RevocationCheck.Unread, "the server is away") {
		t.Errorf("nothing was read, so nothing is revoked: %+v %+v", ev.Summary, ev.RevocationCheck)
	}
	f.passes(1)
	if *f.cr.Status.Revoked != 0 || *f.cr.Status.NotConfirmed != 2 {
		t.Errorf("status %d revoked, %d not confirmed", *f.cr.Status.Revoked, *f.cr.Status.NotConfirmed)
	}
}

// A report that is made without a look must not call anything revoked.
func TestNothingIsRevokedWithoutALook(t *testing.T) {
	ev := &report.Evidence{Summary: report.EvidenceSummary{Revoked: 1, ExpiredRevoked: 1, Kept: 1},
		Grants: []report.EvidenceGrant{{Outcome: report.OutcomeRevoked}, {Outcome: report.OutcomeExpiredRevoked}, {Outcome: report.OutcomeKept}}}
	judge(ev, nil)
	if ev.Summary != (report.EvidenceSummary{Kept: 1, NotConfirmed: 2}) || ev.RevocationCheck != nil {
		t.Errorf("%+v", ev)
	}
}

func TestDeadlineRevocationThatComesBack(t *testing.T) {
	f := newLasting(t, "solo")
	f.cr.Spec.OnExpiry = campaignv1alpha1.ExpiryRevoke
	d := metav1.NewTime(f.at.Add(time.Hour))
	f.cr.Spec.Deadline = &d
	f.passes(1)
	f.after(time.Hour + time.Second)
	f.passes(3)
	f.noReport("at the deadline")
	f.after(5 * time.Minute)
	f.passes(1)
	ev, _ := f.evidence()
	f.want(ev, "gina", report.OutcomeStillGranted)
	f.want(ev, "root", report.OutcomeExpiredRevoked)
	f.want(ev, "carol", report.OutcomeExpiredRevoked)
	if ev.Summary.ExpiredRevoked != len(ev.Grants)-1 || ev.Summary.StillGranted != 1 {
		t.Errorf("summary %+v of %d", ev.Summary, len(ev.Grants))
	}
}

// A review that stays open: a binding that is kept is deleted twice, not at every pass.
func TestOpenReviewDoesNotFightATool(t *testing.T) {
	f := newLasting(t, "solo")
	decide(t, f.e, f.cr, "gina")
	f.cr.Spec.Decisions = f.cr.Spec.Decisions[:0]
	for _, g := range loadGrants(t, f.e, f.cr) {
		if g.SubjectName == "gina" {
			f.cr.Spec.Decisions = append(f.cr.Spec.Decisions, campaignv1alpha1.ReviewDecision{GrantID: g.ID, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: "rev"})
		}
	}
	for range 10 {
		f.passes(1)
		f.after(2 * time.Minute)
	}
	if f.deletes["solo"] != 2 {
		t.Errorf("deleted %d times, want 2", f.deletes["solo"])
	}
	f.noReport("while grants wait for a decision")
}

// An earlier run revoked and ended before its status was written.
func TestSecondLookWithoutTheTimeOfTheRevocation(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "gina")
	before := f.cr.DeepCopy()
	f.passes(1)
	f.cr = before
	f.after(3 * time.Minute)
	f.passes(1)
	f.noReport("with no time of the revocation")
	if !f.cr.Status.Confirmation.CheckAfter.Time.Equal(f.at.Add(5 * time.Minute)) {
		t.Errorf("the look counts from when the grants were found gone: %+v", f.cr.Status.Confirmation)
	}
}

// Several people in one binding: one that the controller may not change stays with a person, as before; one that it may
// change is changed twice at most, and the others in it are not touched.
func TestBindingWithSeveralPeople(t *testing.T) {
	f := newLasting(t)
	decide(t, f.e, f.cr, "alice", "carol")
	back := func() {
		b := &rbacv1.RoleBinding{}
		key := types.NamespacedName{Namespace: "tenant-a", Name: "ops-team"}
		if err := f.e.kube.Get(context.Background(), key, b); err != nil {
			t.Fatal(err)
		}
		if len(b.Subjects) == 2 {
			return
		}
		b.Subjects = []rbacv1.Subject{user("alice"), user("bob")}
		if err := f.e.kube.Update(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		f.passes(1)
		back()
	}
	if n := f.heard.count(reasonGrantRevoked); n != 2 {
		t.Errorf("the person was removed %d times, want 2", n)
	}
	f.after(5 * time.Minute)
	f.passes(1)
	ev, _ := f.evidence()
	f.want(ev, "alice", report.OutcomeStillGranted)
	f.want(ev, "bob", report.OutcomeKept)
	f.want(ev, "carol", report.OutcomeManualActionRequired)
	f.want(ev, "dave", report.OutcomeKept)
}

func TestLaterLooks(t *testing.T) {
	ctx := context.Background()
	f := newLasting(t)
	decide(t, f.e, f.cr, "gina", "root")
	f.passes(1)
	f.after(5 * time.Minute)
	f.passes(1)
	_, text := f.evidence()
	closed := f.at
	f.passes(1)
	deletes := f.deletes["solo"]
	later := func() *campaignv1alpha1.LaterLook { return f.cr.Status.LaterLook }

	// Given again ten minutes after the close, by whoever.
	f.after(10 * time.Minute)
	given := f.at
	if err := f.e.kube.Create(ctx, f.binding("solo", "view", user("gina"))); err != nil {
		t.Fatal(err)
	}
	f.after(49 * time.Minute)
	f.passes(1)
	if later() != nil {
		t.Fatalf("looked before an hour was over: %+v", later())
	}
	f.after(time.Minute)
	f.passes(1)
	if l := later(); l == nil || len(l.HeldAgain) != 1 || !l.At.Time.Equal(f.at) {
		t.Fatalf("the look does not say that a grant is held again: %+v", l)
	}
	h := later().HeldAgain[0]
	if !h.Since.Time.Equal(given) || h.Name != "solo" || h.ManagedBy == nil || h.ManagedBy.By != "tool" || h.ManagedBy.Detail != "readers" {
		t.Errorf("since when, through what: %+v", h)
	}
	for range 5 {
		f.after(20 * time.Minute)
		f.passes(1)
	}
	if n := f.heard.count(reasonHeldAgain); n != 1 {
		t.Errorf("%d events for one return, want 1", n)
	}
	for _, e := range f.heard.events {
		if e.Reason == reasonHeldAgain && (!strings.Contains(e.Message, "held again since 2030-01-01T12:15:00Z") || strings.Contains(e.Message, "fail")) {
			t.Errorf("the event is not neutral or does not say since when: %q", e.Message)
		}
	}
	if f.deletes["solo"] != deletes || f.heard.count(reasonGrantRevoked) != 2 {
		t.Error("something was deleted after the close")
	}
	if _, now := f.evidence(); now != text {
		t.Error("the report changed after the close")
	}
	if *f.cr.Status.Revoked != 2 {
		t.Errorf("status.revoked is the report's own count, got %d", *f.cr.Status.Revoked)
	}

	// Not readable: what is known stays, and the time of the last complete look too.
	at := later().At.Time
	f.direct.err = errors.New("the server is away")
	f.after(time.Hour)
	f.passes(1)
	if l := later(); len(l.HeldAgain) != 1 || !l.At.Time.Equal(at) || !strings.Contains(l.Message, "the server is away") || !l.TriedAt.Time.Equal(f.at) {
		t.Errorf("after a look that failed: %+v", l)
	}
	f.direct.err = nil

	// Ended, then given once more: a second return, a second event.
	if err := f.e.kube.Delete(ctx, f.binding("solo", "view")); err != nil {
		t.Fatal(err)
	}
	f.after(time.Hour)
	f.passes(1)
	if l := later(); len(l.HeldAgain) != 0 || l.Message != "" {
		t.Errorf("a grant that is gone is still said to be held: %+v", l)
	}
	old := f.binding("another", "view", user("gina"))
	old.CreationTimestamp = metav1.NewTime(closed.Add(-24 * time.Hour)) // an old binding she was added to
	if err := f.e.kube.Create(ctx, old); err != nil {
		t.Fatal(err)
	}
	f.after(time.Hour)
	f.passes(1)
	if l := later(); len(l.HeldAgain) != 1 || !l.HeldAgain[0].Since.Time.Equal(f.at) || l.HeldAgain[0].Name != "another" {
		t.Errorf("a binding older than the report: since is when it was seen: %+v", l)
	}
	if n := f.heard.count(reasonHeldAgain); n != 2 {
		t.Errorf("%d events for two returns", n)
	}

	// After the period nothing is looked at any more, and what was known stays.
	f.at = closed.Add(30 * 24 * time.Hour)
	lists := f.direct.lists
	f.passes(2)
	if f.direct.lists != lists || len(later().HeldAgain) != 1 {
		t.Errorf("looked after the period: %d lists more", f.direct.lists-lists)
	}
}

// A report without a check (an earlier version), or a grant that could not be confirmed: nobody saw the grant gone, so it is
// held since its binding was made, when that is newer than the snapshot.
func TestHeldSinceWithoutACheck(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, outcome string
		check         bool
		created       time.Duration // after the snapshot
		first         bool          // since the first look
	}{
		{"no check, came back before the close", report.OutcomeRevoked, false, 2 * time.Minute, false},
		{"no check, a binding older than the snapshot", report.OutcomeRevoked, false, -time.Hour, true},
		{"not confirmed, came back before the close", report.OutcomeNotConfirmed, true, 2 * time.Minute, false},
		{"seen gone, in a binding older than the check", report.OutcomeRevoked, true, 2 * time.Minute, true},
	} {
		f := newLasting(t)
		snapshot := f.at
		b := f.binding("came-back", "view", user("gina"))
		b.CreationTimestamp = metav1.NewTime(snapshot.Add(c.created))
		if err := f.e.kube.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
		if err := f.e.kube.Delete(ctx, f.binding("solo", "view")); err != nil {
			t.Fatal(err)
		}
		closed := snapshot.Add(10 * time.Minute)
		ev := &report.Evidence{SnapshotAt: snapshot.UTC().Format(time.RFC3339), Grants: []report.EvidenceGrant{{Outcome: c.outcome, GrantRecord: report.GrantRecord{
			ID: "g", BindingKind: "RoleBinding", Namespace: "tenant-a", Name: "came-back", RoleRef: report.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
			SubjectKind: "User", SubjectName: "gina"}}}}
		if c.check {
			ev.RevocationCheck = &report.RevocationCheck{CheckedAt: closed.UTC().Format(time.RFC3339)}
		}
		f.after(2 * time.Hour)
		f.e.lookLater(ctx, f.cr, ev, closed)
		want := snapshot.Add(c.created)
		if c.first {
			want = f.at
		}
		if l := f.cr.Status.LaterLook; l == nil || len(l.HeldAgain) != 1 || !l.HeldAgain[0].Since.Time.Equal(want) {
			t.Errorf("%s: want since %s, got %+v", c.name, want, l)
		}
	}
}

func TestLaterLooksSwitchedOff(t *testing.T) {
	f := newLasting(t)
	f.e.lasting.laterPeriod = 0
	decide(t, f.e, f.cr, "gina")
	f.passes(1)
	f.after(5 * time.Minute)
	f.passes(1)
	f.evidence()
	f.after(2 * time.Hour)
	f.passes(1)
	if f.cr.Status.LaterLook != nil {
		t.Errorf("looked although it is switched off: %+v", f.cr.Status.LaterLook)
	}
}

func TestManagedBy(t *testing.T) {
	yes := true
	l := lasting{detailKeys: []string{"a/policy", "b/release"}}
	long := strings.Repeat("é", 300)
	cases := []struct {
		name string
		meta metav1.ObjectMeta
		want report.ManagedBy
	}{
		{"nothing", metav1.ObjectMeta{}, report.ManagedBy{}},
		{"label and label", metav1.ObjectMeta{Labels: map[string]string{managedByLabel: "kyverno", "a/policy": "p"}}, report.ManagedBy{By: "kyverno", Detail: "p"}},
		{"label and annotation", metav1.ObjectMeta{Labels: map[string]string{managedByLabel: "Helm"}, Annotations: map[string]string{"b/release": "r"}}, report.ManagedBy{By: "Helm", Detail: "r"}},
		{"controlling owner first", metav1.ObjectMeta{Labels: map[string]string{managedByLabel: "x"}, OwnerReferences: []metav1.OwnerReference{{Kind: "Team", Name: "t", Controller: &yes}}}, report.ManagedBy{By: "Team", Detail: "t"}},
		{"an owner that does not control", metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{Kind: "Team", Name: "t"}}}, report.ManagedBy{}},
		{"shortened", metav1.ObjectMeta{Labels: map[string]string{managedByLabel: long}, Annotations: map[string]string{"a/policy": long}},
			report.ManagedBy{By: strings.Repeat("é", 62) + "…", Detail: strings.Repeat("é", 127) + "…"}},
	}
	for _, c := range cases {
		if got := l.managedBy(&rbacv1.RoleBinding{ObjectMeta: c.meta}); *got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, *got, c.want)
		}
	}
}

// The snapshot says what manages a binding before anyone decides; one of an earlier version says nothing, which is not the
// same as a binding that says nothing.
func TestSnapshotSaysWhatManagesABinding(t *testing.T) {
	f := newLasting(t)
	if err := f.e.kube.Create(context.Background(), f.binding("made", "view", user("zoe"))); err != nil {
		t.Fatal(err)
	}
	cr := newRevokeCampaign()
	cr.Name = "second"
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	grants := loadGrants(t, f.e, cr)
	if g := findGrant(t, grants, "made", "zoe"); g.ManagedBy == nil || *g.ManagedBy != (report.ManagedBy{By: "tool", Detail: "readers"}) {
		t.Errorf("made by a tool: %+v", g.ManagedBy)
	}
	if g := findGrant(t, grants, "solo", "gina"); g.ManagedBy == nil || *g.ManagedBy != (report.ManagedBy{}) {
		t.Errorf("made by hand: %+v", g.ManagedBy)
	}
	old, err := report.UnmarshalGrants([]byte(`[{"id":"g","bindingKind":"RoleBinding","name":"b","roleRef":{"kind":"Role","name":"r"},"subjectKind":"User","subjectName":"u","reviewer":"v"}]`))
	if err != nil || old[0].ManagedBy != nil {
		t.Errorf("a snapshot of an earlier version: %+v, %v", old, err)
	}
}

// Many namespaces: one list for all, with the same answer.
func TestLookAtManyNamespaces(t *testing.T) {
	f := newLasting(t)
	var grants []report.GrantRecord
	for i := range maxNamespaceLists + 1 {
		ns := padded3(i)
		grants = append(grants, report.GrantRecord{ID: ns, BindingKind: kindRoleBinding, Namespace: ns, Name: "b",
			RoleRef: report.RoleRef{Kind: "Role", Name: "r"}, SubjectKind: "User", SubjectName: "u"})
	}
	b := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: padded3(7), Name: "c"}, Subjects: []rbacv1.Subject{user("u")}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "r"}}
	if err := f.e.kube.Create(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	f.direct.lists = 0
	l := f.e.lookAt(context.Background(), grants)
	if f.direct.lists != 1 || len(l.held) != 1 || l.held[padded3(7)].name != "c" || len(l.free) != maxNamespaceLists || l.unread != nil {
		t.Errorf("%d lists, held %v, %d free, %v", f.direct.lists, l.held, len(l.free), l.unread)
	}
	f.direct.err = errors.New("away")
	if l := f.e.lookAt(context.Background(), grants); len(l.held)+len(l.free) != 0 || l.unread == nil {
		t.Errorf("nothing could be read: %+v", l)
	}
}

func padded3(i int) string { return "ns-" + string(rune('a'+i/10)) + string(rune('0'+i%10)) }

// One record for a grant that is still there: it conforms to the schema, names the affected person, and no request.
func TestStillGrantedIsRecorded(t *testing.T) {
	f := newAuditFixture(t, nil, &interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, o client.Object, opts ...client.DeleteOption) error {
			if err := c.Delete(ctx, o, opts...); err != nil {
				return err
			}
			if b, ok := o.(*rbacv1.RoleBinding); ok && b.Name == "solo" {
				return c.Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: b.Namespace, Name: b.Name, UID: "uid-solo-2"}, Subjects: b.Subjects, RoleRef: b.RoleRef})
			}
			return nil
		},
	})
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	var held []int
	recs := f.rec.Records()
	for i, r := range recs {
		if r.Body().AsString() == bodyGrantHeld {
			held = append(held, i)
		}
	}
	if len(held) != 1 {
		t.Fatalf("%d records, want 1", len(held))
	}
	r := recs[held[0]]
	f.assertRecords(t, recs[held[0]:held[0]+1], 1)
	a := attrMap(r)
	if a[audit.KeyAction] != auditActionRevoke || a[audit.KeyOutcome] != audit.OutcomeFailure || a[audit.KeyAffectedUser] != sentinelAffected {
		t.Errorf("action %q, outcome %q", a[audit.KeyAction], a[audit.KeyOutcome])
	}
	for k := range a {
		if strings.HasPrefix(k, "http.") {
			t.Errorf("no request was sent, but the record has %s", k)
		}
	}
}

// Stored with the report, then sent, once, also when the controller ends between the report and its records.
func TestStillGrantedIsStoredWithTheReport(t *testing.T) {
	for _, ended := range []bool{false, true} {
		s := newStored(t)
		ctx := context.Background()
		s.must(t, s.update(t))
		s.revokeAll(t, s.cr)
		twin := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: sandboxNS, Name: "twin"}, Subjects: []rbacv1.Subject{user(sentinelAffected)},
			RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"}}
		s.must(t, s.e.kube.Create(ctx, twin))
		s.must(t, s.update(t))
		if got := strings.Join(s.steps(t, "solo"), " "); got != "revoked/success/ held/failure/ decided/success/" {
			t.Fatalf("steps of the grant that is still there: %s", got)
		}
		if ended {
			o := s.object(t)
			for i := range o.Spec.Grants {
				for j := range o.Spec.Grants[i].Steps {
					if st := &o.Spec.Grants[i].Steps[j]; st.Step == campaignv1alpha1.AuditStepHeld {
						st.Outcome = ""
					}
				}
			}
			s.must(t, s.e.kube.Update(ctx, o))
			s.restart(t, true)
			s.must(t, s.update(t))
		}
		s.e.trail.look(s.cr.Name)
		for range 2 {
			s.must(t, s.e.trail.round(ctx))
			s.e.trail.look(s.cr.Name)
		}
		s.valid(t)
		if n := s.has(bodyGrantHeld, "solo"); n != 1 {
			t.Errorf("ended %v: %d records, want 1", ended, n)
		}
		if n := s.has(bodyGrantHeld, "twin"); n != 0 {
			t.Error("the record names the binding of the grant, the report names the other one")
		}
		for _, r := range s.endpoint.got {
			if a := attrMap(r); r.Body().AsString() == bodyGrantHeld && a[audit.KeyObjectUID] != "uid-solo" {
				t.Errorf("the record does not name the binding that was deleted: uid %q", a[audit.KeyObjectUID])
			}
		}
	}
}

// The page says what "Revoked" means in the words of the report.
func TestPageHasTheWordsOfTheReport(t *testing.T) {
	for _, p := range []string{"helm/access-review/templates/portal/lasting.yaml", "hack/fixtures/i18n-en.json"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", p))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), report.RevocationNote) {
			t.Errorf("%s does not have the report's sentence", p)
		}
	}
}
