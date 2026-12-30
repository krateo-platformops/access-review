package campaign

import (
	"context"
	"strings"
	"testing"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The decision of an access review, one campaign.decide record per decided grant (audit v0.30.0): written once, when
// the evidence report closes the campaign, with the library's own fields and no form of our own.

func decides(recs []sdklog.Record) []sdklog.Record {
	var out []sdklog.Record
	for _, r := range recs {
		if attrMap(r)[audit.KeyAction] == audit.ActionCampaignDecide {
			out = append(out, r)
		}
	}
	return out
}

func conformant(t *testing.T, recs []sdklog.Record) {
	t.Helper()
	for _, r := range recs {
		audittest.AssertConformant(t, audit.WriterController, r)
		audittest.AssertRequiredKeysDetected(t, audit.WriterController, r)
		audittest.AssertEnumsDetected(t, audit.WriterController, r)
	}
}

// A decision written into spec.decisions is not attested: decided_by person_unattested, the controller is the actor,
// the campaign the cause, and the name the client wrote is nowhere in the record (the sentinel stands for it).
func TestDecideRecordUnattested(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	if _, err := f.close(t); err != nil {
		t.Fatal(err)
	}
	recs := decides(f.rec.Records())
	if len(recs) != 7 { // solo 1, shared 2, locked 2, team 1, org 1: every subject of the fixture, one record each
		t.Fatalf("%d decision records, want one per grant (7)", len(recs))
	}
	conformant(t, recs)
	keep, revoke := 0, 0
	for _, r := range recs {
		a := attrMap(r)
		if a[audit.KeyReviewDecidedBy] != "person_unattested" || a[audit.KeyUserName] != testActor || a[audit.KeyActorClass] != "controller" {
			t.Errorf("decided_by %q, actor %q (%s)", a[audit.KeyReviewDecidedBy], a[audit.KeyUserName], a[audit.KeyActorClass])
		}
		if a[audit.KeyCauseResource] != "accessreviewcampaigns" || a[audit.KeyCauseUID] != testCampaignUID {
			t.Errorf("cause %q %q, want the campaign", a[audit.KeyCauseResource], a[audit.KeyCauseUID])
		}
		for k, v := range a {
			if strings.Contains(v, sentinelIdentity) || strings.Contains(v, sentinelToken) {
				t.Errorf("a sentinel reached %s", k)
			}
			if strings.Contains(v, sentinelAffected) && k != audit.KeyAffectedUser && k != audit.KeyReviewSubjectName {
				t.Errorf("the subject reached %s", k)
			}
		}
		if a[audit.KeyObjectUID] == "" || a[audit.KeyObjectName] == "" {
			t.Errorf("the binding is not named: %v", a)
		}
		switch a[audit.KeyReviewDecision] {
		case "keep":
			keep++
		case "revoke":
			revoke++
		default:
			t.Errorf("decision %q", a[audit.KeyReviewDecision])
		}
		if a[audit.KeyReviewSubjectKind] == "User" && a[audit.KeyAffectedUser] != a[audit.KeyReviewSubjectName] {
			t.Errorf("a User subject: affected_user %q, subject %q", a[audit.KeyAffectedUser], a[audit.KeyReviewSubjectName])
		}
		if a[audit.KeyReviewSubjectKind] == "Group" {
			if _, ok := a[audit.KeyAffectedUser]; ok {
				t.Errorf("a Group is not a person: affected_user is written")
			}
		}
	}
	if keep != 2 || revoke != len(recs)-2 {
		t.Errorf("kept %d revoked %d, want 2 kept (the keeper of shared and locked)", keep, revoke)
	}
}

// A decision made through an AccessReviewDecision is attested at admission: decided_by person, the person is the actor
// (class human), the decision object is the cause.
func TestDecideRecordPerson(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	f.snapshot(t, cr)
	uids := f.decideByObjects(t, cr, campaignv1alpha1.DecisionRevoke)
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	recs := decides(f.rec.Records())
	if len(recs) != len(uids) {
		t.Fatalf("%d decision records, want %d", len(recs), len(uids))
	}
	conformant(t, recs)
	known := map[string]bool{}
	for _, u := range uids {
		known[u] = true
	}
	for _, r := range recs {
		a := attrMap(r)
		if a[audit.KeyReviewDecidedBy] != "person" || a[audit.KeyUserName] != sentinelIdentity || a[audit.KeyActorClass] != "human" {
			t.Errorf("decided_by %q, actor %q (%s)", a[audit.KeyReviewDecidedBy], a[audit.KeyUserName], a[audit.KeyActorClass])
		}
		if a[audit.KeyCauseResource] != "accessreviewdecisions" || !known[a[audit.KeyCauseUID]] {
			t.Errorf("cause %q %q, want one of the decisions", a[audit.KeyCauseResource], a[audit.KeyCauseUID])
		}
		if a[audit.KeyReviewDecision] != "revoke" {
			t.Errorf("decision %q", a[audit.KeyReviewDecision])
		}
	}
}

// Nobody decided and the deadline passed: the program decided, to revoke or to keep as onExpiry says.
func TestDecideRecordDeadline(t *testing.T) {
	for _, tc := range []struct{ onExpiry, want string }{{campaignv1alpha1.ExpiryRevoke, "revoke"}, {campaignv1alpha1.ExpiryKeep, "keep"}} {
		t.Run(tc.want, func(t *testing.T) {
			f := newAuditFixture(t, nil, nil)
			cr := auditCampaign()
			f.snapshot(t, cr)
			past := metav1.NewTime(time.Now().Add(-time.Hour))
			cr.Spec.Deadline = &past
			cr.Spec.OnExpiry = tc.onExpiry
			if err := f.e.Update(context.Background(), cr); err != nil {
				t.Fatal(err)
			}
			recs := decides(f.rec.Records())
			if len(recs) == 0 {
				t.Fatal("no decision record")
			}
			conformant(t, recs)
			for _, r := range recs {
				a := attrMap(r)
				if a[audit.KeyReviewDecidedBy] != "deadline" || a[audit.KeyReviewDecision] != tc.want || a[audit.KeyUserName] != testActor {
					t.Errorf("decided_by %q decision %q actor %q", a[audit.KeyReviewDecidedBy], a[audit.KeyReviewDecision], a[audit.KeyUserName])
				}
				if a[audit.KeyCauseResource] != "accessreviewcampaigns" {
					t.Errorf("cause %q, want the campaign", a[audit.KeyCauseResource])
				}
			}
		})
	}
}

// One record per decision, once: a pass after the close writes none.
func TestDecideRecordsAreWrittenOnce(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr, err := f.close(t)
	if err != nil {
		t.Fatal(err)
	}
	n := len(decides(f.rec.Records()))
	if n == 0 {
		t.Fatal("no decision record")
	}
	f.rec.Reset()
	if err := f.e.Update(context.Background(), cr); err != nil {
		t.Fatal(err)
	}
	if got := len(decides(f.rec.Records())); got != 0 {
		t.Errorf("a pass after the close wrote %d decision record(s)", got)
	}
}

// A ServiceAccount subject carries its namespace and no person; a Group neither.
func TestDecideRecordSubjectKinds(t *testing.T) {
	f := newAuditFixture(t, nil, nil)
	cr := auditCampaign()
	ev := &report.Evidence{Grants: []report.EvidenceGrant{
		{GrantRecord: report.GrantRecord{ID: "g1", BindingKind: "RoleBinding", Namespace: sandboxNS, Name: "solo", SubjectKind: "ServiceAccount", SubjectNamespace: "ci", SubjectName: "builder"}, Decision: campaignv1alpha1.DecisionRevoke, ReviewedBy: campaignv1alpha1.SystemReviewer},
		{GrantRecord: report.GrantRecord{ID: "g2", BindingKind: "RoleBinding", Namespace: sandboxNS, Name: "team", SubjectKind: "Group", SubjectName: "team"}, Decision: campaignv1alpha1.DecisionApprove, ReviewedBy: sentinelIdentity},
	}}
	f.e.emitDecisions(context.Background(), cr, ev, audit.OutcomeSuccess)
	recs := decides(f.rec.Records())
	if len(recs) != 2 {
		t.Fatalf("%d records", len(recs))
	}
	conformant(t, recs)
	sa, grp := attrMap(recs[0]), attrMap(recs[1])
	if sa[audit.KeyReviewSubjectKind] != "ServiceAccount" || sa[audit.KeyReviewSubjectNamespace] != "ci" || sa[audit.KeyReviewSubjectName] != "builder" {
		t.Errorf("service account subject: %v", sa)
	}
	if _, ok := sa[audit.KeyAffectedUser]; ok {
		t.Errorf("a service account is not a person: affected_user is written")
	}
	if _, ok := grp[audit.KeyReviewSubjectNamespace]; ok {
		t.Errorf("a group has no subject namespace")
	}
	if grp[audit.KeyReviewDecidedBy] != "person_unattested" || grp[audit.KeyReviewDecision] != "keep" {
		t.Errorf("group record: %v", grp)
	}
}
