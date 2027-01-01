package campaign

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/plumbing/ptr"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Every record is made from an entry of an AccessReviewAudit (its facts, once) and one of the entry's steps, whether it is
// sent at once or read back from the store a day later: the two cannot differ.

// The two ConfigMaps of a campaign.
const (
	roleSnapshot = "snapshot"
	roleEvidence = "evidence"
)

// Who decided (krateo.audit.review.decided_by).
const (
	decidedByPerson           = "person"
	decidedByPersonUnattested = "person_unattested"
	decidedByDeadline         = "deadline"
)

// A note is one step to record, with the facts of its entry. Exactly one of grant and configMap is set.
type note struct {
	grant     *campaignv1alpha1.AuditGrant
	configMap *campaignv1alpha1.AuditConfigMap
	step      campaignv1alpha1.AuditStep
	// drop takes the step away instead, if it has no outcome: what it announced was not done.
	drop bool
	// stored: the step comes from an entry, not from this pass.
	stored bool
	// span is where the step was made.
	span trace.SpanContext
}

func (e *external) step(cr *campaignv1alpha1.AccessReviewCampaign, name, verb, outcome string, status int) campaignv1alpha1.AuditStep {
	return campaignv1alpha1.AuditStep{Step: name, Time: metav1.NewMicroTime(e.now().UTC().Truncate(time.Microsecond)), Verb: verb, Outcome: outcome,
		StatusCode: statusCode(noStatusIfDenied(outcome, status)), CampaignGeneration: cr.Generation}
}

// statusCode is an HTTP status as the definition holds it, 0 for none.
func statusCode(n int) int32 {
	if n < 100 || n > 599 {
		return 0
	}
	return int32(n)
}

func (e *external) configMapNote(ctx context.Context, _ *campaignv1alpha1.AccessReviewCampaign, cm *corev1.ConfigMap, role, sum string, s campaignv1alpha1.AuditStep) note {
	return note{step: s, configMap: &campaignv1alpha1.AuditConfigMap{Role: role, Namespace: cm.Namespace, Name: cm.Name, UID: string(cm.UID),
		ResourceVersion: cm.ResourceVersion, ContentSHA256: sum, Preview: previewValue(e.preview(ctx, cm.Namespace))}}
}

func (e *external) grantNote(ctx context.Context, b bindingRef, g report.GrantRecord, d campaignv1alpha1.AuditDecision, s campaignv1alpha1.AuditStep) note {
	if d.By == decidedByPerson {
		s.CampaignGeneration = 0 // the cause is the decision object, at its own generation
	}
	return note{step: s, grant: &campaignv1alpha1.AuditGrant{ID: g.ID, Decision: d,
		Binding: campaignv1alpha1.AuditBinding{Kind: b.kind, Namespace: b.namespace, Name: b.name, UID: b.uid, ResourceVersion: b.resourceVersion},
		Subject: campaignv1alpha1.AuditSubject{Kind: g.SubjectKind, Namespace: g.SubjectNamespace, Name: g.SubjectName},
		Preview: previewValue(e.preview(ctx, b.namespace))}}
}

func previewValue(p audit.Preview) *bool {
	switch p {
	case audit.PreviewFalse:
		return ptr.To(false)
	case audit.PreviewUnknown:
		return nil
	}
	return ptr.To(true)
}

func previewOf(v *bool) audit.Preview {
	if v == nil {
		return audit.PreviewUnknown
	}
	return audit.PreviewOf(*v)
}

// event is the audit record of the note.
func (n note) event(c campaignv1alpha1.AuditCampaign) audit.Event {
	if n.grant != nil {
		return grantEvent(c, n.grant, n.step)
	}
	return configMapEvent(c, n.configMap, n.step)
}

// campaignCause is the cause_ref of a record that no decision object led to: the campaign, at the generation the step was
// made at. That is the snapshot, the evidence report, a kept deletion and a revocation that nobody decided (the deadline
// with onExpiry=Revoke) or that was decided in spec.decisions.
func campaignCause(c campaignv1alpha1.AuditCampaign, s campaignv1alpha1.AuditStep) audit.CauseRef {
	return audit.CauseRef{Group: campaignv1alpha1.Group, Version: campaignv1alpha1.Version, Resource: "accessreviewcampaigns",
		Name: c.Name, UID: c.UID, Generation: s.CampaignGeneration} // cluster-scoped: no namespace
}

func configMapEvent(c campaignv1alpha1.AuditCampaign, cm *campaignv1alpha1.AuditConfigMap, s campaignv1alpha1.AuditStep) audit.Event {
	ev := audit.Event{
		Cause:                 campaignCause(c, s),
		Namespace:             cm.Namespace,
		Version:               "v1",
		Resource:              "configmaps",
		Kind:                  "ConfigMap",
		ObjectName:            cm.Name,
		ObjectUID:             cm.UID,
		ObjectResourceVersion: cm.ResourceVersion,
		Preview:               previewOf(cm.Preview),
		Verb:                  s.Verb,
		HTTPMethod:            sentMethod(s.Verb, s.Outcome),
		StatusCode:            int(s.StatusCode),
		Outcome:               s.Outcome,
	}
	if s.Step == campaignv1alpha1.AuditStepKept {
		ev.Action, ev.DenialReason = auditActionRemove, audit.DenialReasonKeptResourcePolicy
		return ev
	}
	ev.ContentSHA256 = cm.ContentSHA256
	failed := s.Step == campaignv1alpha1.AuditStepFailed
	switch {
	case cm.Role == roleSnapshot && failed:
		ev.Action, ev.Message = auditActionSnapshot, bodySnapshotFailed
	case cm.Role == roleSnapshot:
		ev.Action, ev.Message = auditActionSnapshot, bodySnapshotRecorded
	case failed:
		ev.Action, ev.Message = auditActionEvidence, bodyEvidenceFailed
	default:
		ev.Action, ev.Message = auditActionEvidence, bodyEvidenceRecorded
	}
	return ev
}

func grantEvent(c campaignv1alpha1.AuditCampaign, g *campaignv1alpha1.AuditGrant, s campaignv1alpha1.AuditStep) audit.Event {
	cause := campaignCause(c, s)
	if g.Decision.By == decidedByPerson {
		cause = audit.CauseRef{Group: campaignv1alpha1.Group, Version: campaignv1alpha1.Version, Resource: "accessreviewdecisions",
			Name: g.Decision.Name, UID: g.Decision.UID, Generation: g.Decision.Generation}
	}
	ev := audit.Event{
		Cause:                 cause,
		Namespace:             g.Binding.Namespace,
		Group:                 rbacGroup,
		Version:               rbacVersion,
		Resource:              bindingResource(g.Binding.Kind),
		Kind:                  g.Binding.Kind,
		ObjectName:            g.Binding.Name,
		ObjectUID:             g.Binding.UID,
		ObjectResourceVersion: g.Binding.ResourceVersion,
		Preview:               previewOf(g.Preview),
		Verb:                  s.Verb,
		Outcome:               s.Outcome,
	}
	if s.Step == campaignv1alpha1.AuditStepDecided {
		ev.Action = audit.ActionCampaignDecide
		ev.ReviewDecision, ev.ReviewDecidedBy = g.Decision.Value, g.Decision.By
		ev.ReviewSubjectKind, ev.ReviewSubjectName, ev.ReviewSubjectNamespace = g.Subject.Kind, g.Subject.Name, g.Subject.Namespace
		if g.Subject.Kind == rbacv1.UserKind {
			ev.AffectedUser = g.Subject.Name
		}
		if g.Decision.By == decidedByPerson {
			ev.UserName, ev.ActorClass = g.Decision.Person, audit.ClassHuman
		}
		return ev
	}
	ev.Action = auditActionRevoke
	ev.AffectedUser = affectedUser(report.GrantRecord{SubjectKind: g.Subject.Kind, SubjectNamespace: g.Subject.Namespace, SubjectName: g.Subject.Name})
	if s.Step == campaignv1alpha1.AuditStepHeld {
		ev.Message = bodyGrantHeld // found by reading: no request to change anything was sent
		return ev
	}
	ev.HTTPMethod, ev.StatusCode = sentMethod(s.Verb, s.Outcome), int(s.StatusCode)
	switch {
	case s.Step == campaignv1alpha1.AuditStepDenied:
		ev.Message = bodyRevokeDenied
	case s.Outcome == audit.OutcomeUnknown:
		ev.Message = bodyRevokeUnknown
	case s.Outcome == audit.OutcomeSuccess:
		ev.Message = bodyGrantRevoked
	default:
		ev.Message = bodyRevokeFailed
	}
	return ev
}

// key names the entry of the note.
func (n note) key() string {
	if n.grant != nil {
		return n.grant.ID
	}
	return n.configMap.Role
}

// requestID identifies one stored record. It is made from what never changes about it, so a record sent twice, by two
// processes even, carries the same one and a reader can tell.
func requestID(c campaignv1alpha1.AuditCampaign, entry string, s campaignv1alpha1.AuditStep) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{c.UID, entry, s.Step, s.Time.UTC().Format(time.RFC3339Nano)}, "\x00")))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// apply writes notes into spec and returns those it did not take because the entry already has that step, finished.
func apply(spec *campaignv1alpha1.AccessReviewAuditSpec, notes []note) []note {
	var over []note
	grants := make(map[string]int, len(spec.Grants))
	for i := range spec.Grants {
		grants[spec.Grants[i].ID] = i
	}
	for _, n := range notes {
		var steps *[]campaignv1alpha1.AuditStep
		if n.grant != nil {
			i, ok := grants[n.grant.ID]
			if !ok {
				if n.drop {
					continue
				}
				i = len(spec.Grants)
				grants[n.grant.ID] = i
				spec.Grants = append(spec.Grants, *n.grant.DeepCopy())
				spec.Grants[i].Steps = nil
			}
			g := &spec.Grants[i]
			if !n.drop && !n.stored && g.Decision != n.grant.Decision && waits(g.Steps) {
				// The records that wait here are about another decision, and an entry has one.
				over = append(over, n)
				continue
			}
			if !n.drop {
				g.Decision, g.Subject = n.grant.Decision, n.grant.Subject
				// The binding a revocation acted on stays: by the close it may be gone, or be another one of the same name.
				if (n.step.Step != campaignv1alpha1.AuditStepDecided && n.step.Step != campaignv1alpha1.AuditStepHeld) || g.Binding.UID == "" {
					g.Binding, g.Preview = n.grant.Binding, n.grant.Preview
				}
			}
			steps = &g.Steps
		} else {
			i := 0
			for i < len(spec.ConfigMaps) && spec.ConfigMaps[i].Role != n.configMap.Role {
				i++
			}
			if i == len(spec.ConfigMaps) {
				if n.drop {
					continue
				}
				spec.ConfigMaps = append(spec.ConfigMaps, *n.configMap.DeepCopy())
				spec.ConfigMaps[i].Steps = nil
			}
			cm := &spec.ConfigMaps[i]
			if !n.drop {
				kept, old := n.configMap.DeepCopy(), *cm
				kept.Steps = old.Steps
				if kept.ContentSHA256 == "" {
					kept.ContentSHA256 = old.ContentSHA256
				}
				*cm = *kept
			}
			steps = &cm.Steps
		}
		if !putStep(steps, n) {
			over = append(over, n)
		}
	}
	configMaps := spec.ConfigMaps[:0]
	for _, cm := range spec.ConfigMaps {
		if len(cm.Steps) > 0 {
			configMaps = append(configMaps, cm)
		}
	}
	spec.ConfigMaps = configMaps
	// An entry left without a step (its only one was dropped) says nothing.
	kept := spec.Grants[:0]
	for _, g := range spec.Grants {
		if len(g.Steps) > 0 {
			kept = append(kept, g)
		}
	}
	spec.Grants = kept
	return over
}

// putStep puts the note's step into the list. false: the list already holds that step, finished.
func putStep(steps *[]campaignv1alpha1.AuditStep, n note) bool {
	s := n.step
	at := indexOfStep(*steps, s.Step)
	if n.drop {
		if at >= 0 && (*steps)[at].Outcome == "" {
			*steps = append((*steps)[:at], (*steps)[at+1:]...)
		}
		return true
	}
	// After a finished revocation the grant was given back. What follows is not stored, which keeps the object's size bounded.
	if r := indexOfStep(*steps, campaignv1alpha1.AuditStepRevoked); r >= 0 && (*steps)[r].Outcome != "" {
		switch s.Step {
		case campaignv1alpha1.AuditStepFailed, campaignv1alpha1.AuditStepRefused, campaignv1alpha1.AuditStepDenied:
			return false
		}
	}
	// The apiserver's answer that nothing was changed ends what was announced; a missing answer, or an error of the
	// server itself, does not say so.
	answered := s.Step == campaignv1alpha1.AuditStepRefused ||
		(s.Step == campaignv1alpha1.AuditStepFailed && s.StatusCode >= 400 && s.StatusCode < 500)
	if r := indexOfStep(*steps, campaignv1alpha1.AuditStepRevoked); answered && r >= 0 && (*steps)[r].Outcome == "" {
		*steps = append((*steps)[:r], (*steps)[r+1:]...)
		at = indexOfStep(*steps, s.Step)
	}
	switch {
	case at < 0:
		*steps = append(*steps, s)
	case (*steps)[at].Outcome == "", s.Step == campaignv1alpha1.AuditStepFailed && (*steps)[at].Delivery != "":
		(*steps)[at] = s
	default:
		return false
	}
	return true
}

// prune removes the failed attempts whose record is sent, where another step says how it went on. With that, and with what
// putStep does not take, an entry has at most five steps: failed, refused, then revoked or denied, held, and decided.
func prune(spec *campaignv1alpha1.AccessReviewAuditSpec) {
	for i := range spec.Grants {
		steps := &spec.Grants[i].Steps
		at := indexOfStep(*steps, campaignv1alpha1.AuditStepFailed)
		if at < 0 || (*steps)[at].Delivery == "" || len(*steps) == 1 {
			continue
		}
		*steps = append((*steps)[:at], (*steps)[at+1:]...)
	}
}

// waits says that a finished step is there whose record is not sent.
func waits(steps []campaignv1alpha1.AuditStep) bool {
	for _, s := range steps {
		if s.Outcome != "" && s.Delivery == "" {
			return true
		}
	}
	return false
}

func indexOfStep(steps []campaignv1alpha1.AuditStep, name string) int {
	for i := range steps {
		if steps[i].Step == name {
			return i
		}
	}
	return -1
}

// merge puts what is only in memory over what is stored.
func merge(stored, memory *campaignv1alpha1.AccessReviewAuditSpec) *campaignv1alpha1.AccessReviewAuditSpec {
	if memory == nil {
		return stored
	}
	out := stored.DeepCopy()
	var notes []note
	eachStep(memory, func(n note, _ string) { n.stored = true; notes = append(notes, n) })
	for _, n := range apply(out, notes) {
		// The step is in both. The same one: a delivery known in memory counts. Another one: the stored one stays.
		eachStepIn(out, n, func(s *campaignv1alpha1.AuditStep) {
			if s.Time.Equal(&n.step.Time) && s.Delivery == "" {
				s.Delivery = n.step.Delivery
			}
		})
	}
	return out
}

// eachStep calls fn for every step of spec, with the key of its entry.
func eachStep(spec *campaignv1alpha1.AccessReviewAuditSpec, fn func(n note, key string)) {
	for i := range spec.ConfigMaps {
		for _, s := range spec.ConfigMaps[i].Steps {
			fn(note{configMap: &spec.ConfigMaps[i], step: s}, spec.ConfigMaps[i].Role)
		}
	}
	for i := range spec.Grants {
		for _, s := range spec.Grants[i].Steps {
			fn(note{grant: &spec.Grants[i], step: s}, spec.Grants[i].ID)
		}
	}
}

// eachStepIn calls fn with the step of spec that the note is about, if it is there.
func eachStepIn(spec *campaignv1alpha1.AccessReviewAuditSpec, n note, fn func(*campaignv1alpha1.AuditStep)) {
	var steps []campaignv1alpha1.AuditStep
	if n.grant != nil {
		for i := range spec.Grants {
			if spec.Grants[i].ID == n.grant.ID {
				steps = spec.Grants[i].Steps
			}
		}
	} else {
		for i := range spec.ConfigMaps {
			if spec.ConfigMaps[i].Role == n.configMap.Role {
				steps = spec.ConfigMaps[i].Steps
			}
		}
	}
	if at := indexOfStep(steps, n.step.Step); at >= 0 {
		fn(&steps[at])
	}
}

// count says how many records a spec holds: finished, and accepted by the endpoint. A record that can never be sent is
// neither waiting nor sent. announced is the number of steps without an outcome yet.
func count(spec *campaignv1alpha1.AccessReviewAuditSpec) (finished, sent, waiting, announced int) {
	eachStep(spec, func(n note, _ string) {
		switch {
		case n.step.Outcome == "":
			announced++
			return
		case n.step.Delivery == campaignv1alpha1.AuditDeliverySent:
			sent++
		case n.step.Delivery == "":
			waiting++
		}
		finished++
	})
	return finished, sent, waiting, announced
}
