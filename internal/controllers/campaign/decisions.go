package campaign

import (
	"context"
	"fmt"
	"sort"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"github.com/krateo-platformops/audit"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// maxIgnored caps status.ignoredDecisions.
const maxIgnored = 50

// listDecisions reads the decisions of all campaigns, not from the cache.
func (e *external) listDecisions(ctx context.Context) ([]campaignv1alpha1.AccessReviewDecision, error) {
	var reader client.Reader = e.kube
	if e.nsReader != nil {
		reader = e.nsReader
	}
	list := &campaignv1alpha1.AccessReviewDecisionList{}
	if err := reader.List(ctx, list); err != nil {
		return nil, fmt.Errorf("cannot list access review decisions: %w", err)
	}
	return list.Items, nil
}

// olderDecisions says whether there are decisions with the campaign's name that were created before it.
func (e *external) olderDecisions(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign) (bool, error) {
	items, err := e.listDecisions(ctx)
	if err != nil {
		return false, err
	}
	for i := range items {
		if items[i].Spec.Campaign == cr.Name && items[i].CreationTimestamp.Before(&cr.CreationTimestamp) {
			return true, nil
		}
	}
	return false, nil
}

// reviewDecisions returns the decisions in effect for a campaign, by grant id, and a note for each decision
// that was read and not applied.
//
// Two sources, one rule each:
//   - AccessReviewDecision objects naming this campaign. These are what the portal writes. A decision counts
//     only if its grant is in the snapshot and its reviewedBy is the reviewer assigned to that grant (the
//     snapshot's `reviewer`): the admission policy makes reviewedBy the authenticated requester, so this is
//     "only the assigned reviewer's own decision counts". When the object was created is the time of the
//     decision (its creationTimestamp), never a client-written time. One created before the campaign was not
//     made on this review and does not count; the times are whole seconds, and the same second counts.
//   - spec.decisions on the campaign: applied as written. Writing there takes patch on the campaign, which
//     the chart does not grant to anyone but cluster administrators, and the same admission policy requires
//     reviewedBy to be the requester. An AccessReviewDecision for the same grant takes precedence.
//
// The objects are read with the uncached reader: a revocation is a side effect decided on this answer, and a
// lagging cache must not make an approved grant look undecided at a deadline with onExpiry=Revoke.
func (e *external) reviewDecisions(ctx context.Context, cr *campaignv1alpha1.AccessReviewCampaign, grants []report.GrantRecord) (map[string]campaignv1alpha1.ReviewDecision, []string, error) {
	out := decisionsByID(cr)
	// Which decision led to each grant's revocation, for the audit record (audit.go, decisionOf): only a decision
	// that is an object has one. Rebuilt on every read, so a decision that stops counting stops being the cause.
	e.decisionCauses = map[string]audit.CauseRef{}

	items, err := e.listDecisions(ctx)
	if err != nil {
		return nil, nil, err
	}

	byID := make(map[string]report.GrantRecord, len(grants))
	for _, g := range grants {
		byID[g.ID] = g
	}
	var ignored []string
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	for _, d := range items {
		if d.Spec.Campaign != cr.Name {
			continue
		}
		if d.CreationTimestamp.Before(&cr.CreationTimestamp) {
			ignored = append(ignored, fmt.Sprintf("%s: created before this review", d.Name))
			continue
		}
		g, ok := byID[d.Spec.GrantID]
		if !ok {
			ignored = append(ignored, fmt.Sprintf("%s: grant %s is not in the snapshot", d.Name, d.Spec.GrantID))
			continue
		}
		if g.Reviewer != "" && d.Spec.ReviewedBy != g.Reviewer {
			ignored = append(ignored, fmt.Sprintf("%s: decided by %s, grant assigned to %s", d.Name, d.Spec.ReviewedBy, g.Reviewer))
			continue
		}
		at := d.CreationTimestamp
		out[g.ID] = campaignv1alpha1.ReviewDecision{
			GrantID:    g.ID,
			Decision:   d.Spec.Decision,
			ReviewedBy: d.Spec.ReviewedBy,
			ReviewedAt: &at,
			Comment:    d.Spec.Comment,
		}
		e.decisionCauses[g.ID] = decisionCauseOf(&d)
	}
	e.decisions = out
	if len(ignored) > maxIgnored {
		ignored = ignored[:maxIgnored]
	}
	return out, ignored, nil
}
