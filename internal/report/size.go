package report

import (
	"fmt"
	"sort"
	"strings"
)

// A report is one key of one ConfigMap, and the apiserver refuses a ConfigMap whose data is over 1 MiB. A
// campaign that has been reviewed and cannot write its report is the worst place to find that out, so the size of
// the finished report is estimated when the snapshot is taken, and a review that would not fit is refused then.
const (
	// MaxConfigMapBytes is the apiserver's limit on the data of a ConfigMap (keys and values together).
	MaxConfigMapBytes = 1 << 20

	// BudgetPercent is the share of that limit a review may be expected to use. The rest is the margin: for
	// what the estimate does not know (a longer comment than allowed for, an unusually long manual-action reason,
	// another binding that grants a revoked role, escapes in free text).
	BudgetPercent = 80

	// CommentAllowance is the length the estimate allows each grant's comment. The page writes none; the limit
	// on a comment is 256 characters, which the margin above does not cover for every grant at once.
	CommentAllowance = 128

	// reviewerAllowance stands in for the name of whoever decides a grant that has no assigned reviewer.
	reviewerAllowance = 64

	decidedAtLayout = "2006-01-02T15:04:05Z"
)

// Budget is the number of bytes the finished report of a review may be estimated at.
func Budget() int { return MaxConfigMapBytes / 100 * BudgetPercent }

// dataBytes is what the apiserver counts for the evidence key: its name and its payload.
func dataBytes(payload []byte) int { return len(EvidenceKey) + len(payload) }

// FitsConfigMap reports whether a payload can be the evidence key of a ConfigMap.
func FitsConfigMap(payload []byte) bool { return dataBytes(payload) <= MaxConfigMapBytes }

// worstCase turns a grant into the largest entry it could have in the report: decided by its reviewer, with a
// comment of the allowed length and the longest outcome.
func worstCase(g GrantRecord) EvidenceGrant {
	by := g.Reviewer
	if by == "" {
		by = strings.Repeat("x", reviewerAllowance)
	}
	return EvidenceGrant{
		GrantRecord: g,
		Decision:    "Revoke",
		ReviewedBy:  by,
		ReviewedAt:  decidedAtLayout,
		Comment:     strings.Repeat("x", CommentAllowance),
		Outcome:     OutcomeExpiredRevoked,
	}
}

// EstimateEvidenceBytes is the size of the report of the campaign in base (its title, description, reviewers and
// dates, as the controller will write them) if every one of grants is decided, with the allowances above.
func EstimateEvidenceBytes(base Evidence, grants []GrantRecord) (int, error) {
	e := base
	e.Summary = EvidenceSummary{TotalGrants: len(grants), ExpiredRevoked: len(grants), StillGranted: len(grants), NotConfirmed: len(grants)}
	e.RevocationCheck = &RevocationCheck{CheckedAt: decidedAtLayout, Note: RevocationNote, Unread: strings.Repeat("x", CommentAllowance)}
	e.Grants = make([]EvidenceGrant, 0, len(grants))
	for _, g := range grants {
		e.Grants = append(e.Grants, worstCase(g))
	}
	payload, _, err := e.Marshal()
	if err != nil {
		return 0, err
	}
	return dataBytes(payload), nil
}

// A SizeCheck is the outcome of checking a review against the budget.
type SizeCheck struct {
	// InScope is the number of grants the review would hold.
	InScope int
	// Estimate is the estimated size of its finished report, in bytes.
	Estimate int
	// Budget is what that estimate may be at most.
	Budget int
	// Fit is how many of the grants (in id order) fit in the budget.
	Fit int
}

// OK reports whether the whole review fits.
func (c SizeCheck) OK() bool { return c.InScope <= c.Fit }

// Message says it to the person who started the review.
func (c SizeCheck) Message() string {
	return fmt.Sprintf("this review has %d grants in scope, and the report that records it would be about %d KiB; "+
		"a report can hold about %d grants of this size (%d KiB at most, which leaves room for what the estimate cannot see). "+
		"Split the review into smaller ones: by namespaces, by who is reviewed (the subject kinds), or by taking the cluster-wide bindings in a review of their own",
		c.InScope, (c.Estimate+1023)/1024, c.Fit, (c.Budget+1023)/1024)
}

// CheckSize estimates the finished report of a review with these grants and says how many grants fit.
func CheckSize(base Evidence, grants []GrantRecord) (SizeCheck, error) {
	sorted := append([]GrantRecord(nil), grants...)
	sortByID(sorted)
	c := SizeCheck{InScope: len(sorted), Budget: Budget()}
	var err error
	if c.Estimate, err = EstimateEvidenceBytes(base, sorted); err != nil {
		return c, err
	}
	if c.Estimate <= c.Budget {
		c.Fit = len(sorted)
		return c, nil
	}
	// The estimate grows with every grant, so the largest prefix that fits is found by bisection.
	lo, hi := 0, len(sorted)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		n, err := EstimateEvidenceBytes(base, sorted[:mid])
		if err != nil {
			return c, err
		}
		if n <= c.Budget {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	c.Fit = lo
	return c, nil
}

func sortByID(g []GrantRecord) { sort.Slice(g, func(i, j int) bool { return g[i].ID < g[j].ID }) }
