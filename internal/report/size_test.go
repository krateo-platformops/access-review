package report

import (
	"fmt"
	"strings"
	"testing"
)

// grantOf builds the n-th grant of a review whose names are nameLen long: binding, namespace, subject and
// reviewer all at that length (a Kubernetes name is at most 253 characters, a namespace 63).
func grantOf(n, nameLen int) GrantRecord {
	pad := func(prefix string, max int) string {
		s := fmt.Sprintf("%s-%d-", prefix, n)
		if len(s) >= max {
			return s[:max]
		}
		return s + strings.Repeat("a", max-len(s))
	}
	ns := nameLen
	if ns > 63 {
		ns = 63
	}
	g := GrantRecord{
		BindingKind: "RoleBinding", Namespace: pad("ns", ns), Name: pad("rb", nameLen),
		RoleRef:     RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: pad("role", nameLen)},
		SubjectKind: "User", SubjectName: pad("user", nameLen), Reviewer: pad("reviewer", nameLen), ManagedBy: &ManagedBy{By: "Helm", Detail: "team-access"},
	}
	g.ID = GrantID(g.BindingKind, g.Namespace, g.Name, g.SubjectKind, g.SubjectNamespace, g.SubjectName)
	return g
}

func grantsOf(count, nameLen int) []GrantRecord {
	out := make([]GrantRecord, count)
	for i := range out {
		out[i] = grantOf(i, nameLen)
	}
	return out
}

func baseEvidence() Evidence {
	return Evidence{
		Campaign: "quarterly-review", Title: strings.Repeat("t", 120), Description: strings.Repeat("d", 400),
		Reviewers: []string{"carol", "erin", "frank"}, SnapshotAt: "2030-01-01T00:00:00Z", Deadline: "2030-02-01T00:00:00Z",
		OnExpiry: "Revoke", ClosedAt: "2030-02-01T00:00:05Z",
	}
}

// realEvidence is a report built the way the controller builds one, for grants that were all decided with a
// comment of commentLen characters, drawn from text that costs the most when written as JSON (a quote, a
// backslash, a control character and an HTML character each become several bytes) as often as escape is set to.
func realEvidence(grants []GrantRecord, commentLen int, escaped bool) []byte {
	e := baseEvidence()
	e.Summary = EvidenceSummary{TotalGrants: len(grants), Revoked: len(grants)}
	unit := "a"
	if escaped {
		unit = "<" // becomes \u003c: six bytes for one character
	}
	for _, g := range grants {
		e.Grants = append(e.Grants, EvidenceGrant{GrantRecord: g, Decision: "Revoke", ReviewedBy: g.Reviewer,
			ReviewedAt: "2030-01-05T10:00:00Z", Comment: strings.Repeat(unit, commentLen), Outcome: OutcomeRevoked})
	}
	payload, _, err := e.Marshal()
	if err != nil {
		panic(err)
	}
	return payload
}

// TestEstimateIsMeasuredNotGuessed: the estimate is at least the size of a real report whose comments are as long
// as the allowance, for short names and for names at the Kubernetes limits, and the grants that fit really fit.
func TestEstimateIsMeasuredNotGuessed(t *testing.T) {
	for _, nameLen := range []int{12, 40, 253} {
		grants := grantsOf(200, nameLen)
		real := len(realEvidence(grants, CommentAllowance, false))
		est, err := EstimateEvidenceBytes(baseEvidence(), grants)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("names of %3d characters: %5d bytes per grant in a real report (comment %d chars), the estimate says %5d (%d grants: real %d, estimate %d)",
			nameLen, real/200, CommentAllowance, est/200, 200, real, est)
		if est < real {
			t.Errorf("names %d: the estimate (%d) is below a real report (%d)", nameLen, est, real)
		}
		if est > real*13/10 {
			t.Errorf("names %d: the estimate (%d) is more than 30%% above a real report (%d); it would refuse reviews that fit", nameLen, est, real)
		}
	}
}

// TestBudgetKeepsRealReportsUnderTheLimit: whatever the check lets through, the report that is written is under
// the apiserver's limit with a clear margin for the comment length the estimate allows for, and under it for the
// longest comment the API accepts (256 characters) on every grant, and the first review refused is one that would not have fit with a full comment.
func TestBudgetKeepsRealReportsUnderTheLimit(t *testing.T) {
	for _, nameLen := range []int{12, 40, 253} {
		grants := grantsOf(5000, nameLen)
		c, err := CheckSize(baseEvidence(), grants)
		if err != nil {
			t.Fatal(err)
		}
		if c.OK() || c.Fit <= 0 || c.Fit >= len(grants) {
			t.Fatalf("names %d: %+v, want a review of 5000 grants refused with some that fit", nameLen, c)
		}
		// The check ordered the grants by id; take the same prefix.
		sorted := append([]GrantRecord(nil), grants...)
		sortByID(sorted)
		fit := sorted[:c.Fit]
		atAllowance := len(realEvidence(fit, CommentAllowance, false))
		atCap := len(realEvidence(fit, 256, false))
		escaped := len(realEvidence(fit, CommentAllowance, true))
		t.Logf("names of %3d characters: %4d grants fit (estimate %d of a budget of %d). Real report at those grants: %d bytes with comments at the allowance, %d at the 256-character cap, %d with escaped comments at the allowance; the limit is %d",
			nameLen, c.Fit, c.Estimate, c.Budget, atAllowance, atCap, escaped, MaxConfigMapBytes)
		if atAllowance > MaxConfigMapBytes*85/100 {
			t.Errorf("names %d: a real report at the allowance is %d bytes, within 15%% of the limit", nameLen, atAllowance)
		}
		if atCap > MaxConfigMapBytes {
			t.Errorf("names %d: a report with every comment at the 256-character cap is %d bytes, over the limit", nameLen, atCap)
		}
		// Comments made only of characters that JSON writes as six bytes (\u003c) on every grant can exceed the
		// limit: the estimate does not allow for that on purpose (it would refuse most reviews). The check made
		// when the report is written sees the real size and says so (TestEvidenceTooLargeIsStated, in the controller).
		_ = escaped
		// One grant more is over the budget: Fit is the largest prefix, not an arbitrary number.
		more, _ := EstimateEvidenceBytes(baseEvidence(), sorted[:c.Fit+1])
		if more <= c.Budget {
			t.Errorf("names %d: %d grants fit, but %d fit too (%d <= %d)", nameLen, c.Fit, c.Fit+1, more, c.Budget)
		}
	}
}

func TestCheckSizeSmallReviewFits(t *testing.T) {
	c, err := CheckSize(baseEvidence(), grantsOf(50, 253))
	if err != nil || !c.OK() || c.Fit != 50 || c.InScope != 50 {
		t.Fatalf("a review of 50 grants with long names: %+v, %v", c, err)
	}
	empty, err := CheckSize(baseEvidence(), nil)
	if err != nil || !empty.OK() {
		t.Fatalf("an empty review: %+v, %v", empty, err)
	}
}

func TestCheckSizeMessageSaysWhatToDo(t *testing.T) {
	c, _ := CheckSize(baseEvidence(), grantsOf(5000, 40))
	m := c.Message()
	for _, want := range []string{"5000 grants in scope", fmt.Sprintf("about %d grants", c.Fit), "Split the review into smaller ones", "by namespaces", "subject kinds", "cluster-wide bindings"} {
		if !strings.Contains(m, want) {
			t.Errorf("message %q lacks %q", m, want)
		}
	}
}

func TestFitsConfigMap(t *testing.T) {
	if !FitsConfigMap(make([]byte, MaxConfigMapBytes-len(EvidenceKey))) || FitsConfigMap(make([]byte, MaxConfigMapBytes-len(EvidenceKey)+1)) {
		t.Fatal("the limit is the key and the payload together, at exactly 1 MiB")
	}
}
