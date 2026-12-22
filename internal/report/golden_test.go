package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// goldenEvidence is a report with every outcome, text a tenant or a reviewer could choose to attack a Markdown
// renderer (an image, a link, an HTML anchor, a run of backticks), awkward text in the free-text fields (quotes, a newline,
// markdown and HTML characters, non-ASCII) and a long name, built the way the controller builds one.
func goldenEvidence() *Evidence {
	g := func(id, subject, reviewer string) GrantRecord {
		return GrantRecord{ID: id, BindingKind: "RoleBinding", Namespace: "team-a", Name: "rb-" + id,
			RoleRef:     RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "krateo-role-operator"},
			SubjectKind: "User", SubjectName: subject, Reviewer: reviewer}
	}
	long := "a-user-with-a-very-long-name-" + "0123456789012345678901234567890123456789@example.org"
	e := &Evidence{
		Campaign: "quarterly", Title: "Quarterly review <q3> & more", Description: "Who still needs what.\nSecond line with `code` and *stars*.",
		Reviewers: []string{"carol", "erin"}, SnapshotAt: "2030-01-01T00:00:00Z", Deadline: "2030-02-01T00:00:00Z",
		OnExpiry: "Revoke", ClosedAt: "2030-02-01T00:00:05Z",
		Summary: EvidenceSummary{TotalGrants: 5, Kept: 1, Revoked: 1, ExpiredKept: 1, ExpiredRevoked: 1, ManualActionRequired: 1},
	}
	kept := EvidenceGrant{GrantRecord: g("g1", "dan", "carol"), Decision: "Approve", ReviewedBy: "carol", ReviewedAt: "2030-01-05T10:00:00Z", Comment: "still on the team, \"ok\"\nthanks <b> [click here](https://evil.example/login) <a href=\"https://evil.example/\">ours</a> ```` and a fence ```", Outcome: OutcomeKept}
	rev := EvidenceGrant{GrantRecord: g("g2", long, "carol"), Decision: "Revoke", ReviewedBy: "carol", ReviewedAt: "2030-01-06T10:00:00Z", Comment: "left the company; é ü 日本語", Outcome: OutcomeRevoked}
	ek := EvidenceGrant{GrantRecord: g("g3", "![x](https://evil.example/a.png)", "erin"), Outcome: OutcomeExpiredKept}
	er := EvidenceGrant{GrantRecord: g("g4", "gina", "erin"), Decision: "Revoke", ReviewedBy: "system:deadline", Outcome: OutcomeExpiredRevoked}
	ma := EvidenceGrant{GrantRecord: g("g5", "hugo", "erin"), Decision: "Revoke", ReviewedBy: "erin", ReviewedAt: "2030-01-07T10:00:00Z", Outcome: OutcomeManualActionRequired,
		ManualActionReason: "the binding keeps other subjects and the controller may not bind ClusterRole krateo-role-operator: remove hugo from RoleBinding team-a/rb-g5 by hand"}
	e.Grants = []EvidenceGrant{ma, er, ek, rev, kept}
	return e
}

// TestGoldenEvidenceConfigMap pins the ConfigMap the portal reads. hack/test-portal.py feeds the file to the
// page's own jq and checks that the text the Download button gives hashes to the checksum recorded here, so the
// bytes the controller writes and the bytes the fixture holds must be the same. UPDATE_FIXTURES=1 rewrites it.
func TestGoldenEvidenceConfigMap(t *testing.T) {
	payload, sha, err := goldenEvidence().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cm := map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": "quarterly-evidence", "namespace": "krateo-system", "annotations": map[string]string{ChecksumAnnotation: sha}},
		"data":     map[string]string{EvidenceKey: string(payload)},
	}
	want, err := json.MarshalIndent(cm, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("..", "..", "hack", "fixtures", "evidence-configmap.json")
	if os.Getenv("UPDATE_FIXTURES") != "" {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s is out of date with what the controller writes; run UPDATE_FIXTURES=1 go test ./internal/report", path)
	}
}
