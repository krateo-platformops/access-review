package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"
)

func TestGrantIDStableAndDistinct(t *testing.T) {
	a := GrantID("RoleBinding", "tenant-a", "viewer-mario", "User", "", "mario")
	again := GrantID("RoleBinding", "tenant-a", "viewer-mario", "User", "", "mario")
	if a != again {
		t.Fatalf("GrantID not deterministic: %q != %q", a, again)
	}
	if len(a) != 16 {
		t.Fatalf("GrantID length = %d, want 16", len(a))
	}
	// Each identity field participates: changing any one changes the id.
	variants := map[string]string{
		"bindingKind": GrantID("ClusterRoleBinding", "tenant-a", "viewer-mario", "User", "", "mario"),
		"namespace":   GrantID("RoleBinding", "tenant-b", "viewer-mario", "User", "", "mario"),
		"name":        GrantID("RoleBinding", "tenant-a", "viewer-gianni", "User", "", "mario"),
		"subjectKind": GrantID("RoleBinding", "tenant-a", "viewer-mario", "Group", "", "mario"),
		"subjectNs":   GrantID("RoleBinding", "tenant-a", "viewer-mario", "User", "kube-system", "mario"),
		"subjectName": GrantID("RoleBinding", "tenant-a", "viewer-mario", "User", "", "gianni"),
	}
	seen := map[string]string{a: "base"}
	for field, id := range variants {
		if prev, ok := seen[id]; ok {
			t.Errorf("GrantID collision: changing %s produced the same id as %s", field, prev)
		}
		seen[id] = field
	}
}

// GrantID must not be ambiguous across field boundaries: two different field
// splits that concatenate to the same string must still differ (the separator
// guards this).
func TestGrantIDFieldBoundaries(t *testing.T) {
	x := GrantID("RoleBinding", "a", "b", "User", "", "c")
	y := GrantID("RoleBinding", "a", "bUser", "", "", "c") // naive concat would collide
	if x == y {
		t.Fatalf("GrantID ambiguous across field boundaries: %q == %q", x, y)
	}
}

func sampleGrants() []GrantRecord {
	return []GrantRecord{
		{ID: GrantID("RoleBinding", "tenant-a", "editors", "Group", "", "team-a"), BindingKind: "RoleBinding", Namespace: "tenant-a", Name: "editors", RoleRef: RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "edit"}, SubjectKind: "Group", SubjectName: "team-a", Reviewer: "alice"},
		{ID: GrantID("ClusterRoleBinding", "", "org-admins", "User", "", "root"), BindingKind: "ClusterRoleBinding", Name: "org-admins", RoleRef: RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}, SubjectKind: "User", SubjectName: "root", Reviewer: "bob"},
		{ID: GrantID("RoleBinding", "tenant-a", "viewer-mario", "User", "", "mario"), BindingKind: "RoleBinding", Namespace: "tenant-a", Name: "viewer-mario", RoleRef: RoleRef{Kind: "ClusterRole", Name: "view"}, SubjectKind: "User", SubjectName: "mario", Reviewer: "alice"},
	}
}

func TestMarshalGrantsDeterministicAndRoundTrips(t *testing.T) {
	grants := sampleGrants()

	// Input order must not affect the serialized payload (sorted by id).
	shuffled := []GrantRecord{grants[2], grants[0], grants[1]}
	p1, err := MarshalGrants(grants)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := MarshalGrants(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if string(p1) != string(p2) {
		t.Fatalf("MarshalGrants not order-independent:\n%s\n---\n%s", p1, p2)
	}

	// Round-trips.
	back, err := UnmarshalGrants(p1)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]GrantRecord(nil), grants...)
	// expected order is sorted-by-id
	for i := 0; i < len(want); i++ {
		for j := i + 1; j < len(want); j++ {
			if want[j].ID < want[i].ID {
				want[i], want[j] = want[j], want[i]
			}
		}
	}
	if !reflect.DeepEqual(back, want) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", back, want)
	}
}

func TestEvidenceMarshalChecksumAndDeterminism(t *testing.T) {
	grants := sampleGrants()
	ev := &Evidence{
		Campaign:   "q1-review",
		Reviewers:  []string{"alice", "bob"},
		OnExpiry:   "Keep",
		SnapshotAt: "2026-10-28T00:00:00Z",
		ClosedAt:   "2026-10-28T10:00:00Z",
		Summary:    EvidenceSummary{TotalGrants: 3, Kept: 2, Revoked: 1},
	}
	for _, g := range grants {
		ev.Grants = append(ev.Grants, EvidenceGrant{GrantRecord: g, Outcome: OutcomeKept})
	}

	payload, sha, err := ev.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	// The returned checksum is exactly sha256(payload) — the tamper-evidence contract.
	want := sha256.Sum256(payload)
	if sha != hex.EncodeToString(want[:]) {
		t.Fatalf("checksum does not match payload: got %s, want %s", sha, hex.EncodeToString(want[:]))
	}

	// Re-marshalling the same evidence (grants already sorted) is byte-identical
	// and yields the same checksum — a reader can recompute and verify.
	payload2, sha2, err := ev.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != string(payload2) || sha != sha2 {
		t.Fatalf("Evidence.Marshal not deterministic across calls")
	}

	// Payload is valid JSON and its grants are sorted by id.
	var decoded Evidence
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	for i := 1; i < len(decoded.Grants); i++ {
		if decoded.Grants[i-1].ID > decoded.Grants[i].ID {
			t.Fatalf("evidence grants not sorted by id at %d", i)
		}
	}
}

// Reordering the input grants must not change the evidence payload or its
// checksum — otherwise the sha256 would not be a stable audit anchor.
func TestEvidenceChecksumOrderIndependent(t *testing.T) {
	grants := sampleGrants()
	mk := func(gs []GrantRecord) (string, string) {
		ev := &Evidence{Campaign: "c", Reviewers: []string{"alice"}, OnExpiry: "Keep", SnapshotAt: "t", ClosedAt: "t"}
		for _, g := range gs {
			ev.Grants = append(ev.Grants, EvidenceGrant{GrantRecord: g, Outcome: OutcomeKept})
		}
		p, s, err := ev.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return string(p), s
	}
	p1, s1 := mk(grants)
	p2, s2 := mk([]GrantRecord{grants[2], grants[0], grants[1]})
	if p1 != p2 || s1 != s2 {
		t.Fatalf("evidence checksum depends on input order: %s vs %s", s1, s2)
	}
}
