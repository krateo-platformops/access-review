//go:build integration

package campaign

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/report"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// What the largest review the size check allows may use of the store's limit, whatever the length of its names.
const (
	statusPercent = 90
	auditPercent  = 75
)

func padded(prefix string, i, n int) string {
	s := fmt.Sprintf("%s%d", prefix, i)
	return s + strings.Repeat("x", max(0, n-len(s)))
}

// TestLargestReviewFitsTheStore writes, to a real apiserver, a campaign and its AccessReviewAudit in the heaviest case: as
// many grants as the size check allows, every one revoked, every change refused by the apiserver, every comment as long as
// the definition allows, and every grant with all the steps an entry can have (records.go, prune), once waiting and once sent.
// Both must be stored, complete, with room to spare.
func TestLargestReviewFitsTheStore(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{crdDir(t)}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	kube, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	n := 0
	newObject := func(kind string, spec map[string]any) *unstructured.Unstructured {
		n++
		name := fmt.Sprintf("m%d", n)
		if c, ok := spec["campaign"].(map[string]any); ok {
			c["name"] = name
		}
		return &unstructured.Unstructured{Object: map[string]any{"apiVersion": campaignv1alpha1.SchemeGroupVersion.String(), "kind": kind,
			"metadata": map[string]any{"name": name}, "spec": spec}}
	}
	campaignSpec := func(decisions []any) map[string]any {
		s := map[string]any{"scope": map[string]any{}, "reviewers": []any{map[string]any{"name": "r"}}, "deadline": "2099-12-31T23:59:59Z"}
		if decisions != nil {
			s["decisions"] = decisions
		}
		return s
	}
	putStatus := func(decisions []any, status map[string]any) (*unstructured.Unstructured, error) {
		u := newObject("AccessReviewCampaign", campaignSpec(decisions))
		if err := kube.Create(ctx, u); err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = kube.Delete(ctx, u) })
		u.Object["status"] = status
		return u, kube.Status().Update(ctx, u)
	}

	// The limit: the longest status text the store takes.
	limit, refused := 1_000_000, 4_000_000
	for refused-limit > 4000 {
		mid := (limit + refused) / 2
		if _, err := putStatus(nil, map[string]any{"blockedReason": strings.Repeat("x", mid)}); err == nil {
			limit = mid
		} else {
			refused = mid
		}
	}
	if limit == 1_000_000 {
		t.Fatal("control: the store took no text at all")
	}
	t.Logf("MEASURED the store takes %d bytes and refuses %d", limit, refused)

	// check reads the object back and compares its size, managedFields included, with the limit.
	check := func(what string, u *unstructured.Unstructured, percent int, field ...string) {
		t.Helper()
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(u.GroupVersionKind())
		if err := kube.Get(ctx, client.ObjectKeyFromObject(u), got); err != nil {
			t.Fatal(err)
		}
		if len(got.GetManagedFields()) == 0 {
			t.Fatal("control: no managedFields in the object read back")
		}
		sent, _, _ := unstructured.NestedSlice(u.Object, field...)
		stored, _, _ := unstructured.NestedSlice(got.Object, field...)
		a, _ := json.Marshal(sent)
		b, _ := json.Marshal(stored)
		if len(sent) == 0 || string(a) != string(b) {
			t.Errorf("%s: %v is not stored as it was sent (%d of %d bytes)", what, field, len(b), len(a))
		}
		all, _ := json.Marshal(got.Object)
		t.Logf("MEASURED %s: %d bytes = %.1f%% of the limit", what, len(all), float64(len(all))*100/float64(limit))
		if len(all)*100 > limit*percent {
			t.Errorf("%s: %d%% of the store's limit, want at most %d%%", what, len(all)*100/limit, percent)
		}
	}

	base := report.Evidence{Campaign: "m", Title: "t", Reviewers: []string{"r"}, OnExpiry: "Keep", SnapshotAt: "2030-01-01T00:00:00Z", ClosedAt: "2030-01-05T10:00:00Z", Deadline: "2030-01-05T10:00:00Z"}
	for _, length := range []int{5, 12, 40, 253} {
		var grants []report.GrantRecord
		for i := range 5000 {
			g := report.GrantRecord{BindingKind: "RoleBinding", Namespace: padded("n", i%50, min(length, 63)), Name: padded("b", i, length),
				RoleRef:     report.RoleRef{APIGroup: rbacAPIGroup, Kind: "ClusterRole", Name: padded("r", i%6, length)},
				SubjectKind: "User", SubjectName: padded("u", i, length), Reviewer: padded("v", i%5, length), ManagedBy: &report.ManagedBy{}}
			g.ID = report.GrantID(g.BindingKind, g.Namespace, g.Name, g.SubjectKind, "", g.SubjectName)
			grants = append(grants, g)
		}
		c, err := report.CheckSize(base, grants)
		if err != nil || c.OK() {
			t.Fatalf("control: the size check allows all of them: %+v %v", c, err)
		}
		grants = grants[:c.Fit]

		const uid, at = "01234567-89ab-cdef-0123-456789abcdef", "2030-01-05T10:00:00.123456Z"
		campaignName := strings.Repeat("c", min(length, 236))
		var ids, actions, decisions, entries []any
		for _, g := range grants {
			ids = append(ids, g.ID)
			answer := fmt.Sprintf("rolebindings.rbac.authorization.k8s.io %q is forbidden: user \"system:serviceaccount:krateo-system:access-review-controller\" (groups=[\"system:serviceaccounts\" \"system:serviceaccounts:krateo-system\" \"system:authenticated\"]) is attempting to grant RBAC permissions not currently held", g.Name)
			actions = append(actions, map[string]any{"grantID": g.ID, "bindingKind": g.BindingKind, "namespace": g.Namespace, "name": g.Name,
				"roleKind": g.RoleRef.Kind, "roleName": g.RoleRef.Name, "subjectKind": g.SubjectKind, "subjectName": g.SubjectName,
				"reason": fmt.Sprintf("the apiserver refused to update %s %s/%s: %s Remove the subject from the binding by hand, or grant the controller bind on %s %q.", g.BindingKind, g.Namespace, g.Name, answer, g.RoleRef.Kind, g.RoleRef.Name)})
			decisions = append(decisions, map[string]any{"grantID": g.ID, "decision": "Revoke", "reviewedBy": g.Reviewer, "reviewedAt": "2030-01-05T10:00:00Z", "comment": strings.Repeat("c", 256)})
			step := func(name, outcome string, code int64) map[string]any {
				s := map[string]any{"step": name, "time": at, "verb": "update", "outcome": outcome}
				if code != 0 {
					s["statusCode"] = code
				}
				return s
			}
			// A grant still held after its revocation has the step held, never refused too: what is refused is left to a person.
			entries = append(entries, map[string]any{
				"id":       g.ID,
				"binding":  map[string]any{"kind": g.BindingKind, "namespace": g.Namespace, "name": g.Name, "uid": uid, "resourceVersion": "1234567890"},
				"subject":  map[string]any{"kind": g.SubjectKind, "name": g.SubjectName},
				"decision": map[string]any{"value": "revoke", "by": "person", "person": g.Reviewer, "name": campaignName + "-" + g.ID, "uid": uid, "generation": int64(1)},
				"preview":  false,
				"steps":    []any{step("failed", "failure", 500), step("refused", "failure", 403), step("revoked", "success", 0), step("decided", "success", 0)},
			})
		}
		what := fmt.Sprintf("names of %d, %d grants", length, len(grants))

		u, err := putStatus(decisions, map[string]any{"phase": "Closed", "manualActions": actions, "refusedRevocations": ids})
		if err != nil {
			t.Errorf("campaign, %s: the store refuses it: %v", what, err)
		} else {
			check("campaign, "+what, u, statusPercent, "status", "manualActions")
		}
		// Every grant revoked twice, and held again after the close through a binding with names as long.
		var held []any
		for _, g := range grants {
			held = append(held, map[string]any{"grantID": g.ID, "since": "2030-01-05T10:00:00Z", "bindingKind": g.BindingKind, "namespace": g.Namespace, "name": g.Name,
				"managedBy": map[string]any{"by": strings.Repeat("m", 63), "detail": strings.Repeat("d", 128)}})
		}
		u, err = putStatus(decisions, map[string]any{"phase": "Closed", "appliedRevocations": ids, "repeatedRevocations": ids, "laterLook": map[string]any{"at": "2030-01-05T10:00:00Z", "heldAgain": held}})
		if err != nil {
			t.Errorf("campaign held again, %s: the store refuses it: %v", what, err)
		} else {
			check("campaign held again, "+what, u, statusPercent, "status", "laterLook", "heldAgain")
		}

		a := newObject("AccessReviewAudit", map[string]any{"campaign": map[string]any{"uid": uid}, "grants": entries})
		a.SetFinalizers([]string{campaignv1alpha1.AuditFinalizer})
		if err := kube.Create(ctx, a); err != nil {
			t.Errorf("audit object, %s: the store refuses it: %.200v", what, err)
			continue
		}
		check("audit object, "+what, a, auditPercent, "spec", "grants")

		// The same with every record sent. One write marks 256 of them, so the failed steps that are sent go while others wait;
		// all four at once is more than the object ever holds.
		for _, x := range entries {
			for _, s := range x.(map[string]any)["steps"].([]any) {
				s.(map[string]any)["delivery"] = campaignv1alpha1.AuditDeliverySent
			}
		}
		a = newObject("AccessReviewAudit", map[string]any{"campaign": map[string]any{"uid": uid}, "grants": entries})
		a.SetFinalizers([]string{campaignv1alpha1.AuditFinalizer})
		if err := kube.Create(ctx, a); err != nil {
			t.Errorf("audit object with every record sent, %s: the store refuses it: %.200v", what, err)
			continue
		}
		check("audit object with every record sent, "+what, a, auditPercent, "spec", "grants")
	}
}
