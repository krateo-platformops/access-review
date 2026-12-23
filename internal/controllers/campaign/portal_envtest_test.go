//go:build integration

// The portal's write path against a real apiserver with RBAC on and the real CRD installed.
//
// The portal submits every write as the signed-in person. This renders the chart, applies the RBAC it ships,
// and then, impersonating an administrator and a tenant user:
//   - runs the Start review form's own payload expression (the one in the rendered Form, through jq) and
//     creates the campaign it produces: the administrator succeeds, the tenant is Forbidden;
//   - runs the Approve and Revoke actions' own payload expressions and creates the AccessReviewDecision they
//     build: the administrator succeeds (and the CRD accepts what the page builds), the tenant is Forbidden;
//   - with the chart's admission policy applied: a spoofed reviewedBy is denied, the genuine one is allowed, a
//     second decision on the same grant is refused, and many decisions created at once all survive;
//   - the controller counts a decision only from the reviewer assigned to the grant;
//   - reads the snapshot ConfigMap in the storage namespace, and nothing else there.
package campaign

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	campaignv1alpha1 "github.com/krateo-platformops/access-review/apis/campaign/v1alpha1"
	"github.com/krateo-platformops/access-review/internal/chartrender"
	"github.com/krateo-platformops/access-review/internal/report"
	plumbingevent "github.com/krateo-platformops/plumbing/kubeutil/event"
	"github.com/krateo-platformops/provider-runtime/pkg/logging"
	authzv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
	"time"
)

var campaignGVK = schema.GroupVersionKind{Group: "accessreview.krateo.io", Version: "v1alpha1", Kind: "AccessReviewCampaign"}

// renderedWidget returns the rendered widget (or any object) of this kind and name.
func renderedWidget(t *testing.T, manifest, kind, name string) map[string]any {
	t.Helper()
	for _, doc := range strings.Split(manifest, "\n---") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil || o == nil {
			continue
		}
		md, _ := o["metadata"].(map[string]any)
		if o["kind"] == kind && md["name"] == name {
			return o
		}
	}
	t.Fatalf("%s %s not rendered", kind, name)
	return nil
}

// override returns the value expression of the payloadToOverride entry `name` of the first rest action
// of a rendered Form or Table, or of the action with id.
func override(t *testing.T, w map[string]any, actionID, name string) string {
	t.Helper()
	wd := w["spec"].(map[string]any)["widgetData"].(map[string]any)
	for _, a := range wd["actions"].(map[string]any)["rest"].([]any) {
		am := a.(map[string]any)
		if am["id"] != actionID {
			continue
		}
		for _, o := range am["payloadToOverride"].([]any) {
			om := o.(map[string]any)
			if om["name"] == name {
				return om["value"].(string)
			}
		}
	}
	t.Fatalf("no override %q on action %q", name, actionID)
	return ""
}

// jq evaluates a snowplow `${ ... }` expression over input with the jq binary.
func jq(t *testing.T, expr string, input any) any {
	t.Helper()
	jqBin, err := exec.LookPath("jq")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("jq is required in CI")
		}
		t.Skip("jq not on PATH")
	}
	expr = strings.TrimSpace(expr)
	expr = strings.TrimSuffix(strings.TrimPrefix(expr, "${"), "}")
	in, _ := json.Marshal(input)
	cmd := exec.Command(jqBin, "-c", expr)
	cmd.Stdin = bytes.NewReader(in)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("jq %q: %v: %s", expr, err, errb.String())
	}
	var v any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil {
		t.Fatalf("jq output %q: %v", out.String(), err)
	}
	return v
}

func asUser(t *testing.T, cfg *rest.Config, scheme *runtime.Scheme, user string, groups ...string) client.Client {
	t.Helper()
	c := rest.CopyConfig(cfg)
	c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:authenticated")}
	cl, err := client.New(c, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func TestCampaign_EnvtestAdminPortalGrants(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; skipping envtest integration test (run `make test-integration`)")
	}
	manifest, err := chartrender.Render("--set", "portal.enabled=true")
	if errors.Is(err, chartrender.ErrNoHelm) {
		t.Fatal("helm is required: this test applies the RBAC the chart renders")
	}
	if err != nil {
		t.Fatal(err)
	}
	root, err := chartrender.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}

	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join(root, "crds")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, authzv1.AddToScheme, campaignv1alpha1.SchemeBuilder.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	superuser, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := superuser.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: chartrender.Namespace}}); err != nil {
		t.Fatal(err)
	}

	// Apply the RBAC the chart ships, exactly as rendered.
	o, err := chartrender.Parse(manifest)
	if err != nil {
		t.Fatal(err)
	}
	// Namespaces first, as a real install orders them: a namespaced object is refused in a namespace that is not there.
	for i := range o.Namespaces {
		mustCreate(ctx, t, superuser, &o.Namespaces[i])
	}
	for i := range o.ClusterRoles {
		mustCreate(ctx, t, superuser, &o.ClusterRoles[i])
	}
	for i := range o.ClusterRoleBindings {
		mustCreate(ctx, t, superuser, &o.ClusterRoleBindings[i])
	}
	for i := range o.Roles {
		mustCreate(ctx, t, superuser, &o.Roles[i])
	}
	for i := range o.RoleBindings {
		mustCreate(ctx, t, superuser, &o.RoleBindings[i])
	}

	// The admission policies the chart ships, exactly as rendered.
	applyAdmission(ctx, t, cfg, manifest)

	alice := asUser(t, cfg, scheme, "alice", "admins")
	erin := asUser(t, cfg, scheme, "erin", "admins")
	bob := asUser(t, cfg, scheme, "bob", "tenant-acme")

	campaign := func(name string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(campaignGVK)
		u.SetName(name)
		return u
	}

	// --- Start review: the form's own payload, built by its own expressions. ---
	form := renderedWidget(t, manifest, "Form", "access-reviews-start")
	input := map[string]any{"json": map[string]any{
		"name": "quarterly", "title": "Quarterly", "description": "Re-certify",
		"namespaces": []string{"tenant-a"}, "includeClusterRoleBindings": true,
		"subjectKinds": []string{"User", "Group"}, "reviewers": []string{"carol"},
		"deadline": "2030-01-01T00:00:00Z", "onExpiry": "Revoke",
	}}
	metaV := jq(t, override(t, form, "start-review", "metadata"), input)
	specV := jq(t, override(t, form, "start-review", "spec"), input)
	body := map[string]any{"apiVersion": "accessreview.krateo.io/v1alpha1", "kind": "AccessReviewCampaign", "metadata": metaV, "spec": specV}
	raw, _ := json.Marshal(body)

	create := func(c client.Client) error {
		u := &unstructured.Unstructured{}
		if err := u.UnmarshalJSON(raw); err != nil {
			t.Fatal(err)
		}
		return c.Create(ctx, u)
	}
	if err := create(bob); !apierrors.IsForbidden(err) {
		t.Fatalf("a tenant user creating a campaign: want Forbidden, got %v", err)
	}
	if err := create(alice); err != nil {
		t.Fatalf("an admin creating the campaign the form builds: %v", err)
	}
	got := campaign("quarterly")
	if err := alice.Get(ctx, client.ObjectKeyFromObject(got), got); err != nil {
		t.Fatalf("admin get: %v", err)
	}
	if sn, _, _ := unstructured.NestedString(got.Object, "spec", "storageNamespace"); sn != chartrender.Namespace {
		t.Fatalf("storageNamespace = %q, want the chart's %q", sn, chartrender.Namespace)
	}
	if err := bob.Get(ctx, client.ObjectKeyFromObject(got), campaign("quarterly")); !apierrors.IsForbidden(err) {
		t.Fatalf("a tenant user reading a campaign: want Forbidden, got %v", err)
	}

	// An untouched form (empty arrays, no deadline) still makes a valid campaign: all namespaces, User+Group.
	minimal := map[string]any{"json": map[string]any{"name": "minimal", "namespaces": []string{}, "subjectKinds": []string{}, "reviewers": []string{"carol"}}}
	body["metadata"] = jq(t, override(t, form, "start-review", "metadata"), minimal)
	body["spec"] = jq(t, override(t, form, "start-review", "spec"), minimal)
	raw, _ = json.Marshal(body)
	if err := create(alice); err != nil {
		t.Fatalf("an admin creating the minimal campaign: %v", err)
	}

	// --- Approve and Revoke: the actions' own payload, POSTed as a new AccessReviewDecision. ---
	grants := renderedWidget(t, manifest, "Table", "access-review-grants-pending")
	decisionGVK := schema.GroupVersionKind{Group: "accessreview.krateo.io", Version: "v1alpha1", Kind: "AccessReviewDecision"}
	build := func(action, grantID, me string) *unstructured.Unstructured {
		cells := map[string]any{"json": map[string]any{"campaignName": "quarterly", "grantId": grantID, "me": me}}
		name := jq(t, override(t, grants, action, "metadata.name"), cells)
		spec := jq(t, override(t, grants, action, "spec"), cells)
		u := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": name}, "spec": spec}}
		u.SetGroupVersionKind(decisionGVK)
		return u
	}
	// The static payload names the kind, as the action sends it.
	pl := actionPayload(t, grants, "approve")
	if pl["kind"] != "AccessReviewDecision" || pl["apiVersion"] != "accessreview.krateo.io/v1alpha1" {
		t.Fatalf("action payload = %v", pl)
	}

	if err := bob.Create(ctx, build("approve", "g1", "bob")); !apierrors.IsForbidden(err) {
		t.Fatalf("a tenant user deciding: want Forbidden, got %v", err)
	}
	// Wait until the admission policy is enforcing, with a dry run so nothing is stored.
	waitDenied(ctx, t, alice, build("approve", "g1", "carol"))
	// A spoofed reviewedBy: alice sends carol's name.
	if err := alice.Create(ctx, build("approve", "g1", "carol")); err == nil || !strings.Contains(err.Error(), "spec.reviewedBy must be the authenticated requester") {
		t.Fatalf("a spoofed reviewedBy: want the admission denial, got %v", err)
	}
	// The genuine one.
	if err := alice.Create(ctx, build("approve", "g1", "alice")); err != nil {
		t.Fatalf("admin Approve as herself: %v", err)
	}
	// The same grant again, by anyone: refused as existing, not overwritten.
	if err := erin.Create(ctx, build("revoke", "g1", "erin")); !apierrors.IsAlreadyExists(err) {
		t.Fatalf("a second decision on a decided grant: want AlreadyExists, got %v", err)
	}
	// A name that is not <campaign>-<grantID>.
	bad := build("revoke", "g9", "alice")
	bad.SetName("something-else")
	if err := alice.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "metadata.name must be spec.campaign and spec.grantID") {
		t.Fatalf("a mis-named decision: want the admission denial, got %v", err)
	}
	// Decisions are never changed or removed by an admin.
	d1 := &unstructured.Unstructured{}
	d1.SetGroupVersionKind(decisionGVK)
	if err := alice.Get(ctx, types.NamespacedName{Name: "quarterly-g1"}, d1); err != nil {
		t.Fatalf("admin reading her decision: %v", err)
	}
	_ = unstructured.SetNestedField(d1.Object, "Revoke", "spec", "decision")
	if err := alice.Update(ctx, d1); !apierrors.IsForbidden(err) {
		t.Fatalf("an admin changing a decision: want Forbidden, got %v", err)
	}
	if err := alice.Delete(ctx, d1); !apierrors.IsForbidden(err) {
		t.Fatalf("an admin deleting a decision: want Forbidden, got %v", err)
	}
	// A decision is not written into the campaign by an admin any more.
	patch := []byte(`{"spec":{"decisions":[{"grantID":"g5","decision":"Revoke","reviewedBy":"alice"}]}}`)
	if err := alice.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, patch)); !apierrors.IsForbidden(err) {
		t.Fatalf("an admin patching the campaign: want Forbidden, got %v", err)
	}

	// Many decisions at once, from two reviewers, on different grants: every one survives. (A merge patch of
	// spec.decisions loses all but the last of a burst like this.)
	const n = 24
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			who, c := "alice", alice
			if i%2 == 1 {
				who, c = "erin", erin
			}
			errs[i] = c.Create(ctx, build("revoke", fmt.Sprintf("c%02d", i), who))
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent decision %d: %v", i, err)
		}
	}
	all := &unstructured.UnstructuredList{}
	all.SetGroupVersionKind(schema.GroupVersionKind{Group: "accessreview.krateo.io", Version: "v1alpha1", Kind: "AccessReviewDecisionList"})
	if err := alice.List(ctx, all); err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != n+1 {
		t.Fatalf("%d decisions stored, want %d concurrent + the first", len(all.Items), n)
	}

	// A decision written into the campaign by someone who may (a cluster administrator): reviewedBy must be
	// the requester there too.
	dave := asUser(t, cfg, scheme, "dave", "system:masters")
	spoof := []byte(`{"spec":{"decisions":[{"grantID":"g5","decision":"Revoke","reviewedBy":"carol"}]}}`)
	if err := dave.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, spoof)); err == nil || !strings.Contains(err.Error(), "reviewedBy equal to the requester") {
		t.Fatalf("a spoofed decision written into the campaign: want the admission denial, got %v", err)
	}
	own := []byte(`{"spec":{"decisions":[{"grantID":"g5","decision":"Revoke","reviewedBy":"dave"}]}}`)
	if err := dave.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, own)); err != nil {
		t.Fatalf("a genuine decision written into the campaign: %v", err)
	}
	// ...and an unrelated update that leaves the existing decision as it is is not blocked by it.
	label := []byte(`{"metadata":{"labels":{"touched":"yes"}}}`)
	if err := alice.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, label)); !apierrors.IsForbidden(err) {
		t.Fatalf("(alice has no patch on campaigns) got %v", err)
	}
	if err := dave.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, label)); err != nil {
		t.Fatalf("an update that keeps the existing decision: %v", err)
	}

	// --- The controller counts only the assigned reviewer's decision. ---
	e := &external{kube: superuser, log: logging.NewNopLogger(), rec: plumbingevent.NewNopRecorder(), now: time.Now}
	cr := &campaignv1alpha1.AccessReviewCampaign{ObjectMeta: metav1.ObjectMeta{Name: "quarterly"}}
	snapshot := []report.GrantRecord{
		{ID: "g1", Reviewer: "alice"},  // alice's own decision: counts
		{ID: "c01", Reviewer: "alice"}, // decided by erin, who is an admin but not the assigned reviewer: ignored
		{ID: "c00", Reviewer: "alice"}, // decided by alice: counts
	}
	got2, ignored, err := e.reviewDecisions(ctx, cr, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got2["g1"].ReviewedBy != "alice" || got2["c00"].ReviewedBy != "alice" {
		t.Fatalf("assigned reviewer's decisions = %+v", got2)
	}
	if _, ok := got2["c01"]; ok {
		t.Fatal("erin's decision on a grant assigned to alice was applied")
	}
	foundErin := false
	for _, ig := range ignored {
		if strings.Contains(ig, "quarterly-c01: decided by erin, grant assigned to alice") {
			foundErin = true
		}
	}
	if !foundErin {
		t.Fatalf("ignored = %v, want a note for erin's decision on c01", ignored)
	}
	if got2["g1"].ReviewedAt == nil || got2["g1"].ReviewedAt.IsZero() {
		t.Fatal("reviewedAt must be the object's creation time")
	}

	// --- What an admin must NOT be able to do, and what a tenant can reach. ---
	denied := func(c client.Client, user string, groups []string, verb, group, resource, ns string) bool {
		sar := &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{User: user, Groups: groups,
			ResourceAttributes: &authzv1.ResourceAttributes{Group: group, Resource: resource, Verb: verb, Namespace: ns}}}
		if err := superuser.Create(ctx, sar); err != nil {
			t.Fatal(err)
		}
		return !sar.Status.Allowed
	}
	adminGroups := []string{"admins", "system:authenticated"}
	for _, verb := range []string{"patch", "update", "delete", "deletecollection"} {
		if !denied(alice, "alice", adminGroups, verb, "accessreview.krateo.io", "accessreviewcampaigns", "") {
			t.Errorf("admin may %s campaigns; only create/get/list/watch are granted", verb)
		}
		if !denied(alice, "alice", adminGroups, verb, "accessreview.krateo.io", "accessreviewdecisions", "") {
			t.Errorf("admin may %s decisions; only create/get/list/watch are granted", verb)
		}
	}
	if !denied(alice, "alice", adminGroups, "update", "accessreview.krateo.io", "accessreviewcampaigns/status", "") {
		t.Error("admin may write campaign status")
	}
	for _, verb := range []string{"create", "update", "patch", "delete", "list", "watch"} {
		if !denied(alice, "alice", adminGroups, verb, "", "configmaps", chartrender.Namespace) {
			t.Errorf("admin may %s configmaps in the storage namespace; only get is granted", verb)
		}
	}
	if !denied(alice, "alice", adminGroups, "get", "", "configmaps", "kube-system") {
		t.Error("admin may get configmaps outside the storage namespace")
	}
	if !denied(alice, "alice", adminGroups, "get", "", "secrets", chartrender.Namespace) {
		t.Error("admin may get secrets")
	}
	// The page lives in its own namespace: admins read it there, tenants do not.
	const pageNS = "krateo-access-reviews"
	for _, c := range []struct{ verb, group, resource string }{
		{"list", "widgets.templates.krateo.io", "flexes"}, {"get", "widgets.templates.krateo.io", "tables"},
		{"get", "widgets.templates.krateo.io", "forms"}, {"get", "templates.krateo.io", "restactions"},
	} {
		if denied(alice, "alice", adminGroups, c.verb, c.group, c.resource, pageNS) {
			t.Errorf("admin may not %s %s in the page namespace", c.verb, c.resource)
		}
	}
	for _, c := range []struct{ verb, group, resource string }{
		{"delete", "widgets.templates.krateo.io", "tables"}, {"create", "widgets.templates.krateo.io", "flexes"},
		{"get", "widgets.templates.krateo.io", "buttons"},
	} {
		if !denied(alice, "alice", adminGroups, c.verb, c.group, c.resource, pageNS) {
			t.Errorf("admin may %s %s in the page namespace: only get/list on the page's own kinds is granted", c.verb, c.resource)
		}
	}
	tenant := []string{"tenant-acme", "system:authenticated"}
	for _, c := range []struct{ verb, group, resource, ns string }{
		{"create", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"get", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"list", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"create", "accessreview.krateo.io", "accessreviewdecisions", ""},
		{"list", "accessreview.krateo.io", "accessreviewdecisions", ""},
		{"get", "", "configmaps", chartrender.Namespace},
		{"list", "widgets.templates.krateo.io", "flexes", pageNS},
		{"get", "widgets.templates.krateo.io", "flexes", pageNS},
		{"get", "widgets.templates.krateo.io", "tables", pageNS},
		{"get", "templates.krateo.io", "restactions", pageNS},
	} {
		if !denied(bob, "bob", tenant, c.verb, c.group, c.resource, c.ns) {
			t.Errorf("tenant user may %s %s: a tenant gets none of the admin grants", c.verb, c.resource)
		}
	}

	// The snapshot ConfigMap: an admin reads it by name.
	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "quarterly-snapshot", Namespace: chartrender.Namespace}, Data: map[string]string{"grants.json": "[]"}}
	if err := superuser.Create(ctx, cm); err != nil {
		t.Fatal(err)
	}
	if err := alice.Get(ctx, types.NamespacedName{Namespace: chartrender.Namespace, Name: "quarterly-snapshot"}, &corev1.ConfigMap{}); err != nil {
		t.Fatalf("admin reading the snapshot: %v", err)
	}
	if err := bob.Get(ctx, types.NamespacedName{Namespace: chartrender.Namespace, Name: "quarterly-snapshot"}, &corev1.ConfigMap{}); !apierrors.IsForbidden(err) {
		t.Fatalf("a tenant user reading the snapshot: want Forbidden, got %v", err)
	}
}

func mustCreate(ctx context.Context, t *testing.T, c client.Client, obj client.Object) {
	t.Helper()
	if err := c.Create(ctx, obj); err != nil {
		t.Fatalf("apply %T %s: %v", obj, obj.GetName(), err)
	}
}

// actionPayload returns the static payload of a rendered action.
func actionPayload(t *testing.T, w map[string]any, actionID string) map[string]any {
	t.Helper()
	wd := w["spec"].(map[string]any)["widgetData"].(map[string]any)
	for _, a := range wd["actions"].(map[string]any)["rest"].([]any) {
		am := a.(map[string]any)
		if am["id"] == actionID {
			p, _ := am["payload"].(map[string]any)
			return p
		}
	}
	t.Fatalf("no action %q", actionID)
	return nil
}

// applyAdmission applies the rendered ValidatingAdmissionPolicies and bindings.
func applyAdmission(ctx context.Context, t *testing.T, cfg *rest.Config, manifest string) {
	t.Helper()
	scheme := runtime.NewScheme()
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, doc := range strings.Split(manifest, "\n---") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil || o == nil {
			continue
		}
		if k, _ := o["kind"].(string); k != "ValidatingAdmissionPolicy" && k != "ValidatingAdmissionPolicyBinding" {
			continue
		}
		u := &unstructured.Unstructured{Object: o}
		if err := c.Create(ctx, u); err != nil {
			t.Fatalf("apply %s %s: %v", u.GetKind(), u.GetName(), err)
		}
		n++
	}
	if n != 4 {
		t.Fatalf("applied %d admission objects, want 2 policies and 2 bindings", n)
	}
}

// waitDenied waits until creating u (as a dry run, so nothing is stored) is refused by admission: the
// policies take a moment to be enforced after they are created.
func waitDenied(ctx context.Context, t *testing.T, c client.Client, u *unstructured.Unstructured) {
	t.Helper()
	for i := 0; i < 150; i++ {
		probe := u.DeepCopy()
		if err := c.Create(ctx, probe, client.DryRunAll); err != nil && strings.Contains(err.Error(), "spec.reviewedBy must be the authenticated requester") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the admission policy never started denying a spoofed reviewedBy")
}
