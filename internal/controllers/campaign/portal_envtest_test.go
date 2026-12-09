//go:build integration

// The portal's write path against a real apiserver with RBAC on and the real CRD installed.
//
// The portal submits every write as the signed-in person. This renders the chart, applies the RBAC it ships,
// and then, impersonating an administrator and a tenant user:
//   - runs the Start review form's own payload expression (the one in the rendered Form, through jq) and
//     creates the campaign it produces: the administrator succeeds, the tenant is Forbidden;
//   - runs the Approve and Revoke actions' own spec.decisions expression and merge-patches the campaign with
//     it: the administrator succeeds (and the CRD accepts what the page builds), the tenant is Forbidden;
//   - reads the snapshot ConfigMap in the storage namespace, and nothing else there.
package campaign

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/krateo-platformops/access-review/internal/chartrender"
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
	for _, add := range []func(*runtime.Scheme) error{rbacv1.AddToScheme, corev1.AddToScheme, authzv1.AddToScheme} {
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

	alice := asUser(t, cfg, scheme, "alice", "admins")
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

	// --- Approve and Revoke: the actions' own spec.decisions expression, sent as a merge patch. ---
	grants := renderedWidget(t, manifest, "Table", "access-review-grants-pending")
	decide := func(c client.Client, action, existing, grantID string) error {
		cells := map[string]any{"json": map[string]any{"campaignName": "quarterly", "grantId": grantID, "me": "alice", "existing": existing}}
		dec := jq(t, override(t, grants, action, "spec.decisions"), cells)
		patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"name": "quarterly"}, "spec": map[string]any{"decisions": dec}})
		return c.Patch(ctx, campaign("quarterly"), client.RawPatch(types.MergePatchType, patch))
	}
	if err := decide(bob, "approve", "[]", "g1"); !apierrors.IsForbidden(err) {
		t.Fatalf("a tenant user deciding: want Forbidden, got %v", err)
	}
	if err := decide(alice, "approve", "[]", "g1"); err != nil {
		t.Fatalf("admin Approve: %v", err)
	}
	if err := alice.Get(ctx, client.ObjectKeyFromObject(got), got); err != nil {
		t.Fatal(err)
	}
	cur, _, _ := unstructured.NestedSlice(got.Object, "spec", "decisions")
	curJSON, _ := json.Marshal(cur)
	if err := decide(alice, "revoke", string(curJSON), "g2"); err != nil {
		t.Fatalf("admin Revoke on top of the existing decision: %v", err)
	}
	if err := alice.Get(ctx, client.ObjectKeyFromObject(got), got); err != nil {
		t.Fatal(err)
	}
	cur, _, _ = unstructured.NestedSlice(got.Object, "spec", "decisions")
	if len(cur) != 2 {
		t.Fatalf("decisions = %v, want both kept (g1 approved, g2 revoked)", cur)
	}
	if d := cur[0].(map[string]any); d["grantID"] != "g1" || d["decision"] != "Approve" || d["reviewedBy"] != "alice" || d["reviewedAt"] == nil {
		t.Fatalf("first decision = %v", d)
	}
	if d := cur[1].(map[string]any); d["grantID"] != "g2" || d["decision"] != "Revoke" {
		t.Fatalf("second decision = %v", d)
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
	for _, verb := range []string{"update", "delete", "deletecollection"} {
		if !denied(alice, "alice", adminGroups, verb, "accessreview.krateo.io", "accessreviewcampaigns", "") {
			t.Errorf("admin may %s campaigns; only create/get/list/watch/patch are granted", verb)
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
	tenant := []string{"tenant-acme", "system:authenticated"}
	for _, c := range []struct{ verb, group, resource, ns string }{
		{"create", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"get", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"list", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"patch", "accessreview.krateo.io", "accessreviewcampaigns", ""},
		{"get", "", "configmaps", chartrender.Namespace},
		{"list", "widgets.templates.krateo.io", "flexes", chartrender.Namespace},
		{"get", "widgets.templates.krateo.io", "flexes", chartrender.Namespace},
		{"get", "templates.krateo.io", "restactions", chartrender.Namespace},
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
