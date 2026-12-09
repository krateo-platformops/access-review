package chartrender

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// The CMP's six predefined roles, as rendered by krateo-platformops/saas
// charts/krateo-capability-roles: aggregationRoles.namePrefix "krateo-role-"
// + aggregationRoles.roles (org-admin, tenant-admin, operator, read-only,
// auditor) + tenantReader.roleName (tenant-reader).
var cmpRoles = []string{
	"krateo-role-org-admin",
	"krateo-role-tenant-admin",
	"krateo-role-operator",
	"krateo-role-read-only",
	"krateo-role-auditor",
	"krateo-role-tenant-reader",
}

func render(t *testing.T, args ...string) *Objects {
	t.Helper()
	m, err := Render(args...)
	if errors.Is(err, ErrNoHelm) {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is required in CI for the chart tests")
		}
		t.Skip("helm not on PATH")
	}
	if err != nil {
		t.Fatal(err)
	}
	o, err := Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// bindRules returns every rule, in any rendered Role or ClusterRole, that
// grants bind (or every verb) on RBAC roles.
func bindRules(o *Objects) map[string][]rbacv1.PolicyRule {
	out := map[string][]rbacv1.PolicyRule{}
	check := func(owner string, rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			if (slices.Contains(r.Verbs, "bind") || slices.Contains(r.Verbs, "*")) &&
				(slices.Contains(r.APIGroups, rbacv1.GroupName) || slices.Contains(r.APIGroups, "*")) {
				out[owner] = append(out[owner], r)
			}
		}
	}
	for _, cr := range o.ClusterRoles {
		check("ClusterRole/"+cr.Name, cr.Rules)
	}
	for _, r := range o.Roles {
		check("Role/"+r.Namespace+"/"+r.Name, r.Rules)
	}
	return out
}

// assertBindScoped fails if any rendered bind rule is not scoped to named
// roles: an empty resourceNames list (every role), a wildcard name, verb or
// resource.
func assertBindScoped(t *testing.T, o *Objects) {
	t.Helper()
	for owner, rules := range bindRules(o) {
		for _, r := range rules {
			if len(r.ResourceNames) == 0 {
				t.Errorf("%s: bind rule %+v has no resourceNames, i.e. bind on EVERY role", owner, r)
			}
			for _, n := range r.ResourceNames {
				if n == "" || strings.Contains(n, "*") {
					t.Errorf("%s: bind rule resourceName %q is not a named role", owner, n)
				}
			}
			if slices.Contains(r.Verbs, "*") || slices.Contains(r.Resources, "*") || slices.Contains(r.APIGroups, "*") {
				t.Errorf("%s: rule %+v uses a wildcard", owner, r)
			}
		}
	}
	// No other rule may grant escalate or a wildcard on roles.
	for _, cr := range o.ClusterRoles {
		for _, r := range cr.Rules {
			if slices.Contains(r.Verbs, "escalate") {
				t.Errorf("ClusterRole/%s grants escalate: %+v", cr.Name, r)
			}
		}
	}
}

func controllerClusterRole(t *testing.T, o *Objects) rbacv1.ClusterRole {
	t.Helper()
	for _, cr := range o.ClusterRoles {
		if cr.Name == "access-review-controller" {
			return cr
		}
	}
	t.Fatal("ClusterRole access-review-controller not rendered")
	return rbacv1.ClusterRole{}
}

func TestDefaultBindIsScopedToTheCMPRoles(t *testing.T) {
	o := render(t)
	assertBindScoped(t, o)

	rules := bindRules(o)["ClusterRole/access-review-controller"]
	if len(rules) != 1 {
		t.Fatalf("want exactly one bind rule on the controller ClusterRole, got %+v", rules)
	}
	r := rules[0]
	if !slices.Equal(r.Resources, []string{"clusterroles"}) || !slices.Equal(r.Verbs, []string{"bind"}) {
		t.Fatalf("bind rule = %+v, want verbs [bind] on clusterroles", r)
	}
	if !slices.Equal(r.ResourceNames, cmpRoles) {
		t.Fatalf("bind resourceNames = %v, want the six CMP roles %v", r.ResourceNames, cmpRoles)
	}
	// The controller is told the same list, so it only updates bindings it may.
	env, ok := o.ControllerEnv("ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES")
	if !ok || env != strings.Join(cmpRoles, ",") {
		t.Fatalf("ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES = %q, want %q", env, strings.Join(cmpRoles, ","))
	}
	if env, _ := o.ControllerEnv("ACCESS_REVIEW_REBINDABLE_ROLES"); env != "" {
		t.Fatalf("ACCESS_REVIEW_REBINDABLE_ROLES = %q, want empty by default", env)
	}
	// By default: the leader-election Role, and the administrators' report-reader Role (admin_test.go).
	// No rebind Role: those exist only for rbac.rebindableRoles.
	var names []string
	for _, r := range o.Roles {
		names = append(names, r.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"access-review-leader-election", "access-review-report-reader"}) {
		t.Fatalf("by default only the leader-election and report-reader Roles are rendered, got %v", names)
	}
}

func TestEmptyListRendersNoBindAtAll(t *testing.T) {
	o := render(t, "--set-json", "rbac.rebindableClusterRoles=[]")
	if r := bindRules(o); len(r) != 0 {
		t.Fatalf("an empty list must render no bind rule (empty resourceNames would mean every role), got %+v", r)
	}
	if env, _ := o.ControllerEnv("ACCESS_REVIEW_REBINDABLE_CLUSTER_ROLES"); env != "" {
		t.Fatalf("env = %q, want empty", env)
	}
	// The rest of the controller ClusterRole is unchanged.
	if n := len(controllerClusterRole(t, o).Rules); n != 7 {
		t.Fatalf("controller ClusterRole has %d rules, want 7", n)
	}
}

func TestNamespacedRolesArePerNamespace(t *testing.T) {
	o := render(t, "--set-json", `rbac.rebindableRoles=[{"namespace":"tenant-a","names":["app-editor","app-viewer"]},{"namespace":"tenant-b","names":["app-editor"]}]`)
	assertBindScoped(t, o)
	got := map[string][]string{}
	for owner, rules := range bindRules(o) {
		if !strings.HasPrefix(owner, "Role/") {
			continue
		}
		for _, r := range rules {
			if !slices.Equal(r.Resources, []string{"roles"}) {
				t.Fatalf("%s: bind rule on %v, want roles", owner, r.Resources)
			}
			got[owner] = append(got[owner], r.ResourceNames...)
		}
	}
	want := map[string][]string{
		"Role/tenant-a/access-review-rebind": {"app-editor", "app-viewer"},
		"Role/tenant-b/access-review-rebind": {"app-editor"},
	}
	if len(got) != len(want) {
		t.Fatalf("namespaced bind Roles = %v, want %v", got, want)
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Fatalf("%s resourceNames = %v, want %v", k, got[k], v)
		}
	}
	bound := 0
	for _, rb := range o.RoleBindings {
		if rb.Name == "access-review-rebind" {
			bound++
			if rb.RoleRef.Kind != "Role" || rb.RoleRef.Name != "access-review-rebind" ||
				len(rb.Subjects) != 1 || rb.Subjects[0].Name != "access-review-controller" || rb.Subjects[0].Namespace != Namespace {
				t.Fatalf("RoleBinding %s/%s = %+v", rb.Namespace, rb.Name, rb)
			}
		}
	}
	if bound != 2 {
		t.Fatalf("want one rebind RoleBinding per namespace (2), got %d", bound)
	}
	env, _ := o.ControllerEnv("ACCESS_REVIEW_REBINDABLE_ROLES")
	if env != "tenant-a/app-editor,tenant-a/app-viewer,tenant-b/app-editor" {
		t.Fatalf("ACCESS_REVIEW_REBINDABLE_ROLES = %q", env)
	}
}

// A wildcard, an empty name or an empty names list must fail the render,
// both through the values schema and, with the schema skipped, through the
// template guard.
func TestWildcardOrEmptyRefused(t *testing.T) {
	if _, err := Render(); errors.Is(err, ErrNoHelm) {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is required in CI for the chart tests")
		}
		t.Skip("helm not on PATH")
	}
	bad := map[string]string{
		"cluster wildcard":       `rbac.rebindableClusterRoles=["*"]`,
		"cluster glob":           `rbac.rebindableClusterRoles=["krateo-role-*"]`,
		"cluster empty name":     `rbac.rebindableClusterRoles=[""]`,
		"cluster blank name":     `rbac.rebindableClusterRoles=[" "]`,
		"role wildcard":          `rbac.rebindableRoles=[{"namespace":"tenant-a","names":["*"]}]`,
		"role empty names":       `rbac.rebindableRoles=[{"namespace":"tenant-a","names":[]}]`,
		"role empty name":        `rbac.rebindableRoles=[{"namespace":"tenant-a","names":[""]}]`,
		"role missing namespace": `rbac.rebindableRoles=[{"names":["app-editor"]}]`,
		"role dup namespace":     `rbac.rebindableRoles=[{"namespace":"tenant-a","names":["a"]},{"namespace":"tenant-a","names":["b"]}]`,
	}
	for name, set := range bad {
		for _, skipSchema := range []bool{false, true} {
			args := []string{"--set-json", set}
			if skipSchema {
				args = append(args, "--skip-schema-validation")
			}
			if m, err := Render(args...); err == nil {
				o, _ := Parse(m)
				t.Errorf("%s (skip schema %v): rendered, want a failure; bind rules: %+v", name, skipSchema, bindRules(o))
			}
		}
	}
}

// Defect: appVersion was hard-coded 0.1.0, so the installer's pin gate (which
// resolves appVersion to a git tag) resolved every release to 0.1.0. Every
// version must come from the tag: Chart.yaml version and appVersion and the
// values image tag are the CHART_VERSION placeholder, and the release
// workflows stamp it and tag the image from the same ref.
func TestEveryVersionComesFromTheTag(t *testing.T) {
	root, err := RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	read := func(p string) []byte {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	var chart struct {
		Version    string `json:"version"`
		AppVersion string `json:"appVersion"`
	}
	if err := yaml.Unmarshal(read("helm/access-review/Chart.yaml"), &chart); err != nil {
		t.Fatal(err)
	}
	if chart.Version != "CHART_VERSION" || chart.AppVersion != "CHART_VERSION" {
		t.Fatalf("Chart.yaml version=%q appVersion=%q, both must be the CHART_VERSION placeholder", chart.Version, chart.AppVersion)
	}
	var values struct {
		Image struct {
			Tag string `json:"tag"`
		} `json:"image"`
	}
	if err := yaml.Unmarshal(read("helm/access-review/values.yaml"), &values); err != nil {
		t.Fatal(err)
	}
	if values.Image.Tag != "CHART_VERSION" {
		t.Fatalf("values image.tag = %q, want the CHART_VERSION placeholder", values.Image.Tag)
	}

	tagWF := string(read(".github/workflows/release-tag.yaml"))
	for _, want := range []string{
		`VERSION=${GITHUB_REF_NAME}`,
		`sed -i "s/CHART_VERSION/${VERSION}/g" "$cf"`,
		`sed -i "s/CHART_VERSION/${VERSION}/g" "$dir/values.yaml"`,
		`helm package "$dir" --version "${VERSION}"`,
	} {
		if !strings.Contains(tagWF, want) {
			t.Errorf("release-tag.yaml no longer contains %q", want)
		}
	}
	imgWF := string(read(".github/workflows/release-image.yaml"))
	for _, want := range []string{`VERSION=${GITHUB_REF_NAME}`, `tags: ${{ env.IMAGE }}:${{ env.VERSION }}`} {
		if !strings.Contains(imgWF, want) {
			t.Errorf("release-image.yaml no longer contains %q", want)
		}
	}
	// Both fire on the same bare-semver tag.
	trigger := regexp.MustCompile(`(?m)^\s+- "\[0-9\]\+\.\[0-9\]\+\.\[0-9\]\+"$`)
	if !trigger.MatchString(tagWF) || !trigger.MatchString(imgWF) {
		t.Error("release-tag.yaml and release-image.yaml must both trigger on the bare-semver tag")
	}

	// Stamped the way release-tag.yaml stamps it, the rendered chart runs the
	// image of its own version and labels itself with it.
	o := render(t)
	img := o.Deployments[0].Spec.Template.Spec.Containers[0].Image
	if img != "ghcr.io/krateo-platformops/access-review:"+Version {
		t.Fatalf("controller image = %q, want tag %s", img, Version)
	}
	if v := o.Deployments[0].Labels["app.kubernetes.io/version"]; v != Version {
		t.Fatalf("app.kubernetes.io/version (appVersion) = %q, want %s", v, Version)
	}
}

// Every audit record names the controller's ServiceAccount as its actor. The
// process reads it from the downward API, so the Deployment must hand it both
// parts, from the pod's own fields (never a value a user could set).
func TestDeploymentHandsTheAuditActorToTheProcess(t *testing.T) {
	o := render(t)
	want := map[string]string{
		"POD_NAMESPACE":       "metadata.namespace",
		"POD_SERVICE_ACCOUNT": "spec.serviceAccountName",
	}
	for _, c := range o.Deployments[0].Spec.Template.Spec.Containers {
		for _, e := range c.Env {
			if path, ok := want[e.Name]; ok {
				if e.ValueFrom == nil || e.ValueFrom.FieldRef == nil || e.ValueFrom.FieldRef.FieldPath != path {
					t.Errorf("%s = %+v, want a fieldRef to %s", e.Name, e, path)
				}
				delete(want, e.Name)
			}
		}
	}
	for name := range want {
		t.Errorf("the controller container has no %s", name)
	}
}

// The preview key of each audit record is read from the target's Namespace:
// the controller gets Namespaces, and nothing more on them.
func TestControllerMayGetNamespacesOnly(t *testing.T) {
	o := render(t)
	var verbs []string
	for _, cr := range o.ClusterRoles {
		for _, r := range cr.Rules {
			if slices.Contains(r.APIGroups, "") && (slices.Contains(r.Resources, "namespaces") || slices.Contains(r.Resources, "*")) {
				verbs = append(verbs, r.Verbs...)
			}
		}
	}
	if !slices.Equal(verbs, []string{"get"}) {
		t.Fatalf("verbs on namespaces = %v, want [get]", verbs)
	}
}

// The audit plane is off unless OTEL_ENABLED reaches the process, so the
// chart must pass extraEnv through, after the downward-API actor variables.
func TestExtraEnvReachesTheController(t *testing.T) {
	o := render(t, "--set-json",
		`extraEnv=[{"name":"OTEL_ENABLED","value":"true"},{"name":"OTEL_EXPORTER_OTLP_ENDPOINT","value":"http://collector:4318"},{"name":"FROM_SECRET","valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}]`)
	for name, want := range map[string]string{"OTEL_ENABLED": "true", "OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318"} {
		if got, ok := o.ControllerEnv(name); !ok || got != want {
			t.Errorf("%s = %q (set %v), want %q", name, got, ok, want)
		}
	}
	var found bool
	for _, e := range o.Deployments[0].Spec.Template.Spec.Containers[0].Env {
		if e.Name == "FROM_SECRET" {
			found = e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Key == "k"
		}
	}
	if !found {
		t.Error("a valueFrom entry did not reach the controller")
	}
	if _, ok := render(t).ControllerEnv("OTEL_ENABLED"); ok {
		t.Error("OTEL_ENABLED is set by default; the audit plane must stay opt-in")
	}
}

// The audit actor cannot be forged from values: extraEnv may not set the
// downward-API variables the controller names itself from (Kubernetes takes
// the last duplicate env name, so an entry there would win).
func TestExtraEnvCannotForgeTheAuditActor(t *testing.T) {
	render(t) // skips without helm
	for _, name := range []string{"POD_NAMESPACE", "POD_SERVICE_ACCOUNT"} {
		_, err := Render("--set-json", `extraEnv=[{"name":"`+name+`","value":"forged"}]`)
		if err == nil {
			t.Errorf("extraEnv %s rendered: the audit actor is forgeable from values", name)
			continue
		}
		if !strings.Contains(err.Error(), "extraEnv may not set "+name) {
			t.Errorf("%s refused, but not by the actor guard: %v", name, err)
		}
	}
	// Control: any other name still renders.
	if v, ok := render(t, "--set-json", `extraEnv=[{"name":"POD_NAME_OTHER","value":"x"}]`).ControllerEnv("POD_NAME_OTHER"); !ok || v != "x" {
		t.Errorf("an unrelated extraEnv entry did not render (%q, %v)", v, ok)
	}
}
