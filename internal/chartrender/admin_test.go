package chartrender

import (
	"errors"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

func findCR(o *Objects, name string) *rbacv1.ClusterRole {
	for i := range o.ClusterRoles {
		if o.ClusterRoles[i].Name == name {
			return &o.ClusterRoles[i]
		}
	}
	return nil
}

func groupsOf(subs []rbacv1.Subject) []string {
	var out []string
	for _, s := range subs {
		out = append(out, s.Kind+"/"+s.Name)
	}
	return out
}

// The people who run campaigns hold exactly the verbs the portal's writes need, as the signed-in person,
// and nothing else.
func TestAdminGrantsAreExactAndBoundToAdminsOnly(t *testing.T) {
	o := render(t)
	cr := findCR(o, "access-review-campaign-admin")
	if cr == nil {
		t.Fatal("no campaign-admin ClusterRole rendered by default")
	}
	if len(cr.Rules) != 2 {
		t.Fatalf("rules = %+v, want exactly two: campaigns and decisions", cr.Rules)
	}
	want := []string{"create", "get", "list", "watch"}
	for i, res := range []string{"accessreviewcampaigns", "accessreviewdecisions"} {
		r := cr.Rules[i]
		got := slices.Clone(r.Verbs)
		slices.Sort(got)
		if !slices.Equal(got, want) || !slices.Equal(r.APIGroups, []string{"accessreview.krateo.io"}) || !slices.Equal(r.Resources, []string{res}) {
			t.Fatalf("rule %d = %+v, want %v on %s only (no patch: a decision is its own object, created once; no update, no delete, no status, no wildcard)", i, r, want, res)
		}
	}
	for _, b := range o.ClusterRoleBindings {
		if b.RoleRef.Name != cr.Name {
			continue
		}
		if g := groupsOf(b.Subjects); !slices.Equal(g, []string{"Group/admins"}) {
			t.Fatalf("campaign-admin bound to %v, want only Group/admins", g)
		}
	}

	// The snapshot and evidence ConfigMaps: get, in the storage namespace, nothing wider.
	var role *rbacv1.Role
	for i := range o.Roles {
		if o.Roles[i].Name == "access-review-report-reader" {
			role = &o.Roles[i]
		}
	}
	if role == nil || role.Namespace != "krateo-system" {
		t.Fatalf("report-reader Role = %+v, want one in krateo-system", role)
	}
	if len(role.Rules) != 1 || !slices.Equal(role.Rules[0].Verbs, []string{"get"}) || !slices.Equal(role.Rules[0].Resources, []string{"configmaps"}) || len(role.Rules[0].ResourceNames) != 0 {
		t.Fatalf("report-reader rules = %+v, want get on configmaps only", role.Rules)
	}
	for _, rb := range o.RoleBindings {
		if rb.RoleRef.Name == role.Name && !slices.Equal(groupsOf(rb.Subjects), []string{"Group/admins"}) {
			t.Fatalf("report-reader bound to %v", groupsOf(rb.Subjects))
		}
	}
	// No grant in the chart mentions a wildcard except what the controller already had (none).
	for _, c := range o.ClusterRoles {
		for _, rule := range c.Rules {
			if slices.Contains(rule.Verbs, "*") || slices.Contains(rule.Resources, "*") || slices.Contains(rule.APIGroups, "*") {
				t.Fatalf("%s carries a wildcard: %+v", c.Name, rule)
			}
		}
	}
}

func TestAdminGroupsAreConfigurableAndTenantsAreNeverBound(t *testing.T) {
	o := render(t, "--set", "rbac.admin.groups={platform-ops,sre}")
	for _, b := range o.ClusterRoleBindings {
		if b.RoleRef.Name == "access-review-campaign-admin" {
			if g := groupsOf(b.Subjects); !slices.Equal(g, []string{"Group/platform-ops", "Group/sre"}) {
				t.Fatalf("bound to %v", g)
			}
		}
	}
	// Whatever the list, the chart binds no ServiceAccount or User, and nothing to system:authenticated.
	for _, b := range append(slices.Clone(o.ClusterRoleBindings), nil...) {
		if b.RoleRef.Name != "access-review-campaign-admin" {
			continue
		}
		for _, s := range b.Subjects {
			if s.Kind != "Group" || strings.HasPrefix(s.Name, "system:") {
				t.Fatalf("unexpected subject %+v", s)
			}
		}
	}
}

func TestAdminDisabledRendersNothing(t *testing.T) {
	o := render(t, "--set", "rbac.admin.enabled=false", "--set", "portal.enabled=true")
	if findCR(o, "access-review-campaign-admin") != nil {
		t.Fatal("campaign-admin rendered with rbac.admin.enabled=false")
	}
	for _, r := range o.Roles {
		if strings.HasPrefix(r.Name, "access-review-report-reader") {
			t.Fatalf("%s rendered with rbac.admin.enabled=false", r.Name)
		}
	}
	for _, b := range o.ClusterRoleBindings {
		if b.RoleRef.Name == "access-review-campaign-admin" {
			t.Fatal("binding rendered with rbac.admin.enabled=false")
		}
	}
}

func TestAdminBroadGroupsAreRefused(t *testing.T) {
	for _, g := range []string{"system:authenticated", "system:unauthenticated", "system:masters", "*", "team*"} {
		if _, err := Render("--set-json", `rbac.admin.groups=["`+g+`"]`); err == nil {
			t.Errorf("group %q accepted: these are cluster-scoped grants", g)
		}
	}
	for _, v := range []string{`[]`, `[""]`} {
		if _, err := Render("--set-json", "rbac.admin.groups="+v); err == nil {
			t.Errorf("groups %s accepted", v)
		}
	}
}

// The page lives in a namespace of its own and is readable by portal.readerGroups and by no one else: the
// portal shell's Role in the release namespace lets every signed-in tenant read widgets, so nothing of the page
// may render there.
func TestPortalPageReadGrantIsInThePageNamespace(t *testing.T) {
	if o := render(t); len(o.Roles) > 0 {
		for _, r := range o.Roles {
			if strings.HasSuffix(r.Name, "-pages") {
				t.Fatalf("page Role %s rendered with the portal off (the default)", r.Name)
			}
		}
	}
	o := render(t, "--set", "portal.enabled=true")
	var role *rbacv1.Role
	for i := range o.Roles {
		if o.Roles[i].Name == "admins-read-access-reviews-pages" {
			role = &o.Roles[i]
		}
		if o.Roles[i].Name == "access-review-page-reader" {
			t.Fatal("the old release-namespace page-reader Role is still rendered")
		}
	}
	if role == nil {
		t.Fatal("no page read Role with portal.enabled=true")
	}
	if role.Namespace != "krateo-access-reviews" {
		t.Fatalf("page Role in %q, want krateo-access-reviews", role.Namespace)
	}
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{"widgets.templates.krateo.io"}, Resources: role.Rules[0].Resources, Verbs: []string{"get", "list"}},
		{APIGroups: []string{"templates.krateo.io"}, Resources: []string{"restactions"}, Verbs: []string{"get"}},
	}
	if slices.Contains(role.Rules[0].Resources, "*") {
		t.Fatal("the page Role grants every widget kind (*): list the kinds the chart renders")
	}
	if len(role.Rules) != len(want) {
		t.Fatalf("rules = %+v, want exactly %+v", role.Rules, want)
	}
	for i, r := range role.Rules {
		if !slices.Equal(r.APIGroups, want[i].APIGroups) || !slices.Equal(r.Resources, want[i].Resources) || !slices.Equal(r.Verbs, want[i].Verbs) || len(r.ResourceNames) != 0 {
			t.Fatalf("rule %d = %+v, want %+v", i, r, want[i])
		}
	}
	found := false
	for _, rb := range o.RoleBindings {
		if rb.RoleRef.Name == role.Name {
			found = true
			if rb.Namespace != "krateo-access-reviews" || !slices.Equal(groupsOf(rb.Subjects), []string{"Group/admins"}) {
				t.Fatalf("page read bound in %q to %v", rb.Namespace, groupsOf(rb.Subjects))
			}
		}
	}
	if !found {
		t.Fatal("page read Role has no binding")
	}
	moved := render(t, "--set", "portal.enabled=true", "--set", "portal.namespace=pg", "--set-json", `portal.readerGroups=["ops","sre"]`)
	var names []string
	for _, rb := range moved.RoleBindings {
		if rb.Namespace == "pg" {
			names = append(names, rb.Name)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"ops-read-access-reviews-pages", "sre-read-access-reviews-pages"}) {
		t.Fatalf("bindings in pg = %v", names)
	}
}

// Nothing of the page may render in the release namespace, and every ref resolves inside the rendered set.
func TestPortalObjectsAreAllInThePageNamespace(t *testing.T) {
	m, err := Render("--set", "portal.enabled=true")
	if errors.Is(err, ErrNoHelm) {
		t.Skip("helm not on PATH")
	}
	if err != nil {
		t.Fatal(err)
	}
	type obj struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Metadata   struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			APIRef *struct{ Name, Namespace string } `json:"apiRef"`
			Refs   struct {
				Items []struct {
					APIVersion string `json:"apiVersion"`
					Resource   string `json:"resource"`
					Name       string `json:"name"`
					Namespace  string `json:"namespace"`
				} `json:"items"`
			} `json:"resourcesRefs"`
		} `json:"spec"`
	}
	var all []obj
	for _, doc := range strings.Split(m, "\n---\n") {
		var o obj
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil || o.Kind == "" {
			continue
		}
		all = append(all, o)
	}
	have := map[string]bool{}
	portal := 0
	// Least privilege, both ways: the Role names exactly the widget kinds rendered into the page namespace.
	kinds := map[string]bool{}
	refRes := map[string]bool{}
	for _, o := range all {
		if strings.HasPrefix(o.APIVersion, "widgets.templates.krateo.io/") {
			kinds[pluralOf(o.Kind)] = true
		}
		for _, r := range o.Spec.Refs.Items {
			if strings.HasPrefix(r.APIVersion, "widgets.templates.krateo.io/") {
				refRes[r.Resource] = true
			}
		}
	}
	objs, err := Parse(m)
	if err != nil {
		t.Fatal(err)
	}
	var granted []string
	for _, r := range objs.Roles {
		if r.Name == "admins-read-access-reviews-pages" {
			granted = r.Rules[0].Resources
		}
	}
	for g := range kinds {
		if !slices.Contains(granted, g) {
			t.Errorf("widget kind %s is rendered into the page namespace but not granted: the portal would 403 it", g)
		}
	}
	for _, g := range granted {
		if !kinds[g] {
			t.Errorf("Role grants %s but the chart renders no such widget kind", g)
		}
	}
	for r := range refRes {
		if !slices.Contains(granted, r) {
			t.Errorf("a ref names resource %s that the Role does not grant", r)
		}
	}
	for _, o := range all {
		if strings.HasPrefix(o.APIVersion, "widgets.templates.krateo.io/") || strings.HasPrefix(o.APIVersion, "templates.krateo.io/") {
			portal++
			if o.Metadata.Namespace != "krateo-access-reviews" {
				t.Errorf("%s/%s is in %q, want krateo-access-reviews", o.Kind, o.Metadata.Name, o.Metadata.Namespace)
			}
			have[o.Metadata.Namespace+"/"+o.Metadata.Name] = true
		}
	}
	if portal < 8 {
		t.Fatalf("only %d portal objects rendered", portal)
	}
	for _, o := range all {
		if o.Metadata.Namespace == Namespace && (strings.Contains(o.APIVersion, "templates.krateo.io") || o.Kind == "Role" && strings.HasSuffix(o.Metadata.Name, "-pages")) {
			t.Errorf("%s/%s left in the release namespace", o.Kind, o.Metadata.Name)
		}
		if o.Spec.APIRef != nil && !have[o.Spec.APIRef.Namespace+"/"+o.Spec.APIRef.Name] {
			t.Errorf("%s/%s apiRef %s/%s does not resolve", o.Kind, o.Metadata.Name, o.Spec.APIRef.Namespace, o.Spec.APIRef.Name)
		}
		for _, r := range o.Spec.Refs.Items {
			if strings.HasPrefix(r.APIVersion, "widgets.templates.krateo.io/") && !have[r.Namespace+"/"+r.Name] {
				t.Errorf("%s/%s ref %s/%s does not resolve", o.Kind, o.Metadata.Name, r.Namespace, r.Name)
			}
		}
	}
}

// The read grant is administration only: tenants, system groups, a wildcard and an empty name are refused,
// as is the shell's namespace.
func TestPortalReaderGroupsAndNamespaceAreRefused(t *testing.T) {
	for _, g := range []string{"tenants", "system:authenticated", "system:unauthenticated", "system:masters", "*", ""} {
		if _, err := Render("--set", "portal.enabled=true", "--set-json", `portal.readerGroups=["`+g+`"]`); err == nil {
			t.Errorf("readerGroups %q accepted", g)
		} else if errors.Is(err, ErrNoHelm) {
			t.Skip("helm not on PATH")
		}
	}
	_, err := Render("--set", "portal.enabled=true", "--set-json", `portal.readerGroups=["tenants"]`)
	if err == nil || !strings.Contains(err.Error(), "portal.readerGroups") || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("the refusal of tenants is not clear: %v", err)
	}
	if _, err := Render("--set", "portal.enabled=true", "--set-json", `portal.readerGroups=[]`); err == nil {
		t.Error("an empty readerGroups list accepted")
	}
	for _, ns := range []string{"krateo-system", "Not_A_Namespace"} {
		if _, err := Render("--set", "portal.enabled=true", "--set", "portal.namespace="+ns); err == nil {
			t.Errorf("portal.namespace %q accepted", ns)
		}
	}
}

func TestAdminAndPortalValuesAreClosed(t *testing.T) {
	for _, set := range []string{"rbac.admin.foo=1", "portal.foo=1", "portal.nav.foo=1", "portal.storageNamespace=Not_A_Namespace", "portal.nav.order=first"} {
		if _, err := Render("--set", set); err == nil {
			t.Errorf("--set %s accepted", set)
		}
	}
}

// The reviewer of a decision is bound to the requester by admission, shipped by default.
func TestAdmissionPoliciesShipByDefaultAndCanBeTurnedOff(t *testing.T) {
	m, err := Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kind: ValidatingAdmissionPolicy\n",
		"name: access-review-decision-reviewer",
		"name: access-review-campaign-decision-reviewer",
		"name: access-review-audit-writer",
		"object.spec.reviewedBy == request.userInfo.username",
		"request.userInfo.username",
		"validationActions: [\"Deny\"]",
		"failurePolicy: Fail",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("default render lacks %q", want)
		}
	}
	if n := strings.Count(m, "kind: ValidatingAdmissionPolicyBinding"); n != 3 {
		t.Errorf("%d bindings, want 3", n)
	}
	off, err := Render("--set", "admission.enabled=false")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(off, "ValidatingAdmissionPolicy") {
		t.Error("admission.enabled=false still renders a policy")
	}
}

// The controller reads decisions and never writes one.
func TestControllerMayOnlyListDecisions(t *testing.T) {
	o := render(t)
	for _, r := range controllerClusterRole(t, o).Rules {
		if slices.Contains(r.Resources, "accessreviewdecisions") && !slices.Equal(r.Verbs, []string{"list"}) {
			t.Fatalf("controller rule on decisions = %+v, want list only", r)
		}
	}
}

// pluralOf is the plural resource name of a widget kind (every kind this chart renders is regular).
func pluralOf(kind string) string {
	k := strings.ToLower(kind)
	switch {
	case strings.HasSuffix(k, "x"):
		return k + "es"
	case strings.HasSuffix(k, "s"):
		return k
	}
	return k + "s"
}
