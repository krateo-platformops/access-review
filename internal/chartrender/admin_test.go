package chartrender

import (
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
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
		if strings.HasPrefix(r.Name, "access-review-report-reader") || strings.HasPrefix(r.Name, "access-review-page-reader") {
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

// The page is readable by the same groups and by no one else: the reader Role names each widget and
// RESTAction, and exists only when the page does.
func TestPortalPageReaderNamesEachWidget(t *testing.T) {
	if o := render(t); len(o.Roles) > 0 {
		for _, r := range o.Roles {
			if r.Name == "access-review-page-reader" {
				t.Fatal("page-reader rendered with the portal off (the default)")
			}
		}
	}
	o := render(t, "--set", "portal.enabled=true")
	var role *rbacv1.Role
	for i := range o.Roles {
		if o.Roles[i].Name == "access-review-page-reader" {
			role = &o.Roles[i]
		}
	}
	if role == nil {
		t.Fatal("no page-reader Role with portal.enabled=true")
	}
	names := map[string][]string{}
	for _, r := range role.Rules {
		if len(r.ResourceNames) == 0 {
			// The one unnamed rule: list on flexes, which the sidebar needs and a name cannot narrow.
			if !slices.Equal(r.Verbs, []string{"list"}) || !slices.Equal(r.Resources, []string{"flexes"}) {
				t.Fatalf("unnamed rule %+v, want only list on flexes", r)
			}
			continue
		}
		if !slices.Equal(r.Verbs, []string{"get"}) {
			t.Fatalf("rule %+v: only get is granted on named widgets", r)
		}
		names[r.Resources[0]] = r.ResourceNames
	}
	for res, want := range map[string][]string{
		"flexes":      {"page-access-reviews", "page-access-review-detail"},
		"tables":      {"access-reviews-campaigns", "access-review-grants-pending", "access-review-grants-decided"},
		"forms":       {"access-reviews-start"},
		"pageheaders": {"access-reviews-page-header", "access-review-detail-header"},
		"restactions": {"access-reviews", "access-review-detail"},
	} {
		if !slices.Equal(names[res], want) {
			t.Errorf("%s names = %v, want %v", res, names[res], want)
		}
	}
	for _, rb := range o.RoleBindings {
		if rb.RoleRef.Name == role.Name && !slices.Equal(groupsOf(rb.Subjects), []string{"Group/admins"}) {
			t.Fatalf("page-reader bound to %v", groupsOf(rb.Subjects))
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
		"object.spec.reviewedBy == request.userInfo.username",
		"request.userInfo.username",
		"validationActions: [\"Deny\"]",
		"failurePolicy: Fail",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("default render lacks %q", want)
		}
	}
	if n := strings.Count(m, "kind: ValidatingAdmissionPolicyBinding"); n != 2 {
		t.Errorf("%d bindings, want 2", n)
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
