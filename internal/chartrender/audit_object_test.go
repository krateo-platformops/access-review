package chartrender

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// auditPolicy is the rendered policy on AccessReviewAudit, nil when there is none.
func auditPolicy(t *testing.T, args ...string) *admissionv1.ValidatingAdmissionPolicy {
	t.Helper()
	render(t) // skips without helm
	m, err := Render(args...)
	if err != nil {
		t.Fatal(err)
	}
	dec := utilyaml.NewYAMLReader(bufio.NewReader(strings.NewReader(m)))
	for {
		doc, err := dec.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		p := &admissionv1.ValidatingAdmissionPolicy{}
		if err := yaml.Unmarshal(doc, p); err == nil && p.Kind == "ValidatingAdmissionPolicy" && p.Name == "access-review-audit-writer" {
			return p
		}
	}
}

// The controller holds exactly these verbs on the audit objects, and nobody else holds any: they name people and their
// grants. No role of the chart is aggregated into another one.
func TestOnlyTheControllerMayReadOrWriteAuditObjects(t *testing.T) {
	o := render(t, "--set", "portal.enabled=true")
	holders := map[string][]string{}
	look := func(owner string, labels map[string]string, rules []rbacv1.PolicyRule) {
		for l := range labels {
			if strings.HasPrefix(l, "rbac.authorization.k8s.io/aggregate-to-") {
				t.Errorf("%s is aggregated into another role: %s", owner, l)
			}
		}
		for _, r := range rules {
			if (slices.Contains(r.APIGroups, "accessreview.krateo.io") || slices.Contains(r.APIGroups, "*")) &&
				(slices.Contains(r.Resources, "accessreviewaudits") || slices.Contains(r.Resources, "*")) {
				holders[owner] = append(holders[owner], r.Verbs...)
			}
		}
	}
	for _, r := range o.ClusterRoles {
		look("ClusterRole/"+r.Name, r.Labels, r.Rules)
	}
	for _, r := range o.Roles {
		look("Role/"+r.Name, r.Labels, r.Rules)
	}
	if want := []string{"get", "list", "create", "update", "delete"}; len(holders) != 1 || !slices.Equal(holders["ClusterRole/access-review-controller"], want) {
		t.Fatalf("holders of rights on accessreviewaudits = %v, want the controller with %v", holders, want)
	}
	for _, b := range o.ClusterRoleBindings {
		if b.RoleRef.Name == "access-review-controller" &&
			(len(b.Subjects) != 1 || b.Subjects[0].Kind != "ServiceAccount" || b.Subjects[0].Name != "access-review-controller" || b.Subjects[0].Namespace != Namespace) {
			t.Fatalf("the controller's role is bound to %+v", b.Subjects)
		}
	}
}

// The controller reads one definition, by name.
func TestTheControllerReadsOneDefinition(t *testing.T) {
	var got []rbacv1.PolicyRule
	for _, r := range controllerClusterRole(t, render(t)).Rules {
		if slices.Contains(r.APIGroups, "apiextensions.k8s.io") {
			got = append(got, r)
		}
	}
	if len(got) != 1 || !slices.Equal(got[0].Verbs, []string{"get"}) || !slices.Equal(got[0].Resources, []string{"customresourcedefinitions"}) ||
		!slices.Equal(got[0].ResourceNames, []string{crdName}) {
		t.Fatalf("rules on definitions = %+v, want get on %s only", got, crdName)
	}
}

// The policy names the controller's ServiceAccount and the garbage collector as the values set them.
func TestAuditPolicyFollowsTheValues(t *testing.T) {
	p := auditPolicy(t)
	if p == nil {
		t.Fatal("no policy on AccessReviewAudit by default")
	}
	if got, want := p.Spec.MatchConditions[0].Expression, `request.userInfo.username != "system:serviceaccount:krateo-system:access-review-controller"`; got != want {
		t.Fatalf("the controller is matched by %s, want %s", got, want)
	}
	if got, want := p.Spec.Variables[0].Expression, `request.userInfo.username in ["system:serviceaccount:kube-system:generic-garbage-collector","system:kube-controller-manager"]`; got != want {
		t.Fatalf("the collector is matched by %s, want %s", got, want)
	}
	if ops := p.Spec.MatchConstraints.ResourceRules[0].Operations; !slices.Equal(ops, []admissionv1.OperationType{"CREATE", "UPDATE", "DELETE"}) {
		t.Fatalf("operations = %v", ops)
	}
	p = auditPolicy(t, "--set", "serviceAccount.name=other", "--set", "admission.garbageCollectors={system:gc}")
	if e := p.Spec.MatchConditions[0].Expression; !strings.Contains(e, `krateo-system:other"`) {
		t.Fatalf("a changed serviceAccount.name is not in the policy: %s", e)
	}
	if e := p.Spec.Variables[0].Expression; !strings.HasSuffix(e, ` in ["system:gc"]`) {
		t.Fatalf("a changed garbageCollectors is not in the policy: %s", e)
	}
	if auditPolicy(t, "--set", "admission.enabled=false") != nil {
		t.Fatal("the policy is rendered with admission.enabled=false")
	}
}

func TestGarbageCollectorsAreUsernames(t *testing.T) {
	render(t)
	for _, v := range []string{`[]`, `[""]`, `["*"]`, `["system:*"]`, `["admin"]`, `["system:a b"]`} {
		if _, err := Render("--set-json", "admission.garbageCollectors="+v); err == nil {
			t.Errorf("garbageCollectors %s accepted", v)
		}
	}
}
