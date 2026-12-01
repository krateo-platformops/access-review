package chartrender

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// The installer's componentValues is additionalProperties:false with a CI
// check refusing free-form objects, so it can only mirror a chart whose objects
// are closed. Each case sets a key the schema does not declare, at every level
// of the three objects that used to be permissive, and the refusal must name
// that key: a render that fails for any other reason proves nothing.
func TestSchemaRefusesUnknownKeys(t *testing.T) {
	render(t) // the default values render (and skips without helm)

	bad := map[string]struct{ set, key string }{
		"resources":                        {`resources={"notAKey":"x"}`, "notAKey"},
		"resources.limits":                 {`resources={"limits":{"notAKey":"x"}}`, "notAKey"},
		"resources.requests":               {`resources={"requests":{"notAKey":"x"}}`, "notAKey"},
		"resources.claims":                 {`resources={"claims":[{"name":"x"}]}`, "claims"},
		"podSecurityContext":               {`podSecurityContext={"notAKey":"x"}`, "notAKey"},
		"podSecurityContext.fsGroup":       {`podSecurityContext={"fsGroup":1000}`, "fsGroup"},
		"securityContext":                  {`securityContext={"notAKey":"x"}`, "notAKey"},
		"securityContext.privileged":       {`securityContext={"privileged":true}`, "privileged"},
		"securityContext.capabilities":     {`securityContext={"capabilities":{"notAKey":["x"]}}`, "notAKey"},
		"securityContext.capabilities.add": {`securityContext={"capabilities":{"add":["NET_ADMIN"]}}`, "add"},
		"extraEnv[]":                       {`extraEnv=[{"name":"A","notAKey":"x"}]`, "notAKey"},
		"extraEnv[].valueFrom":             {`extraEnv=[{"name":"A","valueFrom":{"notAKey":{}}}]`, "notAKey"},
		"extraEnv[].secretKeyRef":          {`extraEnv=[{"name":"A","valueFrom":{"secretKeyRef":{"name":"s","key":"k","notAKey":"x"}}}]`, "notAKey"},
		"extraEnv[].configMapKeyRef":       {`extraEnv=[{"name":"A","valueFrom":{"configMapKeyRef":{"name":"c","key":"k","notAKey":"x"}}}]`, "notAKey"},
		"extraEnv[].fieldRef":              {`extraEnv=[{"name":"A","valueFrom":{"fieldRef":{"fieldPath":"metadata.name","notAKey":"x"}}}]`, "notAKey"},
	}
	for name, c := range bad {
		m, err := Render("--set-json", c.set)
		if err == nil {
			t.Errorf("%s: %s rendered, want a schema refusal:\n%s", name, c.set, m)
			continue
		}
		// Quoted as helm reports it: the bare key is also in the error's echo of the arguments.
		if !strings.Contains(err.Error(), "'"+c.key+"'") {
			t.Errorf("%s: refused, but not for %q: %v", name, c.key, err)
		}
	}
}

// Closing the objects must refuse nothing the templates read: every declared
// leaf is set here, and each one reaches the Deployment.
func TestSchemaAcceptsEveryDeclaredLeaf(t *testing.T) {
	o := render(t,
		"--set-json", `resources={"limits":{"cpu":"1","memory":"1Gi"},"requests":{"cpu":"100m","memory":"128Mi"}}`,
		"--set-json", `podSecurityContext={"runAsNonRoot":true,"runAsUser":1000,"runAsGroup":2000}`,
		"--set-json", `securityContext={"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":false,"capabilities":{"drop":["ALL","NET_RAW"]}}`,
	)
	spec := o.Deployments[0].Spec.Template.Spec
	if p := spec.SecurityContext; !*p.RunAsNonRoot || *p.RunAsUser != 1000 || *p.RunAsGroup != 2000 {
		t.Fatalf("pod securityContext = %+v", p)
	}
	c := spec.Containers[0]
	if s := c.SecurityContext; *s.AllowPrivilegeEscalation || *s.ReadOnlyRootFilesystem ||
		!slices.Equal(s.Capabilities.Drop, []corev1.Capability{"ALL", "NET_RAW"}) {
		t.Fatalf("container securityContext = %+v", s)
	}
	r := c.Resources
	if r.Limits.Cpu().String() != "1" || r.Limits.Memory().String() != "1Gi" ||
		r.Requests.Cpu().String() != "100m" || r.Requests.Memory().String() != "128Mi" {
		t.Fatalf("resources = %+v", r)
	}
}

// The composition controller injects `global` into every component chart at
// install: a schema refusing it fails only in-cluster, as a chart-inspector
// 500. It stays open, whatever the controller adds to it, and renders nothing.
func TestSchemaAcceptsInjectedGlobal(t *testing.T) {
	want, err := Render()
	if errors.Is(err, ErrNoHelm) {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is required in CI for the chart tests")
		}
		t.Skip("helm not on PATH")
	}
	if err != nil {
		t.Fatal(err)
	}
	got, err := Render(
		"--set-json", `global={"compositionName":"ar","compositionNamespace":"krateo-system","compositionId":"00000000-0000-0000-0000-000000000000","compositionApiVersion":"composition.krateo.io/v0-1-0","compositionGroup":"composition.krateo.io","compositionKind":"AccessReview","compositionResource":"accessreviews","compositionInstalledVersion":"0.0.0","gracefullyPaused":"false","krateoNamespace":"krateo-system","imageRegistry":"registry.example"}`,
		"--set", "global.anyFutureKey.nested=x",
	)
	if err != nil {
		t.Fatalf("the injected global values are refused: %v", err)
	}
	if got != want {
		t.Fatalf("global must render nothing, but changed the manifest:\n%s", got)
	}
}
