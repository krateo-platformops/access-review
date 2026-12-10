// Package chartrender renders the access-review Helm chart for tests, so that
// the chart's RBAC is asserted on what `helm template` actually produces and
// the envtest integration test can run the controller with exactly the
// permissions the chart grants.
//
// The chart is copied and stamped first, the way release-tag.yaml stamps it
// on a tag (CHART_VERSION -> the version in Chart.yaml and values.yaml):
// helm refuses the unstamped placeholder as a chart version.
package chartrender

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// Version is what the copied chart is stamped with.
const Version = "0.0.0-test"

// Namespace is the release namespace used for rendering.
const Namespace = "krateo-system"

// ErrNoHelm is returned when the helm binary is not on PATH.
var ErrNoHelm = errors.New("helm not found on PATH")

// RepoRoot returns the repository root (the directory holding go.mod).
func RepoRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("cannot locate source file")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found")
		}
		dir = parent
	}
}

// The charts in helm/: the controller chart and its dedicated CRD chart.
const (
	Chart     = "access-review"
	CRDsChart = "access-review-crds"
)

// ChartDir returns the controller chart's source directory.
func ChartDir() (string, error) { return chartDir(Chart) }

func chartDir(name string) (string, error) {
	root, err := RepoRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "helm", name), nil
}

// Render runs `helm template` on a stamped copy of the controller chart with
// the given extra arguments (e.g. --set ...) and returns the manifest. A
// render error (a failed guard, a schema violation) is returned with helm's
// output.
func Render(args ...string) (string, error) { return RenderChart(Chart, args...) }

// RenderChart is Render for the named chart in helm/ (Chart or CRDsChart).
func RenderChart(name string, args ...string) (string, error) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		return "", ErrNoHelm
	}
	src, err := chartDir(name)
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "chartrender-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)

	dst := filepath.Join(work, name)
	if err := copyDir(src, dst); err != nil {
		return "", err
	}
	for _, f := range []string{"Chart.yaml", "values.yaml"} {
		p := filepath.Join(dst, f)
		b, err := os.ReadFile(p)
		if err != nil {
			return "", err
		}
		if err := os.WriteFile(p, bytes.ReplaceAll(b, []byte("CHART_VERSION"), []byte(Version)), 0o644); err != nil {
			return "", err
		}
	}

	cmd := exec.Command(helm, append([]string{"template", name, dst, "-n", Namespace}, args...)...)
	// Isolated helm dirs: never read or write the user's helm config.
	cmd.Env = append(os.Environ(),
		"HELM_CONFIG_HOME="+filepath.Join(work, "helm", "config"),
		"HELM_CACHE_HOME="+filepath.Join(work, "helm", "cache"),
		"HELM_DATA_HOME="+filepath.Join(work, "helm", "data"),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("helm template %s: %w: %s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o644)
	})
}

// Objects holds the rendered objects the tests care about.
type Objects struct {
	Namespaces          []corev1.Namespace
	ClusterRoles        []rbacv1.ClusterRole
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
	Roles               []rbacv1.Role
	RoleBindings        []rbacv1.RoleBinding
	Deployments         []appsv1.Deployment
}

// Parse splits a rendered manifest into its RBAC objects and Deployments.
func Parse(manifest string) (*Objects, error) {
	out := &Objects{}
	dec := utilyaml.NewDocumentDecoder(io.NopCloser(strings.NewReader(manifest)))
	defer dec.Close()
	buf := make([]byte, 1<<20)
	for {
		n, err := dec.Read(buf)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		doc := buf[:n]
		var meta struct {
			Kind string `json:"kind"`
		}
		if err := yaml.Unmarshal(doc, &meta); err != nil {
			return nil, err
		}
		var target any
		switch meta.Kind {
		case "Namespace":
			out.Namespaces = append(out.Namespaces, corev1.Namespace{})
			target = &out.Namespaces[len(out.Namespaces)-1]
		case "ClusterRole":
			out.ClusterRoles = append(out.ClusterRoles, rbacv1.ClusterRole{})
			target = &out.ClusterRoles[len(out.ClusterRoles)-1]
		case "ClusterRoleBinding":
			out.ClusterRoleBindings = append(out.ClusterRoleBindings, rbacv1.ClusterRoleBinding{})
			target = &out.ClusterRoleBindings[len(out.ClusterRoleBindings)-1]
		case "Role":
			out.Roles = append(out.Roles, rbacv1.Role{})
			target = &out.Roles[len(out.Roles)-1]
		case "RoleBinding":
			out.RoleBindings = append(out.RoleBindings, rbacv1.RoleBinding{})
			target = &out.RoleBindings[len(out.RoleBindings)-1]
		case "Deployment":
			out.Deployments = append(out.Deployments, appsv1.Deployment{})
			target = &out.Deployments[len(out.Deployments)-1]
		default:
			continue
		}
		if err := yaml.Unmarshal(doc, target); err != nil {
			return nil, fmt.Errorf("decode %s: %w", meta.Kind, err)
		}
	}
	return out, nil
}

// ControllerEnv returns the value of an env var of the controller container.
func (o *Objects) ControllerEnv(name string) (string, bool) {
	for _, d := range o.Deployments {
		for _, c := range d.Spec.Template.Spec.Containers {
			for _, e := range c.Env {
				if e.Name == name {
					return e.Value, true
				}
			}
		}
	}
	return "", false
}
