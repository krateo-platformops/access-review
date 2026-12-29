package main

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/provider-runtime/pkg/logging"
)

// A call that ends the process skips the deferred end of the OTel pipelines. The program has one, in main, whose only
// statement it is.
func TestOnlyMainEndsTheProcess(t *testing.T) {
	var found []string
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			ends := pkg.Name == "os" && sel.Sel.Name == "Exit" || pkg.Name == "syscall" && sel.Sel.Name == "Exit" ||
				(pkg.Name == "log" || pkg.Name == "klog") && (strings.HasPrefix(sel.Sel.Name, "Fatal") || strings.HasPrefix(sel.Sel.Name, "Exit"))
			if ends {
				found = append(found, path+" "+enclosing(f, call.Pos()))
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 10 {
		t.Fatalf("control: only %d files read", files)
	}
	if !slices.Equal(found, []string{"main.go main"}) {
		t.Fatalf("calls that end the process: %v, want exactly one, in main of main.go", found)
	}
}

// enclosing is the name of the function that holds pos; main counts only while the call is its one statement.
func enclosing(f *ast.File, pos token.Pos) string {
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || pos < fn.Pos() || pos > fn.End() {
			continue
		}
		if fn.Name.Name == "main" && len(fn.Body.List) != 1 {
			return "main, with other statements"
		}
		return fn.Name.Name
	}
	return "outside a function"
}

// The pipelines are ended in order and share one limit: one that never ends does not take more than all of it, and the
// ones after it are still called.
func TestEndPipelines_OneLimitForAll(t *testing.T) {
	var called []string
	stuck := func(name string) pipeline {
		return pipeline{name: name, end: func(ctx context.Context) error {
			called = append(called, name)
			<-ctx.Done()
			return ctx.Err()
		}}
	}
	done := make(chan struct{})
	begin := time.Now()
	go func() {
		defer close(done)
		endPipelines(logging.NewNopLogger(), 200*time.Millisecond, []pipeline{stuck("first"), {name: "never set up"}, stuck("second"),
			{name: "third", end: func(context.Context) error { called = append(called, "third"); return errors.New("x") }}})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("not ended after 5s with a limit of 200ms")
	}
	if d := time.Since(begin); d > 2*time.Second {
		t.Fatalf("took %s with a limit of 200ms", d)
	}
	if !slices.Equal(called, []string{"first", "second", "third"}) {
		t.Fatalf("called %v", called)
	}
}

// The manager's stop and the flush together fit in the pod's grace period, with some seconds to spare.
func TestStopFitsTheGracePeriod(t *testing.T) {
	b, err := os.ReadFile("helm/access-review/templates/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`terminationGracePeriodSeconds: (\d+)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("the chart sets no terminationGracePeriodSeconds")
	}
	grace, _ := strconv.Atoi(string(m[1]))
	if need := managerStopLimit + flushLimit + 3*time.Second; time.Duration(grace)*time.Second < need {
		t.Fatalf("the grace period is %ds, the stop needs up to %s", grace, need)
	}
}
