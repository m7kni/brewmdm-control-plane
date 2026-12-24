package obs

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
)

func TestTelemetryRegistersGlobalProviders(t *testing.T) {
	telemetry, err := NewTelemetry(Resource{ReleaseVersion: "test", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = telemetry.Shutdown(ctx)
	}()
	if otel.GetMeterProvider() != telemetry.MeterProvider || otel.GetTracerProvider() != telemetry.TracerProvider {
		t.Fatal("telemetry providers are not registered globally")
	}
}

// Resolve imports, including aliases, rather than matching textual slog calls.
func TestNoPackageLevelSlogOutsideObservability(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.Contains(filepath.ToSlash(path), "/internal/obs/") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			aliases := map[string]bool{}
			for _, spec := range file.Imports {
				if spec.Path.Value == `"log/slog"` {
					name := "slog"
					if spec.Name != nil {
						name = spec.Name.Name
						if name == "." {
							t.Errorf("%s: dot-imported log/slog bypasses the logging guard", path)
						}
					}
					aliases[name] = true
				}
			}
			ast.Inspect(file, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				pkg, ok := selector.X.(*ast.Ident)
				if !ok || !aliases[pkg.Name] {
					return true
				}
				switch selector.Sel.Name {
				case "Debug", "Info", "Warn", "Error", "DebugContext", "InfoContext", "WarnContext", "ErrorContext":
					t.Errorf("%s: package-level slog.%s bypasses context logger", path, selector.Sel.Name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
