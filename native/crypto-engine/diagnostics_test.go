package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

func TestEngineCapabilitiesMatchDispatcher(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	actual := map[string]bool{}
	ast.Inspect(file, func(node ast.Node) bool {
		s, ok := node.(*ast.SwitchStmt)
		if !ok {
			return true
		}
		selector, ok := s.Tag.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "Command" {
			return true
		}
		for _, n := range s.Body.List {
			for _, x := range n.(*ast.CaseClause).List {
				literal, ok := x.(*ast.BasicLit)
				if !ok {
					t.Fatal("non-literal command")
				}
				name, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				actual[name] = true
			}
		}
		return false
	})
	result, err := handle(request{Command: "engineCapabilities"})
	if err != nil {
		t.Fatal(err)
	}
	commands := result["commands"].([]string)
	if len(commands) != len(actual) {
		t.Fatalf("inventory %d != dispatcher %d", len(commands), len(actual))
	}
	for _, name := range commands {
		if !actual[name] {
			t.Fatalf("unimplemented or duplicate command %s", name)
		}
		delete(actual, name)
	}
	if len(actual) != 0 {
		t.Fatal(actual)
	}
	if result["schemaVersion"] != 1 || result["goVersion"] == "" {
		t.Fatal(result)
	}
}
