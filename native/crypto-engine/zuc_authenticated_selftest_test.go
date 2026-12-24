package main

import (
	"errors"
	"testing"
)

func TestZUCAuthenticatedRuntimeCapability(t *testing.T) {
	data, err := runSelfTest()
	if err != nil {
		t.Fatal(err)
	}
	capability, ok := data["zucAuthenticated"].(map[string]any)
	if !ok || capability["contract"] != zucAuthenticatedContract || capability["gxm"] != true || capability["mur"] != true || capability["tamperRejection"] != true {
		t.Fatalf("missing authenticated ZUC capability: %v", data)
	}
	sizes, ok := capability["tagSizesBytes"].([]int)
	if !ok || len(sizes) != 9 {
		t.Fatal("missing supported tag lengths")
	}
	for i, size := range sizes {
		if size != i+8 {
			t.Fatal("incorrect supported tag lengths")
		}
	}
}

func TestZUCAuthenticatedSelfTestRejectsBrokenDispatcher(t *testing.T) {
	for _, name := range []string{"error", "missing-output", "wrong-output", "tamper-accepted", "failed-with-data"} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			data, err := checkZUCAuthenticatedContract(func(req request) (map[string]any, error) {
				calls++
				switch name {
				case "error":
					return nil, errors.New("engine unavailable")
				case "missing-output":
					return map[string]any{}, nil
				case "wrong-output":
					return map[string]any{"output": "AA=="}, nil
				}
				actual, err := handle(req)
				if err != nil {
					if name == "tamper-accepted" {
						return map[string]any{"output": ""}, nil
					}
					return map[string]any{"output": "AA=="}, err
				}
				return actual, nil
			})
			if err == nil || data != nil || calls == 0 {
				t.Fatalf("self-test advertised a broken capability: data=%v err=%v calls=%d", data, err, calls)
			}
		})
	}
}
