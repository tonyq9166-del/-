package main

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/emmansun/gmsm/observer"
)

func TestDatagramSM9AgreementIndependentPeer(t *testing.T) {
	data, e := os.ReadFile("../../scripts/fixtures/sm9-capture-reference-20261024.json")
	if e != nil {
		t.Fatal(e)
	}
	var reference struct {
		Vectors []struct {
			Suite string
			Roles []struct {
				Request        request
				ExpectedOutput string
			}
		}
	}
	if e = json.Unmarshal(data, &reference); e != nil {
		t.Fatal(e)
	}
	if len(reference.Vectors) != 2 {
		t.Fatal("two independently captured suites required")
	}
	for _, vector := range reference.Vectors {
		suite, fixtures := vector.Suite, vector.Roles
		if len(fixtures) != 2 {
			t.Fatal("two captured roles required")
		}
		for _, f := range fixtures {
			t.Run(suite+"/"+f.Request.Context, func(t *testing.T) {
				steps := 0
				f.Request.observer = func(observer.Step) { steps++ }
				result, e := handleDatagramAgreement(f.Request)
				if e != nil || result["output"] != f.ExpectedOutput || result["ephemeralMatched"] != true || result["privateMasterMathematicallyChecked"] != true || result["trustChecked"] != false || result["sessionAuthenticated"] != false || steps != 0 {
					t.Fatal("independent peer mismatch", result, e, steps)
				}
				// The algebraic R point does not encode the network role. A role
				// swap can derive a different, unauthenticated candidate; only the
				// original captured Hello direction plus BOTH Finished authenticates it.
				swapped := f.Request
				swapped.Context = map[string]string{"server": "client", "client": "server"}[swapped.Context]
				wrongRole, e := handleDatagramAgreement(swapped)
				if e != nil || wrongRole["output"] == f.ExpectedOutput || wrongRole["sessionAuthenticated"] != false || steps != 0 {
					t.Fatal("role must not imply session authentication", wrongRole, e)
				}
				cases := []func(*request){func(r *request) { r.Key = encoded(make([]byte, 32)) }, func(r *request) { r.Key = encoded(make([]byte, 31)) }, func(r *request) { r.Input = r.PublicKey }, func(r *request) { r.Context = "unknown" }, func(r *request) { r.Purpose = "dtlcp-agreement" }, func(r *request) { r.Length = 32 }, func(r *request) { r.Identity = encoded([]byte("wrong own identity")) }, func(r *request) { r.PublicKey = encoded(make([]byte, 65)) }}
				for i, mutate := range cases {
					bad := f.Request
					mutate(&bad)
					out, e := handleDatagramAgreement(bad)
					if e == nil || out != nil || steps != 0 {
						t.Fatal("invalid captured role/scalar/point accepted", i, out, e)
					}
				}
			})
		}
	}
}
