package requestwire

import "testing"

func TestContentSelectionDistinguishesAbsentAndEmpty(t *testing.T) {
	for _, tc := range []struct {
		name      string
		embedded  []byte
		detached  bool
		input     string
		provided  bool
		wantError bool
	}{
		{"absent-not-attached", nil, false, "", false, true},
		{"explicit-empty-attached", []byte{}, false, "", false, false},
		{"attached-ignores-unused-external", []byte("real"), false, "!", false, false},
		{"detached-missing", nil, true, "", false, true},
		{"detached-explicit-empty", nil, true, "", true, false},
		{"matching-empty-external", []byte{}, true, "", true, false},
		{"different-empty-external", []byte("A"), true, "", true, true},
		{"matching-external", []byte("A"), true, "QQ==", true, false},
		{"different-external", []byte("B"), true, "QQ==", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateContentSelection(tc.embedded, tc.detached, tc.input, tc.provided)
			if (err != nil) != tc.wantError {
				t.Fatalf("unexpected selection result: %v", err)
			}
		})
	}
}
