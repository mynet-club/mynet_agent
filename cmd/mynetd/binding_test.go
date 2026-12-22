package main

import "testing"

func TestBindingConfirmed(t *testing.T) {
	for _, tc := range []struct {
		code int
		raw  string
		want bool
	}{
		{200, `{"binding_matches":true}`, true},
		{200, `{"success":true}`, false},
		{409, `{"binding_matches":true}`, false},
		{401, "", false},
		{200, `{"binding_matches":false}`, false},
	} {
		if bindingConfirmed(tc.code, []byte(tc.raw)) != tc.want {
			t.Errorf("unexpected decision for %v", tc)
		}
	}
}
