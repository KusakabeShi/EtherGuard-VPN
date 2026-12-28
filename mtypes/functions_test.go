package mtypes

import "testing"

func TestParseVersion(t *testing.T) {
	for s, want := range map[string][2]uint8{
		"v0.4.0": {0, 4}, "v0.4.12": {0, 4}, "v0.4.1-5-gabcdef0": {0, 4}, "v0.4": {0, 4}, "0.4.3": {0, 4},
		"v0.5.0": {0, 5}, "v1.4.0": {1, 4}, "v0.3.5-f6": {0, 3},
	} {
		if v, ok := ParseVersion(s); !ok || v != want {
			t.Errorf("%v: %v %v", s, v, ok)
		}
	}
	for _, s := range []string{"dummy", "", "v0.300.0"} {
		if v, ok := ParseVersion(s); ok {
			t.Errorf("%q: %v", s, v)
		}
	}
}
