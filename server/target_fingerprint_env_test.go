package server

import "testing"

func TestTargetFingerprintEnabled(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"", true},
		{"on", true},
		{"off", false},
		{"0", false},
		{"false", false},
		{"no", false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("ARTEX_TARGET_FINGERPRINT", tc.value)
			if got := targetFingerprintEnabled(); got != tc.want {
				t.Fatalf("targetFingerprintEnabled() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFingerprintExtraProbesAreOptIn(t *testing.T) {
	// The historical console/CTF heuristic is not the default anymore.
	t.Setenv("ARTEX_FINGERPRINT_PROBES", "")
	if allowFingerprintExtraProbes("capture the flag on the console", "") {
		t.Fatal("extra probes must be off by default")
	}

	t.Setenv("ARTEX_FINGERPRINT_PROBES", "auto")
	if !allowFingerprintExtraProbes("capture the flag on the console", "") {
		t.Fatal("auto must preserve the historical heuristic")
	}

	t.Setenv("ARTEX_FINGERPRINT_PROBES", "1")
	if !allowFingerprintExtraProbes("ordinary target", "") {
		t.Fatal("explicit 1 must enable the extra probes")
	}
}
