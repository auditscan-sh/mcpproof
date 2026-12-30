package protocol

import (
	"reflect"
	"testing"
)

func TestVersionConstants(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"Version2024_11_05", Version2024_11_05, "2024-11-05"},
		{"Version2025_03_26", Version2025_03_26, "2025-03-26"},
		{"Version2025_06_18", Version2025_06_18, "2025-06-18"},
		{"Version2025_11_25", Version2025_11_25, "2025-11-25"},
		{"Version2026_07_28", Version2026_07_28, "2026-07-28"},
		{"DefaultVersion", DefaultVersion, "2025-06-18"},
		{"LatestVersion", LatestVersion, "2026-07-28"},
	}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
	if DefaultVersion != Version2025_06_18 {
		t.Errorf("DefaultVersion = %q, want Version2025_06_18", DefaultVersion)
	}
}

func TestSupportedVersions(t *testing.T) {
	want := []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"}
	got := SupportedVersions()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SupportedVersions = %v, want %v", got, want)
	}

	// The slice is a copy, so a caller cannot change later results.
	got[0] = "mutated"
	if again := SupportedVersions(); !reflect.DeepEqual(again, want) {
		t.Fatalf("SupportedVersions after mutating a result = %v, want %v", again, want)
	}
}

func TestPrimaryVersions(t *testing.T) {
	want := []string{Version2025_06_18, Version2025_11_25}
	got := PrimaryVersions()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PrimaryVersions = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if again := PrimaryVersions(); !reflect.DeepEqual(again, want) {
		t.Fatalf("PrimaryVersions after mutating a result = %v, want %v", again, want)
	}
}

func TestIsSupported(t *testing.T) {
	tests := []struct {
		revision string
		want     bool
	}{
		{Version2024_11_05, true},
		{Version2025_03_26, true},
		{Version2025_06_18, true},
		{Version2025_11_25, true},
		{Version2026_07_28, true},
		{"", false},
		{"2024-11-04", false},
		{"2025-06-19", false},
		{"2025-11-24", false},
		{"2026-01-01", false},
		{" 2025-06-18", false},
		{"2025-06-18 ", false},
		{"2025-6-18", false},
		{"latest", false},
	}
	for _, tc := range tests {
		if got := IsSupported(tc.revision); got != tc.want {
			t.Errorf("IsSupported(%q) = %v, want %v", tc.revision, got, tc.want)
		}
	}
}

func TestNegotiate(t *testing.T) {
	for _, v := range SupportedVersions() {
		if got := Negotiate(v); got != v {
			t.Errorf("Negotiate(%q) = %q, want the requested revision", v, got)
		}
	}
	for _, requested := range []string{"", "1999-01-01", "2025-06-18 ", " 2025-06-18", "2025-06-18-draft", "latest", "2025-11-25x"} {
		if got := Negotiate(requested); got != DefaultVersion {
			t.Errorf("Negotiate(%q) = %q, want default %q", requested, got, DefaultVersion)
		}
	}
}
