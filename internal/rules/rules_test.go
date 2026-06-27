package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatcherDecisions(t *testing.T) {
	matcher, err := New(Config{
		AllowExact:  []string{"safe.example.test"},
		BlockExact:  []string{"ads.example.test", "safe.example.test"},
		BlockSuffix: []string{"tracking.example.test"},
		BlockRegex:  []string{`^beacon-[0-9]+\.example\.test$`},
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	cases := []struct {
		name string
		want Action
	}{
		{"safe.example.test", ActionAllow},
		{"ads.example.test", ActionBlock},
		{"a.tracking.example.test", ActionBlock},
		{"beacon-42.example.test", ActionBlock},
		{"cdn.example.test", ActionPass},
	}
	for _, tc := range cases {
		if got := matcher.Decide(tc.name).Action; got != tc.want {
			t.Fatalf("Decide(%q) = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestLoadPlainList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocklist.txt")
	if err := os.WriteFile(path, []byte(`
# comment
ads.example.test
suffix noisy.example.test
regex ^pixel-[a-z]+\.example\.test$
allow safe.example.test
`), 0o644); err != nil {
		t.Fatalf("WriteFile returned error: %v", err)
	}
	matcher, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	for _, domain := range []string{"ads.example.test", "sub.noisy.example.test", "pixel-aa.example.test"} {
		if got := matcher.Decide(domain).Action; got != ActionBlock {
			t.Fatalf("Decide(%q) = %s, want block", domain, got)
		}
	}
	if got := matcher.Decide("safe.example.test").Action; got != ActionAllow {
		t.Fatalf("allow rule = %s, want allow", got)
	}
}
