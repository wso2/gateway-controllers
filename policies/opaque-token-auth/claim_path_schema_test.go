package opaquetokenauth

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every claim-path field in the caller schema must accept a path from the token root and reject
// one without the root marker. The patterns are single-quoted YAML, where only ” is an escape,
// so the text between the quotes is the regular expression itself.
func TestCallerClaimPathSchemaPatterns(t *testing.T) {
	data, err := os.ReadFile("policy-definition.yaml")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`claim: \{ type: string, pattern: '((?:[^']|'')*)' \}`).FindAllStringSubmatch(string(data), -1)
	if len(found) < 3 {
		t.Fatalf("found %d claim-path patterns, want at least 3 (subject and actor type mappings, actorFromClaims)", len(found))
	}
	for _, m := range found {
		re, err := regexp.Compile(strings.ReplaceAll(m[1], "''", "'"))
		if err != nil {
			t.Fatalf("pattern %q: %v", m[1], err)
		}
		for _, ok := range []string{"$.azp", "$['sub_type']", "$.act.sub"} {
			if !re.MatchString(ok) {
				t.Errorf("pattern %q rejects %q", m[1], ok)
			}
		}
		if re.MatchString("azp") {
			t.Errorf("pattern %q accepts a path without the root marker", m[1])
		}
	}
}
