//go:build integration

// Every resource type the server advertises must match the bundled schema.
// On failure the server's definition is printed, ready to paste.

package e2e

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/internal/e2e/server"
)

// maxDiffsPerSection caps reported differences so a wholesale upstream rewrite does not bury the
// summary in hundreds of lines.
const maxDiffsPerSection = 20

// knownServerDeviations lists the schema paths, per section, where the bundled schema departs
// from the server's definition on purpose, because the server's definition is wrong and the
// clients that write the data do not follow it. Differences at or below a listed path are not
// reported. An entry whose path no longer differs fails the test, so it is removed once the
// server is fixed rather than left to hide a later regression.
var knownServerDeviations = map[string][]string{
	"resource": {
		// The browser extension stores a null icon value for the default icon, but the server's
		// definition only allows an integer. Reading those resources must not fail.
		"/properties/icon/properties/value",
	},
}

// knownUnsupportedTypes lists resource types the server advertises that this SDK does not support
// yet, so it bundles no schema for them, with the reason. A listed type that gains a bundled schema
// fails the test, so the entry is removed and the schema is compared from then on.
var knownUnsupportedTypes = map[string]string{
	"v5-passkey": "passkeys are not supported yet (Passbolt 5.19+)",
}

func TestEmbeddedSchemasMatchServerDefinitions(t *testing.T) {
	client, ctx, cleanup := setupTestClient(t)
	defer cleanup()

	types, err := client.GetResourceTypes(ctx, nil)
	if err != nil {
		t.Fatalf("getting resource types: %v", err)
	}
	if len(types) == 0 {
		t.Fatal("server advertised no resource types")
	}

	advertised := make(map[string]bool, len(types))
	for _, rType := range types {
		advertised[rType.Slug] = true

		t.Run(rType.Slug, func(t *testing.T) {
			embedded, bundled := api.ResourceSchemas[rType.Slug]
			reason, unsupported := knownUnsupportedTypes[rType.Slug]
			if !bundled && unsupported {
				t.Skipf("%s: %s", rType.Slug, reason)
			}
			if bundled && unsupported {
				t.Errorf("%s is bundled now; remove it from knownUnsupportedTypes", rType.Slug)
			}
			if !bundled {
				t.Errorf("server advertises resource type %q but this SDK bundles no schema for it, "+
					"so its resources cannot be read or written.\nfix: add api/schemas/%s.json with "+
					"the definition below\nserver definition:\n%s",
					rType.Slug, rType.Slug, prettyDefinition(rType.Definition))
				return
			}

			serverDef, err := parseServerDefinition(rType.Definition)
			if err != nil {
				// A definition of "[]" or absent is the broken-server case the bundle covers, so
				// there is nothing to compare against.
				t.Skipf("server sent no usable definition (%v); nothing to compare", err)
			}

			var bundledDef api.ResourceTypeSchema
			if err := json.Unmarshal(embedded, &bundledDef); err != nil {
				t.Fatalf("unmarshal bundled schema: %v", err)
			}

			for _, section := range []struct {
				name            string
				bundled, server map[string]any
			}{
				{"resource", bundledDef.Resource, serverDef.Resource},
				{"secret", bundledDef.Secret, serverDef.Secret},
			} {
				diffs := schemaDiff("", section.bundled, section.server)
				for _, deviation := range knownServerDeviations[section.name] {
					if !hasPath(section.bundled, deviation) {
						continue // this type has no such property, so there is nothing to deviate
					}
					var deviated bool
					diffs = slices.DeleteFunc(diffs, func(diff string) bool {
						path, _, _ := strings.Cut(diff, ": ")
						under := path == deviation || strings.HasPrefix(path, deviation+"/")
						deviated = deviated || under
						return under
					})
					if !deviated {
						t.Errorf("%s %s: %s now matches the server's definition; remove it from "+
							"knownServerDeviations", rType.Slug, section.name, deviation)
					}
				}
				if len(diffs) > 0 {
					t.Errorf("%s %s: bundled schema differs from the server's definition:\n%s",
						rType.Slug, section.name, strings.Join(capDiffs(diffs), "\n"))
				}
			}

			if t.Failed() {
				t.Logf("fix: replace api/schemas/%s.json with the definition below "+
					"(image %s, resource type id %s)\nserver definition:\n%s",
					rType.Slug, server.PassboltImage(), rType.ID, prettyDefinition(rType.Definition))
			}
		})
	}

	// A slug we bundle that the server does not advertise is the sanctioned "client ahead of
	// server" case: findResourceTypeBySlug rejects it, so no user can reach it. Never a failure.
	var clientAhead []string
	for slug := range api.ResourceSchemas {
		if !advertised[slug] {
			clientAhead = append(clientAhead, slug)
		}
	}
	slices.Sort(clientAhead)
	if len(clientAhead) > 0 {
		t.Logf("bundled but not advertised by %s (client ahead of server, expected): %s",
			server.PassboltImage(), strings.Join(clientAhead, ", "))
	}
}

// parseServerDefinition decodes a server definition, retrying for the quirk where the schema
// arrives escaped as a JSON string. Nothing else reads Definition any more.
func parseServerDefinition(definition json.RawMessage) (*api.ResourceTypeSchema, error) {
	raw := strings.TrimSpace(string(definition))
	if raw == "" || raw == "[]" || raw == `"[]"` {
		return nil, fmt.Errorf("definition is %q", raw)
	}

	var schema api.ResourceTypeSchema
	if err := json.Unmarshal(definition, &schema); err != nil {
		var inner string
		if err2 := json.Unmarshal(definition, &inner); err2 == nil {
			if err3 := json.Unmarshal([]byte(inner), &schema); err3 == nil {
				return &schema, nil
			}
		}
		return nil, err
	}
	return &schema, nil
}

// schemaDiff walks two decoded schemas and returns a JSON-Pointer path per difference, so a
// failure names the exact keyword that drifted.
func schemaDiff(path string, embedded, server any) []string {
	switch e := embedded.(type) {
	case map[string]any:
		s, ok := server.(map[string]any)
		if !ok {
			return []string{fmt.Sprintf("%s: embedded is an object, server is %T", pathOrRoot(path), server)}
		}
		var diffs []string
		for _, key := range sortedKeys(e, s) {
			ev, inEmbedded := e[key]
			sv, inServer := s[key]
			switch {
			case !inServer:
				diffs = append(diffs, fmt.Sprintf("%s/%s: in embedded schema, absent from server", path, key))
			case !inEmbedded:
				diffs = append(diffs, fmt.Sprintf("%s/%s: absent from embedded schema, present on server", path, key))
			default:
				diffs = append(diffs, schemaDiff(path+"/"+key, ev, sv)...)
			}
		}
		return diffs

	case []any:
		s, ok := server.([]any)
		if !ok {
			return []string{fmt.Sprintf("%s: embedded is an array, server is %T", pathOrRoot(path), server)}
		}
		// "required" and "enum" are sets: PHP's json_encode ordering is not a contract, so
		// comparing positionally would report differences that do not exist.
		if isSetKeyword(path) {
			if a, b := toSortedStrings(e), toSortedStrings(s); !reflect.DeepEqual(a, b) {
				return []string{fmt.Sprintf("%s: embedded %v, server %v", pathOrRoot(path), a, b)}
			}
			return nil
		}
		if len(e) != len(s) {
			return []string{fmt.Sprintf("%s: embedded has %d items, server has %d", pathOrRoot(path), len(e), len(s))}
		}
		var diffs []string
		for i := range e {
			diffs = append(diffs, schemaDiff(fmt.Sprintf("%s/%d", path, i), e[i], s[i])...)
		}
		return diffs

	default:
		if !reflect.DeepEqual(embedded, server) {
			return []string{fmt.Sprintf("%s: embedded %v, server %v", pathOrRoot(path), embedded, server)}
		}
		return nil
	}
}

// hasPath reports whether a JSON-Pointer path made of object keys exists in schema.
func hasPath(schema map[string]any, path string) bool {
	var node any = schema
	for key := range strings.SplitSeq(strings.TrimPrefix(path, "/"), "/") {
		m, ok := node.(map[string]any)
		if !ok {
			return false
		}
		if node, ok = m[key]; !ok {
			return false
		}
	}
	return true
}

func isSetKeyword(path string) bool {
	return strings.HasSuffix(path, "/required") || strings.HasSuffix(path, "/enum")
}

func sortedKeys(sections ...map[string]any) []string {
	seen := map[string]bool{}
	for _, m := range sections {
		for k := range m {
			seen[k] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func toSortedStrings(values []any) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, fmt.Sprint(v))
	}
	slices.Sort(out)
	return out
}

func pathOrRoot(path string) string {
	if path == "" {
		return "/"
	}
	return path
}

func capDiffs(diffs []string) []string {
	if len(diffs) <= maxDiffsPerSection {
		return diffs
	}
	return append(diffs[:maxDiffsPerSection:maxDiffsPerSection],
		fmt.Sprintf("... (%d more differences)", len(diffs)-maxDiffsPerSection))
}

func prettyDefinition(definition json.RawMessage) string {
	schema, err := parseServerDefinition(definition)
	if err != nil {
		return string(definition)
	}
	out, err := json.MarshalIndent(schema, "", "  ")
	if err != nil {
		return string(definition)
	}
	return string(out)
}
