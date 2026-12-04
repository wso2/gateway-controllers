/*
 * Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
 *
 * Choreo Labs licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package modelaccesscontrol

import (
	"errors"
	"strings"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// countingStore counts lookups, and can run a hook during one (to change the store
// while the resolver reads it).
type countingStore struct {
	*policy.LazyResourceStore
	lookups int
	during  func()
}

func (s *countingStore) GetResourceByIDAndType(id, resourceType string) (*policy.LazyResource, error) {
	s.lookups++
	if s.during != nil {
		hook := s.during
		s.during = nil
		hook()
	}
	return s.LazyResourceStore.GetResourceByIDAndType(id, resourceType)
}

func TestTemplateResolver_Errors(t *testing.T) {
	store := newStore(t, map[string]map[string]any{
		"no-request-model": {"displayName": "x"},
		"bad-location":     spec(loc("metadata", "model")),
		"bad-regex":        spec(loc("pathParam", "model/(")),
		"bad-mapping":      spec(loc("payload", "$.model"), mapping("/x", loc("header", "bad header"))),
	})
	for _, r := range []*policy.LazyResource{
		{ID: "no-handle", ResourceType: resourceTypeProviderTemplateMapping, Resource: map[string]any{"provider_name": "no-handle"}},
		{ID: "no-template", ResourceType: resourceTypeProviderTemplateMapping, Resource: map[string]any{"template_handle": "missing"}},
	} {
		if err := store.StoreResource(r); err != nil {
			t.Fatalf("store %s: %v", r.ID, err)
		}
	}
	r := newTemplateResolver(store)
	for _, provider := range []string{"", "unknown", "no-handle", "no-template", "no-request-model", "bad-location", "bad-regex", "bad-mapping"} {
		if _, err := r.locationFor(provider, "/chat/completions"); err == nil {
			t.Errorf("provider %q: want an error", provider)
		}
	}
	// Each fixture fails at the stage it is meant for.
	for provider, want := range map[string]string{"no-handle": "no template handle", "no-template": `template "missing" is not loaded`} {
		if _, err := r.locationFor(provider, "/chat/completions"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("provider %q: err = %v, want %q", provider, err, want)
		}
	}
	if _, err := r.locationFor("unknown", "/"); !errors.Is(err, errNoTemplate) {
		t.Errorf("err = %v, want errNoTemplate", err)
	}
}

func TestRequestProvider(t *testing.T) {
	cases := []struct {
		meta map[string]any
		want string
	}{
		{map[string]any{metadataProviderName: "primary"}, "primary"},
		{map[string]any{metadataProviderName: "primary", metadataSelectedProvider: "routed"}, "routed"},
		{map[string]any{metadataProviderName: "primary", metadataSelectedProvider: " "}, "primary"},
		{map[string]any{metadataProviderName: "primary", metadataSelectedProvider: 1}, "primary"},
		{map[string]any{}, ""},
	}
	for _, tc := range cases {
		if got := requestProvider(tc.meta); got != tc.want {
			t.Errorf("requestProvider(%v) = %q, want %q", tc.meta, got, tc.want)
		}
	}
}

func TestTemplateResolver_CacheFollowsStoreVersion(t *testing.T) {
	store := &countingStore{LazyResourceStore: newStore(t, map[string]map[string]any{"p": openaiSpec})}
	r := newTemplateResolver(store)
	for range 3 {
		got, err := r.locationFor("p", "/chat/completions")
		if err != nil || got.kind != locationPayload {
			t.Fatalf("locationFor = %+v, %v", got, err)
		}
	}
	if store.lookups != 2 {
		t.Fatalf("lookups = %d, want 2 (one load, then cached)", store.lookups)
	}

	// A provider redeployed with another template is read again.
	putTemplate(t, store.LazyResourceStore, "p", "p", bedrockSpec)
	if got, _ := r.locationFor("p", "/model/x/converse"); got.kind != locationPath {
		t.Fatalf("after a template change, kind = %q, want pathParam", got.kind)
	}

	// A change made while the lookups run makes the same request load again, and the
	// result is cached.
	putTemplate(t, store.LazyResourceStore, "p", "p", headerSpec)
	store.during = func() { putTemplate(t, store.LazyResourceStore, "p", "p", openaiSpec) }
	before := store.lookups
	for range 2 {
		if got, err := r.locationFor("p", "/x"); err != nil || got.kind != locationPayload {
			t.Fatalf("locationFor = %+v, %v, want the template stored during the lookups", got, err)
		}
	}
	if store.lookups-before != 4 {
		t.Fatalf("lookups = %d, want 4: one load during the change, one again, then cached", store.lookups-before)
	}

	// A redeploy that moves the provider to a new template and removes the old one
	// between the two lookups does not fail the request.
	putTemplate(t, store.LazyResourceStore, "q", "old", headerSpec)
	store.during = func() { // before the mapping lookup: arm the change for the next one
		store.during = func() {
			_ = store.RemoveResource("old")
			putTemplate(t, store.LazyResourceStore, "q", "new", bedrockSpec)
		}
	}
	if got, err := r.locationFor("q", "/model/x/converse"); err != nil || got.kind != locationPath {
		t.Fatalf("locationFor = %+v, %v, want the new template", got, err)
	}

	// A store that changes during every load fails closed, and nothing is cached.
	calls := 0
	var churn func()
	churn = func() {
		calls++
		putTemplate(t, store.LazyResourceStore, "c", "c", openaiSpec)
		store.during = churn
	}
	putTemplate(t, store.LazyResourceStore, "c", "c", openaiSpec)
	store.during = churn
	if _, err := r.locationFor("c", "/x"); !errors.Is(err, errNoTemplate) {
		t.Fatalf("err = %v, want errNoTemplate", err)
	}
	store.during = nil
	if calls != 2*maxTemplateLoads {
		t.Fatalf("hook calls = %d, want %d (two lookups per load)", calls, 2*maxTemplateLoads)
	}
	r.mu.RLock()
	_, cached := r.cache["c"]
	r.mu.RUnlock()
	if cached {
		t.Fatal("a result loaded while the store changed was cached")
	}
	if got, err := r.locationFor("c", "/x"); err != nil || got.kind != locationPayload {
		t.Fatalf("after the store settles, locationFor = %+v, %v", got, err)
	}
}

func TestProviderTemplate_ResourceMappingSelection(t *testing.T) {
	tmpl, err := parseTemplate(map[string]any{"spec": spec(loc("payload", "$.model"),
		mapping("/v1/*", loc("header", "x-wild")),
		mapping("/v1/chat/*", loc("header", "x-longer")),
		mapping("/v1/chat/completions", loc("header", "x-exact")),
		mapping("/v1/embeddings", nil),
		mapping("/v1/embed*", loc("header", "x-embed-wild")),
	)})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"/v1/chat/completions": "x-exact",
		"/v1/chat/other":       "x-longer",
		"/v1/models":           "x-wild",
		"/v1/embeddings":       "$.model", // the selected mapping sets no requestModel
		"/v1/embedx":           "x-embed-wild",
		"/v2/chat":             "$.model",
	}
	for path, want := range cases {
		got, err := tmpl.locationFor(path)
		if err != nil || got.identifier != want {
			t.Errorf("locationFor(%q) = %q, %v, want %q", path, got.identifier, err, want)
		}
	}
	root, _ := parseTemplate(map[string]any{"spec": spec(loc("payload", "$.model"), mapping("/*", loc("header", "x-all")))})
	if got, err := root.locationFor("/anything"); err != nil || got.identifier != "x-all" {
		t.Errorf("/* mapping: got %q, %v", got.identifier, err)
	}
}

// A path that selects another mapping once case and percent-encoding are ignored could
// reach a resource the exact match missed, so it is rejected.
func TestProviderTemplate_MappingCaseAndEncoding(t *testing.T) {
	tmpl, err := parseTemplate(map[string]any{"spec": spec(loc("payload", "$.model"),
		mapping("/openai/deployments/*", loc("pathParam", "deployments/([^/]+)/")),
	)})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := tmpl.locationFor("/openai/deployments/d1/chat/completions"); err != nil || got.kind != locationPath {
		t.Fatalf("exact case: got %q, %v, want the path mapping", got.kind, err)
	}
	if got, err := tmpl.locationFor("/chat/completions"); err != nil || got.kind != locationPayload {
		t.Fatalf("other path: got %q, %v, want the base location", got.kind, err)
	}
	for _, path := range []string{
		"/openai/Deployments/d1/chat/completions",
		"/OPENAI/deployments/d1/chat/completions",
		"/openai/deploy%6Dents/d1/chat/completions",
	} {
		if _, err := tmpl.locationFor(path); !errors.Is(err, errAmbiguousResource) {
			t.Errorf("locationFor(%q) error = %v, want errAmbiguousResource", path, err)
		}
	}
}

func TestAPIContextAndResourcePath(t *testing.T) {
	shared := &policy.SharedContext{APIContext: "/ctx/$version", APIVersion: "v1"}
	cases := []struct {
		path        string
		wantLength  int
		wantResPath string
	}{
		{"/ctx/v1/chat/completions?x=1", 7, "/chat/completions"},
		{"/ctx/v1", 7, "/"},
		{"/ctx/v1?x", 7, "/"},
		{"/ctx/v10/chat", 0, "/ctx/v10/chat"},
		{"/model/a/converse", 0, "/model/a/converse"},
	}
	for _, tc := range cases {
		n := apiContextLength(shared, tc.path)
		if n != tc.wantLength {
			t.Errorf("apiContextLength(%q) = %d, want %d", tc.path, n, tc.wantLength)
		}
		if got := resourcePath(tc.path, n); got != tc.wantResPath {
			t.Errorf("resourcePath(%q) = %q, want %q", tc.path, got, tc.wantResPath)
		}
	}
	if apiContextLength(nil, "/x") != 0 || apiContextLength(&policy.SharedContext{APIContext: "/"}, "/x") != 0 {
		t.Error("no context must strip nothing")
	}
}
