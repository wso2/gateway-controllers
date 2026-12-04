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
	"fmt"
	"net/url"
	"strings"
	"sync"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// Shared metadata keys the policy engine sets before any policy runs, and the key a
// router policy sets when it picks one of several providers.
const (
	metadataProviderName     = "provider_name"
	metadataSelectedProvider = "selected_provider"
)

// Lazy resource types the gateway controller publishes for every LLM provider.
const (
	resourceTypeProviderTemplateMapping = "ProviderTemplateMapping"
	resourceTypeLlmProviderTemplate     = "LlmProviderTemplate"
)

// templateStore is the part of the policy engine's lazy resource store the policy
// reads.
type templateStore interface {
	Version() uint64
	GetResourceByIDAndType(id, resourceType string) (*policy.LazyResource, error)
}

// providerTemplate is the parsed model location of one provider's template: the base
// requestModel and the resource mappings that override it.
type providerTemplate struct {
	version  uint64
	base     modelLocation
	mappings []resourceLocation
}

// resourceLocation is a template resource mapping. location is nil when the mapping
// does not override requestModel; the controller then keeps the base location.
type resourceLocation struct {
	resource string
	location *modelLocation
}

// templateResolver finds the model location of the provider a request goes to. Parsed
// templates are cached per provider and reused while the store version is unchanged.
type templateResolver struct {
	store templateStore
	mu    sync.RWMutex
	cache map[string]*providerTemplate
}

func newTemplateResolver(store templateStore) *templateResolver {
	return &templateResolver{store: store, cache: map[string]*providerTemplate{}}
}

// errNoTemplate is a request whose provider or template cannot be found.
var errNoTemplate = errors.New("the provider's template cannot be found")

// requestProvider is the provider a request goes to: the one a router selected, else
// the route's provider. On an LLM proxy, provider_name is the primary provider.
func requestProvider(meta map[string]any) string {
	if selected, ok := meta[metadataSelectedProvider].(string); ok && strings.TrimSpace(selected) != "" {
		return selected
	}
	name, _ := meta[metadataProviderName].(string)
	return name
}

// locationFor returns the model location for the provider at the given resource path
// (the request path without the query string and the API context).
func (r *templateResolver) locationFor(provider, resourcePath string) (modelLocation, error) {
	if provider == "" {
		return modelLocation{}, fmt.Errorf("%w: no provider in the request context", errNoTemplate)
	}
	tmpl, err := r.template(provider)
	if err != nil {
		return modelLocation{}, err
	}
	return tmpl.locationFor(resourcePath)
}

// maxTemplateLoads bounds the loads of one request while the store keeps changing.
const maxTemplateLoads = 3

func (r *templateResolver) template(provider string) (*providerTemplate, error) {
	for range maxTemplateLoads {
		version := r.store.Version()
		r.mu.RLock()
		cached := r.cache[provider]
		r.mu.RUnlock()
		if cached != nil && cached.version == version {
			return cached, nil
		}

		// The mapping and the template are two lookups. A store change between them
		// can pair a mapping with a template set that no longer has its template, so
		// the result counts only when the version did not move while they ran.
		tmpl, err := r.load(provider)
		if r.store.Version() != version {
			continue
		}
		if err != nil {
			return nil, err
		}
		tmpl.version = version
		r.mu.Lock()
		r.cache[provider] = tmpl
		r.mu.Unlock()
		return tmpl, nil
	}
	// The store changed during every load, so the mapping and the template may come
	// from different versions. Fail closed: the request gets a configuration error.
	return nil, fmt.Errorf("%w: the template store changed during every lookup", errNoTemplate)
}

// load reads provider, then template handle, then template from the store and parses its
// model locations.
func (r *templateResolver) load(provider string) (*providerTemplate, error) {
	mapping, err := r.store.GetResourceByIDAndType(provider, resourceTypeProviderTemplateMapping)
	if err != nil || mapping == nil {
		return nil, fmt.Errorf("%w: no template mapping for the provider", errNoTemplate)
	}
	handle, _ := mapping.Resource["template_handle"].(string)
	if handle == "" {
		return nil, fmt.Errorf("%w: the template mapping has no template handle", errNoTemplate)
	}
	resource, err := r.store.GetResourceByIDAndType(handle, resourceTypeLlmProviderTemplate)
	if err != nil || resource == nil {
		return nil, fmt.Errorf("%w: template %q is not loaded", errNoTemplate, handle)
	}
	return parseTemplate(resource.Resource)
}

// parseTemplate reads spec.requestModel and spec.resourceMappings.resources of an
// LlmProviderTemplate.
func parseTemplate(resource map[string]any) (*providerTemplate, error) {
	spec, _ := resource["spec"].(map[string]any)
	rawBase, ok := spec["requestModel"]
	if !ok || rawBase == nil {
		return nil, fmt.Errorf("%w: the template has no requestModel", errNoTemplate)
	}
	base, err := parseModelLocation(rawBase)
	if err != nil {
		return nil, fmt.Errorf("the template's requestModel: %w", err)
	}
	tmpl := &providerTemplate{base: base}

	mappings, _ := spec["resourceMappings"].(map[string]any)
	resources, _ := mappings["resources"].([]any)
	for i, item := range resources {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		path, _ := entry["resource"].(string)
		if path == "" {
			continue
		}
		mapped := resourceLocation{resource: path}
		if rawLocation, ok := entry["requestModel"]; ok && rawLocation != nil {
			location, err := parseModelLocation(rawLocation)
			if err != nil {
				return nil, fmt.Errorf("the template's resourceMappings.resources[%d].requestModel: %w", i, err)
			}
			mapped.location = &location
		}
		tmpl.mappings = append(tmpl.mappings, mapped)
	}
	return tmpl, nil
}

// locationFor picks the resource mapping the way the gateway controller does
// (selectTemplateResourceMapping): among the mappings whose resource matches the path,
// an exact one beats a wildcard, and a longer one beats a shorter. The selected
// mapping's requestModel is used when it sets one; otherwise the base location.
//
// The controller matches the raw path case-sensitively. An upstream that ignores case
// or decodes the path could serve a resource whose mapping that match missed (Azure
// "/openai/Deployments/<name>/..."), so a path that selects another mapping once case
// and percent-encoding are ignored is rejected.
func (t *providerTemplate) locationFor(resourcePath string) (modelLocation, error) {
	selected := t.selectMapping(resourcePath, false)
	if loose := t.selectMapping(looseResourcePath(resourcePath), true); loose != selected {
		return modelLocation{}, errAmbiguousResource
	}
	if selected != nil && selected.location != nil {
		return *selected.location, nil
	}
	return t.base, nil
}

// errAmbiguousResource is a path that matches another resource mapping once case and
// percent-encoding are ignored.
var errAmbiguousResource = errors.New("the path matches another resource mapping when case or percent-encoding is ignored")

func (t *providerTemplate) selectMapping(path string, loose bool) *resourceLocation {
	var selected *resourceLocation
	for i := range t.mappings {
		candidate := &t.mappings[i]
		resource := candidate.resource
		if loose {
			resource = strings.ToLower(resource)
		}
		if !resourceMatches(path, resource) {
			continue
		}
		if selected == nil || preferResource(candidate.resource, selected.resource) {
			selected = candidate
		}
	}
	return selected
}

// looseResourcePath is the path in lower case with percent-encoding decoded.
func looseResourcePath(path string) string {
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	return strings.ToLower(path)
}

// resourceMatches mirrors the controller's pathsMatch: "/*" matches every path, an
// exact resource matches itself, and a resource with '*' matches every path that
// starts with the text before its last '*'.
func resourceMatches(path, resource string) bool {
	if resource == "/*" || path == resource {
		return true
	}
	if star := strings.LastIndex(resource, "*"); star >= 0 {
		return strings.HasPrefix(path, resource[:star])
	}
	return false
}

func preferResource(candidate, selected string) bool {
	candidateWild, selectedWild := strings.Contains(candidate, "*"), strings.Contains(selected, "*")
	if candidateWild != selectedWild {
		return !candidateWild
	}
	return len(candidate) > len(selected)
}

// apiContextLength returns how many leading bytes of the path are the API context
// ($version replaced, as llm-cost does). A path a transformer set has no context, so
// it returns 0 when the path does not start with the context as whole segments.
func apiContextLength(shared *policy.SharedContext, path string) int {
	if shared == nil {
		return 0
	}
	ctx := strings.TrimSuffix(strings.ReplaceAll(shared.APIContext, "$version", shared.APIVersion), "/")
	if ctx == "" || !strings.HasPrefix(path, ctx) {
		return 0
	}
	if rest := path[len(ctx):]; rest != "" && rest[0] != '/' && rest[0] != '?' {
		return 0
	}
	return len(ctx)
}

// resourcePath is the path resource mappings are matched against: the request path
// without the API context and the query string, starting with '/'.
func resourcePath(path string, contextLength int) string {
	path = path[contextLength:]
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return path
}
