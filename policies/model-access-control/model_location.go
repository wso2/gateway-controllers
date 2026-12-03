/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

type locationKind string

const (
	locationPayload locationKind = "payload"
	locationHeader  locationKind = "header"
	locationQuery   locationKind = "queryParam"
	locationPath    locationKind = "pathParam"
)

// modelLocation says where the request carries the model. It comes from the requestModel
// of the provider's template, or of the template resource mapping for the path.
type modelLocation struct {
	kind       locationKind
	identifier string
	// segments is the parsed payload JSONPath.
	segments []pathSegment
	// pathRegex is the compiled pathParam expression, and pathGroup the submatch that
	// holds the model (0 is the whole match, which can be read but not rewritten).
	pathRegex *regexp.Regexp
	pathGroup int
}

// pathSegment is one step of a payload JSONPath: an object key, optionally followed
// by an array index ("messages[0]").
type pathSegment struct {
	key      string
	hasIndex bool
	index    int
}

// errAmbiguousModel is a model given more than once: two headers, two query values or
// two JSON keys. An upstream could read a different one than the policy did, so the
// request is rejected whatever onMissingModel says.
var errAmbiguousModel = errors.New("the model is given more than once")

// errMalformedModel is a model location the policy cannot read: undecodable escapes
// or an unparseable body.
var errMalformedModel = errors.New("the model location cannot be read")

var jsonPathSegment = regexp.MustCompile(`^([A-Za-z0-9_-]+)(?:\[(\d+)\])?$`)

func parseModelLocation(raw any) (modelLocation, error) {
	entry, ok := raw.(map[string]any)
	if !ok {
		return modelLocation{}, fmt.Errorf("'requestModel' must be an object")
	}
	location, ok := entry["location"].(string)
	if !ok {
		return modelLocation{}, fmt.Errorf("'requestModel.location' is required and must be a string")
	}
	identifier, err := nonBlankString(entry["identifier"], "requestModel.identifier")
	if err != nil {
		return modelLocation{}, err
	}

	// "body" is the older name of "payload", still accepted by the other model policies.
	if location == "body" {
		location = string(locationPayload)
	}
	loc := modelLocation{kind: locationKind(location), identifier: identifier}
	switch loc.kind {
	case locationPayload:
		segments, err := parseJSONPath(identifier)
		if err != nil {
			return modelLocation{}, fmt.Errorf("'requestModel.identifier' %w", err)
		}
		loc.segments = segments
	case locationHeader:
		if !validHeaderName(identifier) {
			return modelLocation{}, fmt.Errorf("'requestModel.identifier' must be a valid header name, got %q", identifier)
		}
		loc.identifier = strings.ToLower(identifier)
	case locationQuery:
		if hasControl(identifier) || strings.ContainsAny(identifier, "&=#?") {
			return modelLocation{}, fmt.Errorf("'requestModel.identifier' must be a query parameter name, got %q", identifier)
		}
	case locationPath:
		re, group, err := compilePathExpression(identifier)
		if err != nil {
			return modelLocation{}, fmt.Errorf("'requestModel.identifier' is not a valid RE2 expression: %w", err)
		}
		loc.pathRegex = re
		loc.pathGroup = group
	default:
		return modelLocation{}, fmt.Errorf("'requestModel.location' must be one of payload, header, queryParam or pathParam, got %q", location)
	}
	return loc, nil
}

// lookbehindModelGroup names the group that holds the model when a lookbehind
// expression is rewritten.
const lookbehindModelGroup = "mac_model"

// compilePathExpression compiles a pathParam expression and returns the group that
// holds the model: the named group of a rewritten lookbehind, else the first group,
// else 0 (the whole match). RE2 has no lookbehind, so a leading "(?<=prefix)model",
// which other LLM provider templates and policies use, becomes
// "(?:prefix)(?P<mac_model>model)": the same model, read and rewritten in its group.
func compilePathExpression(expression string) (*regexp.Regexp, int, error) {
	const prefix = "(?<="
	normalized, named := expression, false
	if strings.HasPrefix(expression, prefix) {
		body := expression[len(prefix):]
		closing, depth, inClass := -1, 0, false
		for i := 0; i < len(body) && closing < 0; i++ {
			switch body[i] {
			case '\\':
				i++
			case '[':
				inClass = true
			case ']':
				inClass = false
			case '(':
				if !inClass {
					depth++
				}
			case ')':
				if inClass {
					continue
				}
				if depth == 0 {
					closing = i
				} else {
					depth--
				}
			}
		}
		if closing < 0 {
			return nil, 0, fmt.Errorf("unterminated lookbehind")
		}
		behind, model := body[:closing], body[closing+1:]
		if behind == "" || model == "" {
			return nil, 0, fmt.Errorf("a lookbehind must hold a prefix and be followed by the model expression")
		}
		normalized = "(?:" + behind + ")(?P<" + lookbehindModelGroup + ">" + model + ")"
		named = true
	}
	re, err := regexp.Compile(normalized)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case named:
		return re, re.SubexpIndex(lookbehindModelGroup), nil
	case re.NumSubexp() > 0:
		return re, 1, nil
	}
	return re, 0, nil
}

// parseJSONPath accepts the dotted subset of JSONPath the SDK helpers implement
// ("$.model", "$.request.model", "$.items[0].model"), without wildcards and without
// the document root on its own, so a rewrite can always address the value.
func parseJSONPath(identifier string) ([]pathSegment, error) {
	path := strings.TrimPrefix(identifier, "$")
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return nil, fmt.Errorf("must address a field, not the document root")
	}
	parts := strings.Split(path, ".")
	segments := make([]pathSegment, 0, len(parts))
	for _, part := range parts {
		match := jsonPathSegment.FindStringSubmatch(part)
		if match == nil {
			return nil, fmt.Errorf("must be a dotted JSONPath such as $.model, got %q", identifier)
		}
		seg := pathSegment{key: match[1]}
		// The SDK reads "key[0]" as an array index only when the key has no '-', and
		// as a literal key otherwise, so such a path could not be read or rewritten.
		if match[2] != "" && strings.Contains(match[1], "-") {
			return nil, fmt.Errorf("cannot index an array behind a key that contains '-', got %q", identifier)
		}
		if match[2] != "" {
			index, err := strconv.Atoi(match[2])
			if err != nil {
				return nil, fmt.Errorf("has an invalid array index in %q", identifier)
			}
			seg.hasIndex, seg.index = true, index
		}
		segments = append(segments, seg)
	}
	return segments, nil
}

func validHeaderName(name string) bool {
	if name == "" || strings.HasPrefix(name, ":") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return true
}

// --- Header, query and path ---

// extractFromRequestLine reads the model from a header, the query string or the path.
// found is false when the location holds no model. The first contextLength bytes of
// rawPath are the API context, which a path expression never matches.
func (l modelLocation) extractFromRequestLine(headers *policy.Headers, rawPath string, contextLength int) (model string, found bool, err error) {
	switch l.kind {
	case locationHeader:
		values := headers.Get(l.identifier)
		if len(values) == 0 {
			return "", false, nil
		}
		// A comma is how HTTP joins repeated headers, and a proxy in front may have
		// joined two model headers into one value. No model name holds one.
		if len(values) > 1 || strings.Contains(values[0], ",") {
			return "", false, errAmbiguousModel
		}
		return values[0], strings.TrimSpace(values[0]) != "", nil
	case locationQuery:
		match, err := findQueryValue(rawPath, l.identifier)
		if err != nil {
			return "", false, err
		}
		if match.count == 0 {
			return "", false, nil
		}
		// Query parsers disagree on '+': some read a space, others a literal '+'.
		// Only in form bodies is '+' always a space.
		if match.count > 1 || strings.IndexByte(rawPath[match.start:match.end], '+') >= 0 {
			return "", false, errAmbiguousModel
		}
		return match.decoded, strings.TrimSpace(match.decoded) != "", nil
	case locationPath:
		path := rawPath[contextLength:]
		model, _, _, ok, err := l.matchPath(path)
		if err != nil {
			return "", false, err
		}
		if !ok && l.pathNamesModel(path) {
			// The path has the expression's prefix ("model/") but a name the
			// expression cannot read ("model/name_x/"). An upstream reads it anyway,
			// so this is never a request without a model.
			return "", false, errMalformedModel
		}
		return model, ok && strings.TrimSpace(model) != "", nil
	default:
		return "", false, nil
	}
}

// rewriteRequestLine builds the modifications that replace the model in a header,
// the query string or the path. Only the bytes of the model change.
func (l modelLocation) rewriteRequestLine(rawPath string, contextLength int, model string) (headers map[string]string, path *string, err error) {
	switch l.kind {
	case locationHeader:
		// The header is read back as one model only when it holds no comma, the
		// separator of repeated header values.
		if strings.Contains(model, ",") {
			return nil, nil, fmt.Errorf("the fallback model cannot be written into a header: it contains a comma")
		}
		return map[string]string{l.identifier: model}, nil, nil
	case locationQuery:
		match, err := findQueryValue(rawPath, l.identifier)
		if err != nil {
			return nil, nil, err
		}
		if match.count != 1 {
			return nil, nil, errAmbiguousModel
		}
		// QueryEscape writes a space as '+', which query parsers read differently (see
		// extractFromRequestLine); '%20' reads as a space everywhere. A '+' is "%2B".
		escaped := strings.ReplaceAll(url.QueryEscape(model), "+", "%20")
		updated := rawPath[:match.start] + escaped + rawPath[match.end:]
		return nil, &updated, nil
	case locationPath:
		updated, err := l.rewritePath(rawPath[contextLength:], model)
		if err != nil {
			return nil, nil, err
		}
		updated = rawPath[:contextLength] + updated
		return nil, &updated, nil
	default:
		return nil, nil, fmt.Errorf("location %q is not in the request line", l.kind)
	}
}

// matchPath returns the model and the byte range it occupies in the raw (escaped)
// path, which excludes the query string.
//
// The expression runs on the path with every escape decoded except %2F and %25, so
// an encoded separator inside a model ID (an inference-profile ARN carries one) stays
// part of the match instead of ending it. The captured text is then decoded once,
// which is what the upstream reads. A kept escape right after the match means the
// expression could not read the whole model, so the request is rejected rather than
// checked against a prefix of it. For the same reason, when the model group ends the
// match, the next character must end the name: '/', ':' or the end of the path.
func (l modelLocation) matchPath(rawPath string) (model string, start, end int, found bool, err error) {
	if l.pathRegex == nil {
		return "", 0, 0, false, nil
	}
	pathOnly, _ := splitQuery(rawPath)
	decoded, offsets, err := decodePath(pathOnly)
	if err != nil {
		return "", 0, 0, false, err
	}
	// An upstream that reads the path after resolving dot segments, or after decoding
	// it in full, would see another model than the expression matched here.
	if hasDotSegment(decoded) {
		return "", 0, 0, false, errMalformedModel
	}
	full, err := url.PathUnescape(pathOnly)
	if err != nil || hasDotSegment(full) {
		return "", 0, 0, false, errMalformedModel
	}
	// Two matches are two models; an upstream may read the other one, also after
	// decoding encoded slashes.
	if len(l.pathRegex.FindAllStringIndex(decoded, 2)) > 1 || len(l.pathRegex.FindAllStringIndex(full, 2)) > 1 {
		return "", 0, 0, false, errAmbiguousModel
	}
	idx := l.pathRegex.FindStringSubmatchIndex(decoded)
	group := l.pathGroup * 2
	if len(idx) <= group+1 || idx[group] < 0 {
		// The expression matches only once encoded slashes are decoded: the model
		// is hidden from this policy but not from an upstream that decodes them.
		if full != decoded && l.pathRegex.MatchString(full) {
			return "", 0, 0, false, errMalformedModel
		}
		return "", 0, 0, false, nil
	}
	from, to := idx[group], idx[group+1]
	// Servers such as Tomcat strip ";name=value" matrix parameters from a path
	// segment, so the upstream would read only the part before the ';'.
	if strings.IndexByte(decoded[from:to], ';') >= 0 {
		return "", 0, 0, false, errAmbiguousModel
	}
	// "models/([a-z.-]+)" reads "gemini-2.5-flash" from "models/gemini-2.5-flash_x:...",
	// while the provider reads the whole segment.
	if to == idx[1] && to < len(decoded) && decoded[to] != '/' && decoded[to] != ':' {
		return "", 0, 0, false, errMalformedModel
	}
	if touchesKeptEscape(decoded, from, to) {
		return "", 0, 0, false, errMalformedModel
	}
	model, err = url.PathUnescape(decoded[from:to])
	if err != nil {
		return "", 0, 0, false, errMalformedModel
	}
	return model, offsets[from], offsets[to], model != "", nil
}

// touchesKeptEscape reports whether the match [from, to) starts or ends inside a
// kept escape, or has one directly before or after it. Every '%' in a path from
// decodePath starts a kept escape, so in each of these cases the upstream would read
// a longer or different model than the expression matched.
func touchesKeptEscape(decoded string, from, to int) bool {
	for _, pos := range []int{from, to} {
		if (pos >= 1 && decoded[pos-1] == '%') || (pos >= 2 && decoded[pos-2] == '%') {
			return true
		}
	}
	return (from >= 3 && decoded[from-3] == '%') || (to < len(decoded) && decoded[to] == '%')
}

// pathNamesModel reports whether the path holds the literal text that starts the path
// expression ("model/", "models/", "deployments/"), ignoring case and percent-encoding.
// Such a path names a model even when the expression cannot read it.
func (l modelLocation) pathNamesModel(rawPath string) bool {
	if l.pathRegex == nil {
		return false
	}
	prefix, _ := l.pathRegex.LiteralPrefix()
	if prefix == "" {
		return false
	}
	path, _ := splitQuery(rawPath)
	if decoded, err := url.PathUnescape(path); err == nil {
		path = decoded
	}
	return strings.Contains(strings.ToLower(path), strings.ToLower(prefix))
}

// hasDotSegment reports a "." or ".." path segment, which a server resolves before
// routing.
func hasDotSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func (l modelLocation) rewritePath(rawPath, model string) (string, error) {
	if l.pathGroup == 0 {
		return "", fmt.Errorf("the path expression has no capture group to rewrite")
	}
	// PathEscape keeps dots, so these would become dot segments the upstream resolves.
	if model == "." || model == ".." {
		return "", fmt.Errorf("the model %q cannot be written as a path segment", model)
	}
	_, start, end, found, err := l.matchPath(rawPath)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("the path expression no longer matches the request path")
	}
	return rawPath[:start] + url.PathEscape(model) + rawPath[end:], nil
}

// decodePath percent-decodes a path except for %2F and %25, which stay escaped so a
// decoded slash or percent sign can never be mistaken for a separator or a new
// escape. It also returns, for every byte boundary of the result, the matching
// boundary in the raw string, so a rewrite replaces only the model's raw bytes.
func decodePath(raw string) (string, []int, error) {
	var decoded strings.Builder
	offsets := make([]int, 0, len(raw)+1)
	for i := 0; i < len(raw); {
		if raw[i] == '%' {
			if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
				return "", nil, errMalformedModel
			}
			c := unhex(raw[i+1])<<4 | unhex(raw[i+2])
			if c == '/' || c == '%' {
				for k := 0; k < 3; k++ {
					offsets = append(offsets, i+k)
					decoded.WriteByte(raw[i+k])
				}
				i += 3
				continue
			}
			offsets = append(offsets, i)
			decoded.WriteByte(c)
			i += 3
			continue
		}
		offsets = append(offsets, i)
		decoded.WriteByte(raw[i])
		i++
	}
	offsets = append(offsets, len(raw))
	return decoded.String(), offsets, nil
}

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func splitQuery(path string) (pathOnly, query string) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i], path[i+1:]
	}
	return path, ""
}

type queryValue struct {
	decoded    string
	start, end int
	count      int
}

// findQueryValue finds every occurrence of key in the raw query string, decoding keys
// and values once. It keeps the byte range of the first value, so a rewrite can
// replace it without reordering parameters or re-encoding the others; an upstream
// may sign the raw query.
func findQueryValue(rawPath, key string) (queryValue, error) {
	q := strings.IndexByte(rawPath, '?')
	if q < 0 {
		return queryValue{}, nil
	}
	return scanQuery(rawPath, q+1, key)
}

// scanQuery scans the &-separated key=value pairs of raw from offset start. Byte
// ranges in the result are offsets into raw.
//
// Parsers differ on the details: some split on ';' too, some compare keys ignoring
// case or surrounding spaces, some read "model[]" as "model". So every pair is also
// split on ';' and compared the way any of them could; if they would find a model
// this scan did not, the model is ambiguous.
func scanQuery(raw string, start int, key string) (queryValue, error) {
	var result queryValue
	lenient := 0
	for cursor := start; cursor <= len(raw); {
		end := strings.IndexByte(raw[cursor:], '&')
		if end < 0 {
			end = len(raw)
		} else {
			end += cursor
		}
		segment := raw[cursor:end]
		rawKey, rawValue, _ := strings.Cut(segment, "=")
		decodedKey, err := url.QueryUnescape(rawKey)
		if err != nil {
			return queryValue{}, errMalformedModel
		}
		if decodedKey == key {
			// A parser that also splits on ';' reads only the part before it, which
			// may be a model this check never sees.
			if strings.IndexByte(rawValue, ';') >= 0 {
				return queryValue{}, errAmbiguousModel
			}
			value, err := url.QueryUnescape(rawValue)
			if err != nil {
				return queryValue{}, errMalformedModel
			}
			result.count++
			if result.count == 1 {
				result.decoded, result.start, result.end = value, end-len(rawValue), end
			}
		}
		for _, field := range strings.Split(segment, ";") {
			name, _, _ := strings.Cut(field, "=")
			if decoded, err := url.QueryUnescape(name); err == nil {
				name = decoded
			}
			if keyVariant(name, key) {
				lenient++
			}
		}
		if end == len(raw) {
			break
		}
		cursor = end + 1
	}
	if lenient != result.count {
		return queryValue{}, errAmbiguousModel
	}
	return result, nil
}

// keyVariant reports whether some parser reads a query, form or multipart field name
// as key: the name itself, the name in another case or with surrounding spaces (form
// binders such as ASP.NET's), or the name followed by a bracket suffix such as "[]" or
// "[0]" (PHP, Rack, multer). The whole name is compared first, so a key that holds a
// '[' still matches its own variants.
func keyVariant(name, key string) bool {
	if strings.EqualFold(strings.TrimSpace(name), key) {
		return true
	}
	if open := strings.IndexByte(name, '['); open >= 0 {
		return strings.EqualFold(strings.TrimSpace(name[:open]), key)
	}
	return false
}

// --- Form bodies ---

type formKind int

const (
	formNone formKind = iota
	formURLEncoded
	formMultipart
)

// requestForm reports whether the body is a form, which is how endpoints such as
// /audio/transcriptions and /images/edits carry the model, and returns the multipart
// boundary. A form content type that cannot be parsed is errMalformedModel.
func requestForm(headers *policy.Headers) (formKind, string, error) {
	values := headers.Get("content-type")
	if len(values) != 1 {
		return formNone, "", nil
	}
	lower := strings.ToLower(strings.TrimSpace(values[0]))
	isURLEncoded := strings.HasPrefix(lower, "application/x-www-form-urlencoded")
	isMultipart := strings.HasPrefix(lower, "multipart/")
	if !isURLEncoded && !isMultipart {
		return formNone, "", nil
	}
	mediaType, params, err := mime.ParseMediaType(values[0])
	if err != nil {
		return formNone, "", errMalformedModel
	}
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return formURLEncoded, "", nil
	case strings.HasPrefix(mediaType, "multipart/"):
		if params["boundary"] == "" {
			return formNone, "", errMalformedModel
		}
		return formMultipart, params["boundary"], nil
	}
	return formNone, "", nil
}

// formKey is the form field that carries the model: the JSONPath's single top-level
// key ("$.model" -> "model"). A nested path has no form equivalent.
func (l modelLocation) formKey() string {
	if len(l.segments) != 1 || l.segments[0].hasIndex {
		return ""
	}
	return l.segments[0].key
}

// extractFromForm reads the model field of a form body. A field given more than once
// is errAmbiguousModel; a body that cannot be parsed is errMalformedModel.
func extractFromForm(kind formKind, boundary string, body []byte, key string) (string, bool, error) {
	switch kind {
	case formURLEncoded:
		match, err := scanQuery(string(body), 0, key)
		if err != nil {
			return "", false, err
		}
		if match.count > 1 {
			return "", false, errAmbiguousModel
		}
		return match.decoded, match.count == 1 && strings.TrimSpace(match.decoded) != "", nil
	case formMultipart:
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		var model string
		count, parts := 0, 0
		for {
			// Raw parts: the value is read as sent, as an upstream reads it.
			part, err := reader.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return "", false, errMalformedModel
			}
			parts++
			name, err := partName(part)
			if err != nil {
				return "", false, err
			}
			if name != key {
				if keyVariant(name, key) {
					return "", false, errAmbiguousModel
				}
				continue
			}
			if len(part.Header.Values("Content-Transfer-Encoding")) > 0 {
				return "", false, errMalformedModel
			}
			count++
			if count > 1 {
				return "", false, errAmbiguousModel
			}
			// The longest name evaluate accepts is maxModelLength characters of up to
			// utf8.UTFMax bytes each; one byte more is enough for it to reject a value.
			limit := utf8.UTFMax*maxModelLength + 1
			value, err := io.ReadAll(io.LimitReader(part, int64(limit)))
			if err != nil || len(value) >= limit {
				// A truncated value must not be trimmed and checked: the upstream reads
				// the whole field.
				return "", false, errMalformedModel
			}
			model = string(value)
		}
		// A form with no part at all is not a form any client sends.
		if parts == 0 {
			return "", false, errMalformedModel
		}
		return model, count == 1 && strings.TrimSpace(model) != "", nil
	}
	return "", false, nil
}

// rfc2231Name matches an extended name parameter (name*=charset”value).
var rfc2231Name = regexp.MustCompile(`(?i)(^|;)\s*name\*`)

// partName returns the form field name of a multipart part. Parsers disagree on a
// part with more than one Content-Disposition header, a repeated or malformed
// parameter, or an RFC 2231 encoded name: one may see "model" where another sees
// nothing. Any of these is errMalformedModel, so the policy and the upstream always
// agree on which part carries the model.
func partName(part *multipart.Part) (string, error) {
	values := part.Header.Values("Content-Disposition")
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 || rfc2231Name.MatchString(values[0]) {
		return "", errMalformedModel
	}
	disposition, params, err := mime.ParseMediaType(values[0])
	if err != nil || disposition != "form-data" {
		return "", errMalformedModel
	}
	return params["name"], nil
}

// rewriteForm replaces the model field of a form body. A URL-encoded body changes
// only the value's bytes. A multipart body is written again with the same boundary,
// through the parser that read the model: the data of every other part is copied byte
// for byte, and part headers are written in canonical form and sorted order.
func rewriteForm(kind formKind, boundary string, body []byte, key, model string) ([]byte, error) {
	switch kind {
	case formURLEncoded:
		raw := string(body)
		match, err := scanQuery(raw, 0, key)
		if err != nil {
			return nil, err
		}
		if match.count != 1 {
			return nil, errAmbiguousModel
		}
		return []byte(raw[:match.start] + url.QueryEscape(model) + raw[match.end:]), nil
	case formMultipart:
		// A value holding the boundary would read as a delimiter, ending the model
		// part or the whole form early. A capture fallback lets the client choose it.
		if strings.Contains(model, "--"+boundary) {
			return nil, fmt.Errorf("the model contains the multipart boundary")
		}
		reader := multipart.NewReader(bytes.NewReader(body), boundary)
		var buf bytes.Buffer
		writer := multipart.NewWriter(&buf)
		if err := writer.SetBoundary(boundary); err != nil {
			return nil, err
		}
		for {
			part, err := reader.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, errMalformedModel
			}
			header := textproto.MIMEHeader{}
			for name, values := range part.Header {
				header[name] = append([]string(nil), values...)
			}
			name, err := partName(part)
			if err != nil {
				return nil, err
			}
			isModel := name == key
			out, err := writer.CreatePart(header)
			if err != nil {
				return nil, err
			}
			if isModel {
				_, err = io.WriteString(out, model)
			} else {
				_, err = io.Copy(out, part)
			}
			if err != nil {
				return nil, errMalformedModel
			}
		}
		if err := writer.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	return nil, fmt.Errorf("the body is not a form")
}

// --- Payload ---

// payloadValue is the JSON value at a JSONPath: its raw bytes and their range in the
// body. raw is nil when the path holds no value.
type payloadValue struct {
	raw        json.RawMessage
	start, end int
}

// readPayload reads a JSON body strictly, in one pass, and returns the value at the
// JSONPath.
//
// The body must be one JSON object of valid UTF-8 with nothing after it, that
// encoding/json (what the transformers use) can decode: a number out of the float64
// range fails there, so it fails here. A key repeated along the path, exactly or
// differing only in case, is errAmbiguousModel, because Go keeps the last value while
// an upstream may read the first.
func readPayload(body []byte, segments []pathSegment) (payloadValue, error) {
	if !utf8.Valid(body) {
		return payloadValue{}, errMalformedModel
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return payloadValue{}, errMalformedModel
	}
	var value payloadValue
	if err := walkContainer(dec, '{', segments, &value); err != nil {
		return payloadValue{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return payloadValue{}, errMalformedModel
	}
	return value, nil
}

// stringValue returns the value as a string. present is false for a missing value or
// null; ok is false for any other value that is not a string.
func (v payloadValue) stringValue() (model string, present, ok bool) {
	if v.raw == nil || string(v.raw) == "null" {
		return "", false, true
	}
	if err := json.Unmarshal(v.raw, &model); err != nil {
		return "", true, false
	}
	return model, true, true
}

// splice returns the body with only the value's bytes replaced by model as a JSON
// string. Everything else, key order and spacing included, stays as the client sent it.
func (v payloadValue) splice(body []byte, model string) ([]byte, error) {
	if v.raw == nil {
		return nil, fmt.Errorf("the body holds no model to replace")
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(model); err != nil {
		return nil, err
	}
	replacement := bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))
	out := make([]byte, 0, len(body)-len(v.raw)+len(replacement))
	out = append(out, body[:v.start]...)
	out = append(out, replacement...)
	return append(out, body[v.end:]...), nil
}

// walkValue consumes one JSON value. remaining is the part of the model's path that
// starts at this value; nil means the value is off the path. The value at the end of
// the path is recorded in found.
func walkValue(dec *json.Decoder, remaining []pathSegment, found *payloadValue) error {
	tok, err := dec.Token()
	if err != nil {
		return errMalformedModel
	}
	if delim, ok := tok.(json.Delim); ok {
		return walkContainer(dec, delim, remaining, found)
	}
	return nil
}

// walkContainer consumes the members or elements of the object or array whose opening
// delimiter was just read, and its closing delimiter.
func walkContainer(dec *json.Decoder, delim json.Delim, remaining []pathSegment, found *payloadValue) error {
	switch delim {
	case '{':
		var seen map[string]struct{}
		foldMatches := 0
		// Only an object-key step applies to an object; an index step expects an array.
		if len(remaining) > 0 && remaining[0].key != "" {
			seen = map[string]struct{}{}
		}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return errMalformedModel
			}
			key, _ := keyTok.(string)
			var child []pathSegment
			target := false
			if seen != nil {
				if _, dup := seen[key]; dup {
					return errAmbiguousModel
				}
				seen[key] = struct{}{}
				// Go decodes JSON into a struct ignoring key case, and the last match
				// wins, so a later policy or upstream could read "MODEL" where this
				// policy read "model". Two keys on the path that differ only in case
				// are ambiguous.
				if strings.EqualFold(key, remaining[0].key) {
					foldMatches++
					if foldMatches > 1 {
						return errAmbiguousModel
					}
				}
				if key == remaining[0].key {
					child = descend(remaining)
					target = child == nil
				}
			}
			if err := walkChild(dec, child, target, found); err != nil {
				return err
			}
		}
	case '[':
		for i := 0; dec.More(); i++ {
			var child []pathSegment
			target := false
			if len(remaining) > 0 && remaining[0].key == "" && remaining[0].index == i {
				child = remaining[1:]
				target = len(child) == 0
			}
			if err := walkChild(dec, child, target, found); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return errMalformedModel
	}
	return nil
}

// walkChild consumes one member or element: the value at the end of the path is
// recorded, a value on the path is walked, and any other value is decoded the way the
// transformers decode it, so a body they cannot read fails here too.
func walkChild(dec *json.Decoder, child []pathSegment, target bool, found *payloadValue) error {
	if len(child) > 0 {
		return walkValue(dec, child, found)
	}
	if !target {
		var skipped any
		if err := dec.Decode(&skipped); err != nil {
			return errMalformedModel
		}
		return nil
	}
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil || json.Unmarshal(raw, new(any)) != nil {
		return errMalformedModel
	}
	end := int(dec.InputOffset())
	*found = payloadValue{raw: raw, start: end - len(raw), end: end}
	return nil
}

// descend returns the path below the object key remaining[0].key: an index step when
// the segment has one, the next segment otherwise, or nil at the end of the path.
func descend(remaining []pathSegment) []pathSegment {
	if remaining[0].hasIndex {
		step := []pathSegment{{index: remaining[0].index}}
		return append(step, remaining[1:]...)
	}
	if len(remaining) == 1 {
		return nil
	}
	return remaining[1:]
}
