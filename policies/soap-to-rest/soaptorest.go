/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

// Package soaptorest exposes a SOAP operation as a REST resource: it builds a
// SOAP envelope from the REST request and turns the SOAP response, or fault,
// back into JSON.
package soaptorest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// SOAPToRESTPolicy transforms one REST operation to and from one SOAP operation.
type SOAPToRESTPolicy struct {
	cfg *config
}

// GetPolicy is the v1alpha2 factory entry point.
func GetPolicy(_ policy.PolicyMetadata, params map[string]interface{}) (policy.Policy, error) {
	cfg, err := parseConfig(params)
	if err != nil {
		return nil, fmt.Errorf("invalid soap-to-rest configuration: %w", err)
	}
	return &SOAPToRESTPolicy{cfg: cfg}, nil
}

func (p *SOAPToRESTPolicy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeBuffer,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeBuffer,
	}
}

// ─── request ────────────────────────────────────────────────────────────────

// OnRequestBody builds the SOAP envelope and rewrites the request into a POST
// to the backend's SOAP endpoint.
func (p *SOAPToRESTPolicy) OnRequestBody(_ context.Context, reqCtx *policy.RequestContext, _ map[string]interface{}) policy.RequestAction {
	envelope, path, err := p.transformRequest(reqCtx)
	if err != nil {
		var reqErr *requestError
		if errors.As(err, &reqErr) {
			return clientError(reqErr)
		}
		if errors.Is(err, errTooComplex) {
			return clientError(&requestError{kind: errBody, message: "request body is too complex to convert"})
		}
		slog.Error("soap-to-rest: failed to build SOAP request", "error", err)
		return mediationFailure(err)
	}

	headers := p.cfg.soapHeaders()
	headers["content-length"] = fmt.Sprintf("%d", len(envelope))
	method := http.MethodPost
	return policy.UpstreamRequestModifications{
		Body:         envelope,
		HeadersToSet: headers,
		Method:       &method,
		Path:         &path,
	}
}

func (p *SOAPToRESTPolicy) transformRequest(reqCtx *policy.RequestContext) ([]byte, string, error) {
	pathOnly, query, err := splitPathAndQuery(reqCtx.Path)
	if err != nil {
		return nil, "", err
	}
	operationPath := ""
	apiContext := ""
	if reqCtx.SharedContext != nil {
		operationPath = reqCtx.OperationPath
		apiContext = reqCtx.APIContext
	}
	pathParams, err := extractPathParams(operationPath, pathOnly)
	if err != nil {
		return nil, "", err
	}

	body, err := p.readJSONBody(reqCtx)
	if err != nil {
		return nil, "", err
	}

	envelope, err := p.cfg.buildEnvelope(soapRequest{body: body, pathParams: pathParams, query: query})
	if err != nil {
		return nil, "", err
	}
	return envelope, backendRequestPath(apiContext, pathOnly, p.cfg.backendPath), nil
}

// errBodyRequired rejects a request without a body. The engine runs body
// policies inline for such a request, but the gateway cannot attach a body to
// a request whose headers already ended the stream: the backend would receive
// a Content-Length with no body and wait for it. Until the engine supports
// that, the client must send a body ("{}" when every value comes from the
// path or query string).
var errBodyRequired = &requestError{
	kind:    errBody,
	message: "a JSON request body is required; send {} when every value comes from the path or query string",
}

// readJSONBody parses the client's JSON body, which must be present.
func (p *SOAPToRESTPolicy) readJSONBody(reqCtx *policy.RequestContext) (interface{}, error) {
	if reqCtx.Body == nil || !reqCtx.Body.Present || len(strings.TrimSpace(string(reqCtx.Body.Content))) == 0 {
		return nil, errBodyRequired
	}
	if !isJSONContentType(firstHeader(reqCtx.Headers, "content-type")) {
		return nil, &requestError{kind: errHeader, message: "Content-Type must be application/json"}
	}
	body, err := parseOrderedJSON(reqCtx.Body.Content)
	if err != nil {
		if errors.Is(err, errTooComplex) {
			return nil, err
		}
		return nil, &requestError{kind: errBody, message: "request body is not valid JSON"}
	}
	return body, nil
}

// ─── response ───────────────────────────────────────────────────────────────

// OnResponseBody converts the SOAP response to JSON, or a SOAP fault to a JSON
// error declared as a gateway fault.
func (p *SOAPToRESTPolicy) OnResponseBody(_ context.Context, respCtx *policy.ResponseContext, _ map[string]interface{}) policy.ResponseAction {
	status := respCtx.ResponseStatus
	if respCtx.ResponseBody == nil || !respCtx.ResponseBody.Present || len(respCtx.ResponseBody.Content) == 0 {
		if status >= 400 {
			// Nothing to convert; the gateway already records the backend's status.
			return policy.DownstreamResponseModifications{}
		}
		return jsonResponse(nil, []byte("{}"))
	}
	content := respCtx.ResponseBody.Content

	if !isXMLContentType(firstHeader(respCtx.UpstreamHeaders(), "content-type")) {
		if status >= 400 {
			// A non-SOAP error (a proxy's 503 page, say) is the backend's own
			// failure, not this policy's: pass it through untouched.
			return policy.DownstreamResponseModifications{}
		}
		return mediationFailureResponse(errors.New("backend response is not XML"))
	}
	if len(content) > p.cfg.maxResponseBodyBytes {
		return mediationFailureResponse(fmt.Errorf("backend response is %d bytes, above the %d-byte limit", len(content), p.cfg.maxResponseBodyBytes))
	}

	root, err := parseXML(content)
	if err != nil {
		return mediationFailureResponse(err)
	}
	payload, envelopeNS, err := soapBody(root)
	if err != nil {
		return mediationFailureResponse(err)
	}

	if isFault(payload, envelopeNS) {
		return p.faultResponse(extractFault(payload, envelopeNS))
	}
	return jsonResponse(nil, p.cfg.payloadJSON(payload))
}

func (p *SOAPToRESTPolicy) faultResponse(f soapFault) policy.ResponseAction {
	status := p.cfg.serverFaultStatus
	if f.isClientFault() {
		status = p.cfg.clientFaultStatus
	}
	action := jsonResponse(&status, p.cfg.faultBody(f))
	action.IsFault = true
	action.Fault = &policy.FaultDetails{
		// A dedicated SDK code for backend protocol faults does not exist yet;
		// mediation-failed is the agreed stand-in for v1.
		Code:        policy.FaultCodeMediationFailed,
		Type:        policy.FaultTypeMediation,
		Direction:   policy.DirectionResponse,
		Message:     "Backend service returned a SOAP fault",
		Description: f.description(),
	}
	return action
}

// ─── response helpers ───────────────────────────────────────────────────────

func jsonResponse(status *int, body []byte) policy.DownstreamResponseModifications {
	return policy.DownstreamResponseModifications{
		StatusCode: status,
		Body:       body,
		HeadersToSet: map[string]string{
			"content-type":   "application/json",
			"content-length": fmt.Sprintf("%d", len(body)),
		},
	}
}

func errorBody(errorText, message string) []byte {
	body, _ := json.Marshal(map[string]string{"error": errorText, "message": message})
	return body
}

// clientError rejects a request the policy cannot map. The message is the
// policy's own wording and never quotes the client's payload.
func clientError(e *requestError) policy.RequestAction {
	status := http.StatusBadRequest
	code := policy.FaultCodeInvalidRequestBody
	switch e.kind {
	case errURI:
		code = policy.FaultCodeInvalidRequestURI
	case errHeader:
		status = http.StatusUnsupportedMediaType
		code = policy.FaultCodeInvalidRequestHeader
	}
	body := errorBody(http.StatusText(status), e.message)
	return policy.ImmediateResponse{
		StatusCode: status,
		Headers: map[string]string{
			"content-type":   "application/json",
			"content-length": fmt.Sprintf("%d", len(body)),
		},
		Body:    body,
		IsFault: true,
		Fault: &policy.FaultDetails{
			Code:        code,
			Type:        policy.FaultTypeValidation,
			Direction:   policy.DirectionRequest,
			Message:     e.message,
			Description: e.message,
		},
	}
}

func mediationFailure(err error) policy.RequestAction {
	body := errorBody("Internal Server Error", "The request could not be converted for the backend service.")
	return policy.ImmediateResponse{
		StatusCode: http.StatusInternalServerError,
		Headers: map[string]string{
			"content-type":   "application/json",
			"content-length": fmt.Sprintf("%d", len(body)),
		},
		Body:    body,
		IsFault: true,
		Fault: &policy.FaultDetails{
			Code:        policy.FaultCodeMediationFailed,
			Type:        policy.FaultTypeMediation,
			Direction:   policy.DirectionRequest,
			Message:     "SOAP request conversion failed",
			Description: err.Error(),
		},
	}
}

// mediationFailureResponse reports a backend response the policy could not
// convert. The client sees a generic 502; the reason goes to Description only,
// since it can describe the backend.
func mediationFailureResponse(err error) policy.ResponseAction {
	slog.Warn("soap-to-rest: backend response could not be converted", "error", err)
	status := http.StatusBadGateway
	action := jsonResponse(&status, errorBody("Bad Gateway", "The backend service returned a response that could not be converted."))
	action.IsFault = true
	action.Fault = &policy.FaultDetails{
		Code:        policy.FaultCodeMediationFailed,
		Type:        policy.FaultTypeMediation,
		Direction:   policy.DirectionResponse,
		Message:     "SOAP response conversion failed",
		Description: err.Error(),
	}
	return action
}

// ─── header helpers ─────────────────────────────────────────────────────────

func firstHeader(headers *policy.Headers, name string) string {
	if headers == nil {
		return ""
	}
	if values := headers.Get(name); len(values) > 0 {
		return values[0]
	}
	return ""
}

func mediaType(contentType string) string {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt, _, _ = strings.Cut(contentType, ";")
	}
	return strings.ToLower(strings.TrimSpace(mt))
}

func isJSONContentType(contentType string) bool {
	mt := mediaType(contentType)
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

func isXMLContentType(contentType string) bool {
	mt := mediaType(contentType)
	return mt == "text/xml" || mt == "application/xml" || strings.HasSuffix(mt, "+xml")
}
