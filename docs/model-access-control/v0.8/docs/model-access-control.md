---
title: "Overview"
---

# Model Access Control

## Overview

The Model Access Control policy checks the model a request asks for against an allow list or a deny list. A permitted model passes unchanged. A denied model is rejected with `404 model_not_found`, or sent to a fallback model when one is configured. Responses are not changed.

The policy finds the model where the provider's template says: in the body, a header, the query string or the path. It looks up the template of the provider the request goes to at request time, so it works on LLM providers and LLM proxies, and after a transformer that changes the request to the provider's format. The template, or one of its resource mappings, must say where each endpoint carries its model (see Notes).

Use it to:

- give each LLM proxy its own set of models, when several proxies share one provider;
- block expensive or unapproved models;
- send old or unapproved model names to an approved model instead of failing the request.

Attach it **after** every router and transformer, and before any policy that signs the request (see Where to Attach).

## Features

- Allow mode (only the listed models pass) and deny mode (the listed models are blocked).
- Exact model names, compared ignoring case and outer spaces, plus regular expressions that must match the whole name.
- Reads the model from the location in the provider's template, including the template's resource mappings: a JSON body, a form or multipart body, a header, a query parameter or a path segment.
- Works after `openai-to-*` transformers: on AWS Bedrock and Gemini it checks the model in the path the transformer built.
- Picks the template of the provider a router selected (`selected_provider`), else the route's provider.
- Fallback for a denied model: ordered mappings (regular expressions with capture groups), then one fallback model.
- A configurable status for a denied model (`404` by default).
- Rewrites only the model: the bytes of the JSON value, the URL-encoded form field, the header, the query value or the path segment. Everything else is forwarded as the client sent it. A multipart body is written again with the same boundary: the data of every other part is kept, and part headers are written in canonical form.
- Fails closed: a request whose model cannot be read the way the provider reads it is rejected, never forwarded unchecked.
- Requests with no model (for example `GET /models` or a file upload) can be forwarded with `onMissingModel: skip`.
- Declares a fault on every rejection, and publishes the decision in metadata and analytics.

## Configuration

### User Parameters (API Definition)

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `mode` | string | No | `allow` | `allow` permits only the listed models. `deny` blocks the listed models. |
| `models` | string array | Yes | - | Model names, 1 to 100. Matching ignores case and outer spaces. |
| `modelPatterns` | string array | No | - | More models, as RE2 regular expressions that must match the whole name, at most 50. Matching ignores case; start a pattern with `(?-i)` to make it case-sensitive. |
| `onMissingModel` | string | No | `deny` | What to do with a request that has no model. `deny` rejects it with 400. `skip` forwards some of these requests unchecked (see Notes). |
| `fallback` | object | No | - | Sends a denied model to another model instead of rejecting it. Set `model`, `mappings` or both. |
| `deniedStatusCode` | integer | No | `404` | HTTP status for a denied model that has no fallback, from 400 to 499. The response body stays `model_not_found`. Other rejections keep their status. |

`fallback` fields:

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `model` | string | No | - | Model sent instead of a denied model when no mapping matches. It is an administrator's choice, so it is not checked against the access rule. |
| `mappings` | object array | No | - | Fallbacks for specific models, 1 to 50, tried in order; the first match wins. |
| `mappings[].fromPattern` | string | Yes | - | RE2 regular expression that must match the whole denied model. Case-sensitive; start it with `(?i)` to ignore case. |
| `mappings[].to` | string | Yes | - | Model sent instead. `$1`, `${1}` or `${name}` inserts a group from `fromPattern`; `$$` is a literal `$`. A target built from a group must itself pass the access rule. |

Only these settings are read. Any other key is ignored, including the template values the gateway adds to a per-operation attachment.

The policy has no system parameters.

### build.yaml entry

Add the policy under `policies:` in `/gateway/build.yaml` of the `api-platform` repository:

```yaml
- name: model-access-control
  gomodule: github.com/wso2/gateway-controllers/policies/model-access-control@v0
```

## Where to Attach

- **On an LLM provider.** The rule applies to every request to the provider, including the requests its proxies send.
- **On an LLM proxy.** Each proxy has its own rule. Use this when several proxies share one provider and each app needs its own models. When the provider also has the policy, both rules apply: the proxy's first, then the provider's.

In both cases:

- **Order.** Attach the policy after every router, transformer and policy that changes the model, the path or the provider. In `globalPolicies`, list order is run order, and operation policies run after global ones. When both are per operation, put them on the same path.
- **Transformers as policies.** On a proxy, add transformers as policies, not through the `transformer` field of the proxy's provider: the gateway adds a field transformer after all user policies, so this policy cannot follow it. On Bedrock and Gemini such calls get 500; on other providers a request with no model gets 400.
- **Per operation.** A policy attached to one path does not check other paths. A proxy routes every path, so a native call such as `POST /model/<id>/converse` can reach the provider. Attach the policy in `globalPolicies`, or on `/*`.

## Reference Scenarios

### One Bedrock provider, a proxy limited to two models

OpenAI-format clients call the proxy. The transformer turns the request into a Bedrock Converse call (`/model/<id>/converse`), and the policy checks the model in that path. A denied model is sent to `us.amazon.nova-lite-v1:0`. A request with no model gets the transformer's own `model`, which the policy checks too.

```yaml
apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: LlmProxy
metadata:
  name: app-a
spec:
  displayName: App A
  version: v1.0
  context: /app-a
  provider:
    id: bedrock-provider
  globalPolicies:
    - name: openai-to-bedrock-transformer
      version: v0
      params:
        model: us.amazon.nova-lite-v1:0
    - name: model-access-control
      version: v0
      params:
        mode: allow
        models:
          - us.amazon.nova-lite-v1:0
          - us.anthropic.claude-3-5-haiku-20241022-v1:0
        fallback:
          model: us.amazon.nova-lite-v1:0
```

| Request (`POST /app-a/chat/completions`) | Result |
|-----------------------------------------|--------|
| `"model": "us.amazon.nova-lite-v1:0"` | Sent to `/model/us.amazon.nova-lite-v1:0/converse` |
| `"model": "meta.llama3-70b-instruct-v1:0"` | Sent to `/model/us.amazon.nova-lite-v1:0/converse` (fallback) |
| no `model` | The transformer uses its `model`; the policy checks it |

Without `fallback`, the denied model gets `404 model_not_found`. A second proxy on the same provider can have its own list.

### A deny list on an OpenAI provider, with mappings

```yaml
apiVersion: gateway.api-platform.wso2.com/v1alpha1
kind: LlmProvider
metadata:
  name: openai-provider
spec:
  displayName: OpenAI
  version: v1.0
  template: openai
  context: /openai
  upstream:
    url: https://api.openai.com/v1
  accessControl:
    mode: allow_all
  globalPolicies:
    - name: model-access-control
      version: v0
      params:
        mode: deny
        models:
          - gpt-4
        modelPatterns:
          - o1-.*
        fallback:
          mappings:
            - fromPattern: "gpt-4"
              to: gpt-4o
            - fromPattern: "o1-(.*)"
              to: o3-$1
```

`gpt-4` is sent as `gpt-4o`. `o1-mini` becomes `o3-mini`, which is sent only if it passes the access rule (it is not on the deny list, so it does). Other models pass unchanged.

### Several providers behind a router

Each transformer is a policy with its own `providerId`, so only the selected provider's transformer runs. The policy then reads the selected provider's template.

```yaml
  globalPolicies:
    - name: llm-header-router
      version: v0
      params:
        headerName: x-provider
        defaultProvider: bedrock-provider
        mappings:
          - headerValue: anthropic
            provider: anthropic-provider
    - name: openai-to-bedrock-transformer
      version: v0
      params: { providerId: bedrock-provider }
    - name: openai-to-anthropic-transformer
      version: v0
      params: { providerId: anthropic-provider }
    - name: model-access-control
      version: v0
      params:
        models: [us.amazon.nova-lite-v1:0, claude-haiku-4-5]
```

A request with `x-provider: anthropic` goes to `anthropic-provider`, which must be one of the proxy's providers. Any other request goes to `defaultProvider`. Set `defaultProvider`: when no provider is selected, every transformer runs and the request fails.

### Error responses

A denied model, with no fallback (`404`, or the status set in `deniedStatusCode`):

```json
{"error":{"message":"The model does not exist or you do not have access to it.","type":"invalid_request_error","param":"model","code":"model_not_found"}}
```

A request without one usable model: none, more than one, or a body the provider could read another way (`400`):

```json
{"error":{"message":"The request must specify exactly one valid model.","type":"invalid_request_error","param":"model","code":"invalid_model"}}
```

The policy cannot check the request because of how the gateway is set up, for example when it is attached before a transformer that moves the model into the path (`500`):

```json
{"error":{"message":"The request could not be processed.","type":"server_error","code":"configuration_error"}}
```

No response names a model, a fallback or a provider.

| Status | Fault code | Fault type |
|--------|------------|------------|
| 404 (or `deniedStatusCode`) | `FaultCodeAuthForbidden` | authorization |
| 400 (body) | `FaultCodeInvalidRequestBody` | validation |
| 400 (header) | `FaultCodeInvalidRequestHeader` | validation |
| 400 (query or path) | `FaultCodeInvalidRequestURI` | validation |
| 500 | `FaultCodeMediationFailed` | mediation |

## How it Works

1. **Provider.** `selected_provider` when a router set it, else `provider_name`. On a proxy, `provider_name` is the primary provider.
2. **Template.** The provider's template, from the gateway's template store.
3. **Location.** The template's `requestModel`, or the `requestModel` of the resource mapping that matches the current path (without the API context). An exact resource beats a wildcard, and a longer one beats a shorter one. Matching is case-sensitive, as in the gateway; a path that picks another mapping when case or percent-encoding is ignored gets 400.
4. **Read.** The model is read from the request as it is now, after every earlier policy. The policy runs in the request body phase.
5. **Decide.** A permitted model passes unchanged. A denied model goes to the first matching mapping, then `fallback.model`, else 404.
6. **Rewrite.** Only the model is changed. On a header, query or path location, a top-level `model` in a JSON body is changed too, so a later transformer cannot rebuild the path from the old model.

The policy publishes these metadata keys for later policies: `model_access_control.requested_model`, `model_access_control.effective_model`, `model_access_control.decision` (`permitted`, `mapped`, `denied`, `invalid`, `skipped` or `error`) and `model_access_control.mapping_matched`. Analytics get `model_access_decision`, `requested_model`, `effective_model` and `mapping_matched`. After a fallback, a transformer's stored model (`openai_to_<provider>_effective_model`) is set to the fallback.

## Notes

- **Wrong order.** When the template says the model is in the path, the path has none and the JSON body has a `model`, a transformer has not run yet. The request gets 500 `configuration_error`, logged at `ERROR` once per route, cause and provider, then at `DEBUG`. An endpoint that carries its model only in the body on such a provider gets the same 500 and is not supported: Gemini `POST /v1beta/cachedContents`, and the OpenAI-compatible endpoints of Gemini (`/v1beta/openai/*`) and AWS Bedrock (`/openai/v1/*`).
- **Path and body.** When the model is in a header, query or path and the JSON body also has a top-level `model`, both must name the same model, or the request gets 400.
- **Strict bodies.** A body that looks like JSON is read as JSON whatever its `Content-Type`. Invalid UTF-8, trailing data, a top-level array, a repeated `model` key (also in another case), a number out of range and a model that is not a string all get 400, with `skip` too.
- **Settings the policy cannot load.** The gateway checks the settings against the schema when they are deployed. It cannot check a regular expression in `modelPatterns` or `fromPattern`, a capture group in `to` that `fromPattern` does not define, or a control or invisible character in a model name. Such a setting is deployed, and then every request on the route gets 500, also on a route that worked before the update. The runtime log names the setting in an `ERROR` line, `model-access-control: invalid configuration`. Check that log after each change.
- **`skip`.** Forwards a request with no model only when it is a `GET`, `HEAD`, `DELETE` or `OPTIONS` request, has a binary body, or is a form without a `model` field. A JSON body without a model is skipped only on those four methods. A text body, a body in an encoding the gateway did not decode, and a path that names a model the template cannot read (for example `model/<name>/` with a character outside the template's expression) are never skipped. A skipped request is not checked, so the provider may use its default model: OpenAI `POST /images/edits` without `model`, for example. A form that names its model in another field is not checked either: OpenAI `POST /realtime/calls` carries it in the `session` field. Use `skip` only when the provider's default models are acceptable.
- **Query values.** A model in the query string must not contain a raw `+`: query parsers disagree on whether it means a space. Send `%2B` or `%20` instead.
- **Model names.** A requested model longer than 1024 characters, or with a control character, an invisible character (such as U+200B) or invalid UTF-8, gets 400. Configured names that differ only in case or outer spaces count as one model. List every form clients send: `us.<id>` and `<id>` are different names.
- **Azure deployment paths** are checked only when the `azure-openai` and `azureai-foundry` templates map `/openai/deployments/*` to the deployment in the path.
- **Router names.** A router that sets `selected_provider` to an alias or a different case than the provider id gets 500: the template is looked up by the exact id.
- **Bedrock ARNs** on gateway 1.2.0 need an update level whose `awsbedrock` template allows `%` in the model path.
- **Round-robin routing** that changes the model after this policy is not checked. List the policy after the router.
- **API context.** The API context is removed from the path before the location is read. A transformer-built path that starts with the same text as the context (a context of `/model` on Bedrock, for example) loses that part too, so the model is not found and the request gets 400. Do not use a context that starts a provider path.
