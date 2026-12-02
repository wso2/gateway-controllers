---
title: "Overview"
---
# Model Allow List

## Overview

The Model Allow List policy limits an LLM proxy to a list of models. Several proxies can share one LLM provider, and each proxy can allow a different set of models.

The policy reads the top-level `model` field of an OpenAI-format JSON request. A listed model goes through unchanged. A model that is not listed is rejected with `404 model_not_found`, or replaced with a fallback model. A request that names no model gets the fallback model.

The check runs before the request reaches the provider, so a model that is not allowed never reaches it.

## Features

- A list of allowed models per proxy, on a shared provider.
- For a model that is not listed: reject it, or send the fallback model instead.
- A fallback model for requests that name no model.
- Works with every `openai-to-*` transformer, and with OpenAI-format providers that need no transformer.
- Needs nothing from the provider template, so it works proxy-wide (`globalPolicies`), with no gateway change.
- Fails closed: a body it cannot read safely is rejected, and a policy placed after a transformer returns an error instead of checking the wrong thing.
- Errors use the OpenAI error shape and never name the requested or the configured models.

## Parameters

| Name | Required | Default | Description |
|------|----------|---------|-------------|
| `allowedModels` | Yes | – | The models this route may use: 1 to 100 unique names. Matching is exact: case-sensitive, with no trimming. Write each model ID exactly as clients send it. |
| `fallbackModel` | No | – | Sent when the request names no model, and, when `onNotAllowed` is `fallback`, in place of a model that is not listed. It always counts as allowed, so it does not need to be in `allowedModels`. |
| `onNotAllowed` | No | `reject` | `reject` returns `404 model_not_found` without calling the upstream. `fallback` sends `fallbackModel` instead, and requires `fallbackModel`. |

In `globalPolicies`, the gateway checks these rules when the proxy is deployed, so a configuration the policy cannot use is refused with `400`. On gateway 1.2.0, the params of a per-operation attachment are not checked at deploy time. A bad value there is found when the route is built, and requests on that route then fail.

## How it decides

| Request | Result |
|---------|--------|
| The model is in `allowedModels`, or equals `fallbackModel` | Forwarded unchanged. The body bytes are not touched. |
| No model (the `model` key is missing, `null` or `""`), and `fallbackModel` is set | `model` is set to `fallbackModel`, then forwarded |
| No model, and no `fallbackModel` | `400 invalid_model` |
| The model is not listed, and `onNotAllowed` is `reject` | `404 model_not_found`. The upstream is not called. |
| The model is not listed, and `onNotAllowed` is `fallback` | `model` is replaced with `fallbackModel`, then forwarded |
| The request has no body (for example `GET`) | Forwarded unchanged |
| The body cannot be read safely (see below) | `400 invalid_model` |
| A transformer already ran (the policy is in the wrong place) | `500 configuration_error` |

When the model changes, only its value is replaced (or a `model` member is added). Every other byte of the body is forwarded as the client sent it. Responses are not changed, so after a fallback the response shows the model that answered.

### Bodies that are rejected

The policy checks one value, and the next reader must use exactly that value. So it rejects a body that another parser could read differently:

- a body that is not a single JSON object (for example form or multipart data, an array, or text);
- a body that is not valid UTF-8;
- a `model` key given more than once, or a key that differs from `model` only in letter case (`Model`, `MODEL`);
- a `model` that is not a string or `null`.

`Content-Type` is ignored: any body is read as JSON. The gateway decompresses a compressed request body before body policies run, so a gzip request is checked like any other. Bytes the gateway could not decompress are not JSON, so they are rejected.

## Where to attach it

Attach the policy **before** any transformer, because a transformer moves the model out of the body. The gateway runs `globalPolicies` in list order, before any per-operation policy.

- **Proxy-wide (recommended):** list it first in `globalPolicies`, as below.
- **Per operation:** attach the transformer per operation too, on the same operation and listed after this policy. Do not combine a per-operation `model-allow-list` with a transformer in `globalPolicies`: the transformer would run first.

If a transformer has already run when the policy runs, the policy cannot see the client's model. It then fails the request with `500 configuration_error` and logs an error, instead of letting the request through.

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: LlmProxy
metadata:
  name: proxy-a
spec:
  displayName: Proxy A
  version: v1.0
  context: /proxy-a
  provider:
    id: bedrock-shared
  globalPolicies:
    - name: model-allow-list
      version: v0
      params:
        allowedModels:
          - anthropic.claude-3-5-sonnet-20240620-v1:0
          - amazon.nova-lite-v1:0
        fallbackModel: amazon.nova-lite-v1:0
        onNotAllowed: fallback
    - name: openai-to-bedrock-transformer
      version: v0
```

A second proxy on the same provider can allow other models:

```yaml
  globalPolicies:
    - name: model-allow-list
      version: v0
      params:
        allowedModels:
          - meta.llama3-70b-instruct-v1:0
    - name: openai-to-bedrock-transformer
      version: v0
```

## Example

With the Proxy A configuration above:

| Request `model` | Sent to the provider as |
|-----------------|-------------------------|
| `anthropic.claude-3-5-sonnet-20240620-v1:0` | `anthropic.claude-3-5-sonnet-20240620-v1:0` |
| `meta.llama3-70b-instruct-v1:0` | `amazon.nova-lite-v1:0` |
| (none) | `amazon.nova-lite-v1:0` |

With the second proxy, `anthropic.claude-3-5-sonnet-20240620-v1:0` gets:

```json
{"error":{"message":"The model does not exist or you do not have access to it.","type":"invalid_request_error","param":"model","code":"model_not_found"}}
```

## Notes

- Only OpenAI-format JSON requests are supported. Attached proxy-wide, it checks every request that has a body. A JSON request to an endpoint that takes no model (for example `/batches`) gets `400`, or gets the fallback `model` added. A multipart request (for example audio upload) gets `400`. On a proxy that serves such endpoints, attach the policy per operation, on its model operations only (with the transformer per operation too, see above).
- The policy decides nothing when the upstream picks the model from the path instead of the body: for example an Azure OpenAI deployment path, or Gemini or Bedrock paths without a transformer.
- The policy does not read the model from the path. A proxy routes every path to its provider, so a native provider path (for example Bedrock's `/model/{modelId}/converse`) is not checked by this policy. When the transformer is also in `globalPolicies`, it builds the upstream path from the checked `model`, so the model in the native path is not used. Otherwise, block native paths on the proxy, for example with the `respond` policy.
- Attach it to LLM proxies, or to providers whose clients send the OpenAI format. On a provider that receives another format, the body has no `model` field.
- `GET /models` and other requests without a body are forwarded, so a model list from the provider is not filtered.
- The fallback model is chosen before the call. It is not a retry when the upstream returns an error.

## Analytics

| Shared metadata key | Value |
|---------------------|-------|
| `model_allow_list.requested_model` | The model the client sent (cut to 128 bytes) |
| `model_allow_list.effective_model` | The model sent upstream (empty when rejected) |
| `model_allow_list.decision` | `allowed`, `fallback`, `no_model_fallback`, `rejected`, `invalid` or `misconfigured` |

The analytics event carries `model_allow_list_decision`, `requested_model` and `effective_model`. Model names are cut to 128 bytes.

## Fault reporting

Every rejection is also reported to the gateway as a **fault**, so the API's fault policies (for example `log-message`) and analytics see it. The client response does not change.

| When | Status | Code | Type |
|------|--------|------|------|
| The model is not listed, and `onNotAllowed` is `reject` | `404` | `900908` | `authorization` |
| No model and no `fallbackModel`, or a body that cannot be read safely | `400` | `960001` | `validation` |
| A transformer already ran, so the policy is in the wrong place | `500` | `960000` | `mediation` |
