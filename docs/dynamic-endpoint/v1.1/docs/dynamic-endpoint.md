---
title: "Overview"
---
# Dynamic Endpoint

## Overview

The Dynamic Endpoint policy routes requests to a named upstream at request time. It is useful when an API or operation needs to target a specific upstream without changing the primary API structure.

The configured `targetUpstream` names either:

- one of the API's own upstream definitions, as in v1.0, or
- when the API has no upstream definition of that name, the gateway-wide Backend of that name.

A Backend (`kind: Backend`) is a backend defined once for the whole gateway through the management API (`/backends`). The gateway turns each Backend into its own cluster, so changing a Backend never requires an API to be edited or redeployed. A Backend that a deployed API names in `targetUpstream` can only be removed after that API is changed to stop naming it: until then the gateway refuses the delete with `409`. This doesn't apply when the API has its own upstream definition of that name, because the API then never uses the Backend.

Routing to a Backend works where the gateway picks the upstream for each request: on a REST API, an MCP proxy, an LLM provider or proxy, and an Agent that has upstream definitions. A GraphQL API, and an Agent with no upstream definitions, always sends requests to its own upstream, so `targetUpstream` has no effect there, as in v1.0.

APIs keep `version: v1`; v1.1 adds no parameters. A v1.0 configuration whose `targetUpstream` names one of the API's upstream definitions behaves exactly as before. One case changes: on an API with no upstream definitions or sandbox upstream, a `targetUpstream` that names nothing the API defines is no longer ignored. See the upgrade note under [Notes](#notes).

## Features

- Routes requests to a named upstream definition or gateway-wide Backend
- Uses request-phase upstream selection
- Simple per-route configuration with a single required parameter
- Fails closed with `503` when `targetUpstream` names neither an upstream definition of the API nor an existing Backend

## Configuration

The Dynamic Endpoint policy uses a single-level configuration model where parameters are configured per API or route in the API definition YAML.

### User Parameters (API Definition)

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `targetUpstream` | string | Yes | - | The upstream to route requests to. An entry of the API's `upstreamDefinitions` with this name takes precedence; otherwise it names a gateway-wide Backend, and requests get `503` while that Backend does not exist. |

### How targetUpstream is resolved

`targetUpstream` keeps its v1.0 meaning whenever the API has an upstream definition of that name. Only a name the API does not define refers to a gateway-wide Backend. Creating a Backend therefore never changes where an API that names one of its own upstream definitions sends requests, and the gateway allows that Backend to be deleted.

A name that is neither gets `503` from the gateway, with an `error_id` that matches the `x-error-id` response header (fault `905008`). The Backend name goes to the gateway's log under that ID, never to the caller.

A Backend that is templated, one whose endpoint host contains a placeholder such as `https://api-{env}.example.com`, needs a key that this policy doesn't supply. Requests that `targetUpstream` routes to one get `503`. Templated Backends are for custom policies that compute the key per request.

**Note:**

Inside the `gateway/build.yaml`, ensure the policy module is added under `policies:`:

```yaml
- name: dynamic-endpoint
  gomodule: github.com/wso2/gateway-controllers/policies/dynamic-endpoint@v1
```

## Reference Scenarios

### Example 1: Route an Operation to a Named Upstream Definition

Apply the policy to route requests for a specific operation to the `orders-v2` upstream definition:

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: orders-api-v1.0
spec:
  displayName: Orders API
  version: v1.0
  context: /orders/$version
  upstreamDefinitions:
    - name: orders-v1
      basePath: /api/v1
      upstreams:
        - url: http://sample-backend-1:5000
    - name: orders-v2
      basePath: /api/v2
      upstreams:
        - url: http://sample-backend:5000
  upstream:
    main:
      url: http://sample-backend-1:5000/api/v2
  operations:
    - method: GET
      path: /orders/*
      policies:
        - name: dynamic-endpoint
          version: v1
          params:
            targetUpstream: orders-v2
```

### Example 2: Route an API to a Gateway-Wide Backend

Create the Backend once on the gateway:

```yaml
apiVersion: gateway.choreolabs.com/v1
kind: Backend
metadata:
  name: orders-shared
spec:
  basePath: /v1
  endpoints:
    - url: http://orders-1.internal:9080
      weight: 80
    - url: http://orders-2.internal:9080
      weight: 20
```

```bash
curl -X POST http://localhost:9090/api/management/v1/backends \
  -u "admin:<password>" \
  -H "Content-Type: application/yaml" \
  --data-binary "@orders-shared.yaml"
```

Then name it from an API that has no upstream definition called `orders-shared`:

```yaml
policies:
  - name: dynamic-endpoint
    version: v1
    params:
      targetUpstream: orders-shared
```

The gateway refuses to delete `orders-shared` with `409` while a deployed API names it in `targetUpstream` and has no upstream definition of that name. To remove it, first change or remove that `targetUpstream` and deploy the API, then delete the Backend.

## How It Works

1. The policy reads the configured `targetUpstream` value during initialization.
2. During the request phase, it names that value as both the upstream definition and the Backend to route to.
3. The gateway routes to the API's upstream definition of that name if there is one, otherwise to the Backend of that name, with the Backend's `basePath` in front of the request path.
4. If `targetUpstream` is empty, the policy leaves upstream routing unchanged.

## Notes

- `targetUpstream` is required by the policy definition and should always be configured.
- Space around `targetUpstream` is ignored. Otherwise the name is matched exactly as written, including case.
- The selected upstream definition can include its own `basePath` and one or more weighted `upstreams`; a Backend has its own `basePath`, weighted endpoints and `tls` settings, which apply to every request routed to it.
- This policy only changes request routing. It does not modify headers, body content, or responses.
- A GraphQL API, and an Agent with no upstream definitions, has one fixed upstream. `targetUpstream` is ignored there, and it can't name a Backend.
- Routing to a Backend requires a gateway that supports the `Backend` kind. On a gateway without it, `targetUpstream` names only the API's upstream definitions, as in v1.0.
- Upgrading from v1.0: with v1.0, a `targetUpstream` that names none of the API's upstream definitions was ignored when the API had no upstream definitions or sandbox upstream, and the request silently went to the API's own upstream. In v1.1 such a name refers to a Backend, so those requests fail closed with `503` until a Backend of that name exists, the same as on an API that has upstream definitions. Configurations whose `targetUpstream` names one of the API's upstream definitions are unaffected.
