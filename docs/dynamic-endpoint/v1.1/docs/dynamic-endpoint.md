---
title: "Overview"
---
# Dynamic Endpoint

## Overview

The Dynamic Endpoint policy routes requests to an upstream chosen at request time. It can route to:

- a fixed target named by `targetUpstream`: one of the API's own upstream definitions, as in v1.0, or, when the API has no upstream definition of that name, the gateway-wide Backend of that name, or
- the gateway-wide Backend that a CEL expression names from each request (`backendExpression`), limited to the Backends the API allows by name or by name pattern (`availableBackends`), or
- a host chosen per request through a templated Backend, whose endpoint host contains a placeholder such as `{env}`, with the value that fills it computed by a CEL expression (`backendKeyExpression`).

A Backend (`kind: Backend`) is a backend defined once for the whole gateway through the management API (`/backends`). The gateway turns each Backend into its own cluster, so changing a Backend never requires an API to be edited or redeployed. An API whose `availableBackends` has a name pattern, such as `orders-*`, reaches a Backend created after the API was deployed as soon as a Backend whose name the pattern matches exists; a Backend that no entry allows stays out of reach until the API allows it. A Backend that a deployed API names in `targetUpstream` can only be removed after that API is changed to stop naming it: until then the gateway refuses the delete with `409`. This doesn't apply when the API has its own upstream definition of that name, because the API then never uses the Backend.

APIs keep `version: v1`; v1.1 only adds parameters. A v1.0 configuration whose `targetUpstream` names one of the API's upstream definitions behaves exactly as before. One case changes: on an API with no upstream definitions or sandbox upstream, a `targetUpstream` that names nothing the API defines is no longer ignored. It routes to the Backend of that name, and fails with `503` while no such Backend exists. See the upgrade note under [Notes](#notes).

## Features

- Routes to a named upstream definition or Backend, or to a Backend chosen per request
- Reads the Backend name from any part of the request context with a CEL expression: a header, the path or query string, shared metadata written by an earlier policy, the API and route, or a claim of the authenticated caller
- Limits which Backends `backendExpression` can choose, by name or by name pattern such as `orders-*`. A fixed `targetUpstream`, including the fallback target, isn't checked against that list
- Reaches a host built from the request, such as `https://api-dev.example.com` for `env: dev`, through one templated Backend instead of one Backend per host
- Answers every request it can't route with the same `503` and a generic message, so callers can't probe which Backends exist
- Rejects a request that names no allowed Backend, or falls back to a fixed target, as `onNoMatch` says
- Fails closed with `503` when `targetUpstream` names neither an upstream definition of the API nor an existing Backend

## Configuration

The Dynamic Endpoint policy uses a single-level configuration model where parameters are configured per API or route in the API definition YAML.

### User Parameters (API Definition)

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `targetUpstream` | string | This, `backendExpression`, or both | - | The fixed target. An entry of the API's `upstreamDefinitions` with this name takes precedence; otherwise it names a gateway-wide Backend, and requests get `503` while that Backend does not exist. With `backendExpression`, the target `onNoMatch: fallback` uses. |
| `backendExpression` | string | This, `targetUpstream`, or both | - | A CEL expression, at most 1024 characters, evaluated for each request. It must return a string that names the Backend to route the request to. Requires `availableBackends`. |
| `availableBackends` | list of strings | With `backendExpression` | - | The Backends `backendExpression` can choose: Backend names, such as `orders-eu`, and name patterns, such as `orders-*`. At least one entry, each listed once. See [Names and patterns](#names-and-patterns). |
| `backendKeyExpression` | string | For a templated Backend | - | A CEL expression, at most 1024 characters, with the same variables as `backendExpression`. For a request routed to a templated Backend, it returns the value that fills the placeholder in the Backend's endpoint host, whatever the placeholder is named. It is evaluated only when the chosen Backend is templated. Requires `targetUpstream` or `backendExpression`. |
| `onNoMatch` | string | No | `reject` | What to do when `backendExpression` yields no value, or a value that names no allowed Backend: `reject` returns `503`; `fallback` routes to `targetUpstream`, else the API's own upstream. Only valid with `backendExpression`. |

### Names and patterns

`backendExpression` needs an allowlist, so a request value can never reach every Backend on the gateway. `availableBackends` lists the Backends it can choose. Each entry is one of:

- **A Backend name**, such as `payments`, which allows that Backend. It can be listed before the Backend exists.
- **A name pattern**, which allows every Backend whose whole name it matches, including one created after the API was deployed, with no change to the API. `*` stands for any run of lowercase letters, digits and hyphens, possibly none, and the rest is matched literally. `orders-*` allows `orders-eu` and `orders-apac`, but not `ordersx` or `my-orders-eu`. `*-eu` allows the names that end in `-eu`, and `tenant-*-prod` allows `tenant-a-prod`.

A pattern uses lowercase letters, digits, single hyphens and `*`, has at most 40 characters, and keeps at least one letter or digit: `*` alone and `*-*` would allow every Backend, so they're refused, as is `**`. Anyone who can create a Backend whose name a pattern matches makes it reachable through the API, so choose prefixes that only the intended Backends use, and control who can create Backends.

Names and patterns can be mixed:

```yaml
availableBackends:
  - orders-*
  - payments
```

### Expression variables

`backendExpression` uses the same variable names as the `cel` key extraction of the `advanced-ratelimit` policy, plus the authentication context:

| Variable | Type | Value |
|----------|------|-------|
| `request.Headers` | map of string to list of strings | Request headers as they reach this policy, by lower-case name. A header set by an earlier policy in the chain is visible. |
| `request.Path` | string | The request path, including the query string. |
| `request.Method` | string | The HTTP method. |
| `request.Metadata` | map of string to any | Shared metadata written by earlier policies. |
| `api.Name`, `api.Version`, `api.Context`, `api.Id` | string | The API the request matched. |
| `route.Name` | string | The route the policy is attached to. |
| `auth.Subject` | string | The authenticated principal, empty when no authentication policy ran before this one. |
| `auth.Properties` | map of string to string | Properties set by the authentication policy. After `jwt-auth`, these are the token's non-standard claims, such as `tenant_id`. Registered and scope claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`, `scp`) aren't in this map; the subject is `auth.Subject`. |

The CEL standard library and the string extensions (`split`, `lowerAscii`, `upperAscii`, `substring`, `replace`, `trim`, `indexOf` and others) are available. Examples:

| Expression | Routes by |
|------------|-----------|
| `request.Headers["x-tenant"][0]` | the first `x-tenant` header |
| `auth.Properties["tenant_id"]` | a JWT claim, after `jwt-auth` |
| `request.Metadata["tenant"]` | a value an earlier policy stored |
| `"orders-" + request.Headers["x-region"][0].lowerAscii()` | a header, mapped to a naming convention |
| `request.Path.indexOf("?") >= 0 ? ("&" + request.Path.substring(request.Path.indexOf("?") + 1)).split("&tenant=")[1].split("&")[0] : ""` | the `tenant` query parameter, matched by its whole name (`previous_tenant` doesn't match) anywhere in the query string, even after another `?`; a path without a query string yields no value. The name and value are matched as sent, without percent-decoding: `tenant=tenant%2Db` yields `tenant%2Db`, which isn't a valid Backend name, so it names no allowed Backend |

### How a value is handled

- **No value.** An expression that reads something the request does not have (an absent header, metadata key or claim, or an index past the end of a list, such as an absent query parameter), and an expression that returns an empty string, yield no value. `onNoMatch` decides what happens.
- **A value that names no allowed Backend.** A string that isn't a valid Backend name, names no Backend, or names a Backend that no entry of `availableBackends` allows is handled like no value: `onNoMatch` decides.
- **A value that can't be routed at all.** A result that isn't a string, `null` included, and any evaluation error other than reading something absent, such as converting a header that is present but not a number, always get `503`, whatever `onNoMatch` says. So does an evaluation that goes over the policy's cost limit, which only comprehensions nested over request values come near, or whose request is cancelled. A broken expression never quietly sends requests to the fallback.
- **Reading inside a value of the wrong type.** CEL reports a field or key read on a value that isn't a map the same way as an absent key, so an expression such as `request.Metadata["tenant"].id`, where an earlier policy stored `tenant` as a string, also yields no value. With `onNoMatch: fallback`, to reject that case instead, make the expression fail for it, for example `type(request.Metadata["tenant"]) == map ? request.Metadata["tenant"].id : string(int("not a map"))`. A string `tenant` then gets `503`, while an absent `tenant` key still falls back.
- **A Backend removed while requests are in flight** fails closed with `503` (engine fault `905008`), never falling back to another upstream.
- **A Backend that changes while a request is in flight.** A request is routed to the revision of the Backend that the allowlist was checked against. If the Backend's endpoints, weights, base path, TLS settings or timeout change in between, the request fails closed with `503` (engine fault `905008`) rather than reach the new revision. A change to labels alone keeps the revision.

### Error response

Every request the policy can't route gets the same response, whatever the reason:

```http
HTTP/1.1 503 Service Unavailable
Content-Type: application/json

{"error":"Service Unavailable","message":"The request could not be processed."}
```

The gateway records it as fault `960006` (no Backend available). The response doesn't say why: whether the request had no value, named an unknown Backend, named one the API doesn't allow, or carried an invalid key or one whose host the network access control refuses. A caller can't use it to learn which Backends exist, or that a request value chooses the backend at all. The reason is in the gateway's debug log.

### Templated Backends

A templated Backend has a single endpoint whose host contains a placeholder, for example `https://api-{env}.example.com`. The Backend's author names the placeholder: a lowercase letter followed by up to 31 lowercase letters, digits or underscores, in braces, such as `{env}`, `{tenant}` or `{region}`. There is exactly one placeholder, and `backendKeyExpression` fills it whatever its name, so one Backend reaches a host per request. The placeholder sits in the first label of the host, and at least one fixed label follows it. The value must be one lowercase DNS label: letters, digits and inner hyphens. The fixed text around the placeholder and the value together must fit in 63 characters, the length limit of a DNS label, so with `api-{env}` a value can have at most 59 characters. Every host a templated Backend reaches therefore ends in the template's fixed domain.

- **Key handling.** A request routed to a templated Backend gets `503` when the key expression yields no value, a value that isn't a string, or a value that isn't one DNS label. A templated Backend chosen by `backendExpression` on a policy without `backendKeyExpression` gets the same `503`. `onNoMatch` doesn't apply: the Backend was found and allowed, only its key is wrong. With `targetUpstream`, an upstream definition of the API with the same name still takes precedence and needs no key: the policy can't see the API's upstream definitions, so the policy engine applies the `503` only when it routes the request to the templated Backend. The key is never logged.
- **Who chooses the key.** A key read from a header is chosen by the caller, who can pick any host the template allows. When the hosts must be kept apart per caller, read the key from an authenticated value, such as a claim after `jwt-auth` or the subscription plan after `subscription-validation`, that the token issuer or the plan sets to a host the caller is authorized to use. Authentication alone doesn't authorize the caller for a host.
- **Restricting keys.** CEL can limit which keys a caller may use, for example `request.Headers["env"][0].matches("^(dev|qa|prod)$") ? request.Headers["env"][0] : ""`. A request with any other value then yields no key and gets `503`.
- **Hosts the gateway refuses by name.** When the gateway's network access control restricts hostnames, a key that expands the host to a name it refuses gets `503` before any DNS lookup. For a Backend chosen by `backendExpression`, the policy checks the host itself, exactly as the policy engine does, and answers with the response in [Error response](#error-response), whatever `onNoMatch` says. With `targetUpstream`, the policy engine refuses the host when it routes the request (engine fault `905008`).
- **Hosts that don't exist.** The gateway resolves the expanded host for each request. A host that doesn't resolve, or that resolves only to addresses the gateway's network access control refuses, gets `503`.
- **Host header.** The request reaches the backend with the expanded host as its `Host` header, which can include the port. A `Host` rewrite by another policy doesn't apply to a templated Backend.

### How targetUpstream is resolved

`targetUpstream` keeps its v1.0 meaning whenever the API has an upstream definition of that name. Only a name the API does not define refers to a gateway-wide Backend. Creating a Backend therefore never changes where an API that names one of its own upstream definitions sends requests, and the gateway allows that Backend to be deleted. A name that is neither fails closed with `503` (engine fault `905008`).

The expression is compiled when the policy is created. An expression that does not compile, or that cannot return a string, makes the policy fail to load: the gateway logs the CEL error and requests on that route fail with `500` until the expression is fixed. Test expressions on a non-production gateway first.

The policy removes no headers. To keep a routing header from reaching the backend, add the `remove-headers` policy after `dynamic-endpoint`, as in Example 3.

**Note:**

Inside the `gateway/build.yaml`, ensure the policy module is added under `policies:`. Example 3 also uses `remove-headers`, and Example 6 uses `jwt-auth`, so add those when you use them:

```yaml
- name: dynamic-endpoint
  gomodule: github.com/wso2/gateway-controllers/policies/dynamic-endpoint@v1
- name: remove-headers
  gomodule: github.com/wso2/gateway-controllers/policies/remove-headers@v1
- name: jwt-auth
  gomodule: github.com/wso2/gateway-controllers/policies/jwt-auth@v1
```

## Reference Scenarios

### Example 1: Route an Operation to a Named Upstream Definition

Unchanged from v1.0: route requests for one operation to the `orders-v2` upstream definition.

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

### Example 2: Route an API to a Fixed Backend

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

### Example 3: Route Each Request to a Tenant's Backend by Name Pattern

One Backend per tenant, each named `tenant-<id>`:

```yaml
apiVersion: gateway.choreolabs.com/v1
kind: Backend
metadata:
  name: tenant-b
spec:
  basePath: /v1
  endpoints:
    - url: http://orders-tenant-b:9080
    - url: http://orders-tenant-1-b:9080
```

Create an `orders-default` Backend in the same way for requests that name no tenant Backend.

The API routes each request by its `x-tenant` header, only to Backends whose names start with `tenant-`. With `onNoMatch: fallback`, a request without the header, or with one that names no such Backend, goes to the `orders-default` Backend. `remove-headers` keeps the header from the backend:

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: orders-api-v1.0
spec:
  displayName: Orders API
  version: v1.0
  context: /orders/$version
  upstream:
    main:
      url: http://orders-default:9080
  policies:
    - name: dynamic-endpoint
      version: v1
      params:
        backendExpression: request.Headers["x-tenant"][0]
        availableBackends:
          - tenant-*
        targetUpstream: orders-default
        onNoMatch: fallback
    - name: remove-headers
      version: v1
      params:
        request:
          headers:
            - name: x-tenant
  operations:
    - method: GET
      path: /orders
```

A request with `x-tenant: tenant-b` goes to `http://orders-tenant-b:9080/v1/orders` or `http://orders-tenant-1-b:9080/v1/orders`. Onboarding a new tenant is one `POST /backends` of a Backend named `tenant-<id>`; the API is not touched.

### Example 4: Route by Region to Backends the API Lists

The API reaches only the two regional Backends it lists, whatever other Backends exist on the gateway. `onNoMatch` keeps its default, `reject`:

```yaml
policies:
  - name: dynamic-endpoint
    version: v1
    params:
      backendExpression: '"orders-" + request.Headers["x-region"][0].lowerAscii()'
      availableBackends:
        - orders-eu
        - orders-us
```

A request with `x-region: EU` goes to `orders-eu`. A request without the header, or with `x-region: apac`, gets the `503` in [Error response](#error-response), even when an `orders-apac` Backend exists. To serve `apac`, create the Backend and add it to `availableBackends`, or list `orders-*` instead, so that every regional Backend is allowed as soon as it exists.

### Example 5: Route to a Host Built From a Header

A templated Backend `env-router` with the endpoint `https://url-{env}.url.fr` serves every environment. The `env` header chooses the host:

```yaml
policies:
  - name: dynamic-endpoint
    version: v1
    params:
      targetUpstream: env-router
      backendKeyExpression: request.Headers["env"][0].lowerAscii()
```

A request with `env: dev` goes to `https://url-dev.url.fr`, and `env: prod` to `https://url-prod.url.fr`. To route by the caller's subscription plan instead, put `subscription-validation` first and use `backendKeyExpression: request.Metadata["x-wso2-subscription-plan-name"].lowerAscii().replace(" ", "-")`.

### Example 6: Route by a JWT Claim

After `jwt-auth`, route by the caller's `tenant_id` claim to the Backend it names, among those whose names start with `dedicated-`. A token without the claim, or with a tenant that has no such Backend, gets `503`, because `onNoMatch` defaults to `reject`. `corporate-idp` names a `jwt-auth` key manager: configure a key manager of that name, with the keys that verify your tokens, or use the name of one you already have. Without it, `jwt-auth` rejects every request before routing runs:

```yaml
policies:
  - name: jwt-auth
    version: v1
    params:
      issuers: [corporate-idp]
  - name: dynamic-endpoint
    version: v1
    params:
      backendExpression: auth.Properties["tenant_id"]
      availableBackends:
        - dedicated-*
```

## How It Works

1. When the policy is created, it validates the parameters and compiles `backendExpression`.
2. With only `targetUpstream`, every request is routed to that target: the API's upstream definition of that name if there is one, otherwise the Backend of that name.
3. With `backendExpression`, each request's headers, path, method, metadata, API, route and authentication context are bound to the expression's variables and the expression is evaluated.
4. A string result is trimmed and checked: it must be a valid Backend name, listed in `availableBackends` or matched by one of its name patterns, and the Backend must exist. The request is then routed to that Backend's cluster, with the Backend's `basePath` in front of the request path.
5. No value, or a value that names no allowed Backend, applies `onNoMatch`. A result that isn't a string, or an evaluation error, gets `503`.
6. When the chosen Backend is templated, `backendKeyExpression` is evaluated, and the key goes with the Backend. The gateway puts the key into the Backend's endpoint host in place of the placeholder, and connects to that host with the Backend's TLS settings.

## Notes

- Selection happens in the request-header phase. The request body is not available to the expression.
- `availableBackends` and `onNoMatch` are only valid together with `backendExpression`, and `backendExpression` requires `availableBackends`.
- A Backend's own `tls` settings apply to every request routed to it, whatever the API's upstream definitions say.
- Requires a gateway that supports the `Backend` kind (later than 1.2.0).
- Upgrading from v1.0: with v1.0, a `targetUpstream` that names none of the API's upstream definitions was ignored when the API had no upstream definitions or sandbox upstream, and the request silently went to the API's own upstream. In v1.1 such a name refers to a Backend, so those requests fail closed with `503` until a Backend of that name exists, the same as on an API that has upstream definitions. Configurations whose `targetUpstream` names one of the API's upstream definitions are unaffected.
- `targetUpstream` is matched exactly as written, including case. A `targetUpstream` set to an empty string leaves the route's own upstream in place, as in v1.0.
