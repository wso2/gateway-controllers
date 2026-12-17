---
title: "Overview"
---
# API Key Authentication

## Overview

The API Key Authentication policy validates API keys to secure APIs by verifying pre-generated keys before allowing access to protected resources. This policy is essential for API security, supporting header-based key validation.

## Features

- Validates API keys from request headers
- Configurable key extraction from headers (case-insensitive)
- Optional prefix stripping from API key value before validation (e.g., `Bearer `)
- Pre-generated key validation against gateway-managed key lists
- Request context enrichment with authentication metadata
- Exposes the authenticating key's identity (ID, name, owner) as auth properties, never the key value
- Issuer-based key validation via system configuration
- Streaming-compatible request processing (header-phase only)

## Configuration

The API Key Authentication policy uses a two-level configuration model. User parameters are configured per-API/route in the API definition YAML, and system parameters are resolved from gateway configuration.

### User Parameters (API Definition)

These parameters are configured per-API/route by the API developer:

| Parameter     | Type | Required | Default | Description                                                                                                                                                                                                                                                                                                                   |
|---------------|------|----------|---------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `key`         | string | Yes | `API-Key` | The name of the header that contains the API key. Case-insensitive matching is used (e.g., "X-API-Key", "Authorization"). Length: 1-128 characters.                                                                                                                                                                           |
| `in`          | string | Yes | `header` | Specifies where to look for the API key. Currently only "header" is supported.                                                                                                                                                                                                                                                |
| `valuePrefix` | string | No | `""` | Optional prefix stripped from the header value before validation (e.g., `Bearer ` when the key is sent in an `Authorization` header). Matching and removal are case-insensitive. If the parameter is set but the header value does not start with the prefix, the request is rejected as malformed. Length: 1-128 characters. |

### System Parameters (config.toml)

| Parameter | Type | Required | Default | Description |
|-----------|------|----------|---------|-------------|
| `issuer` | string | No | `""` | Identifier of the portal associated with this gateway. Resolved from `config.toml` `[api_key] issuer` at startup. When set to a non-empty string, the policy rejects any API key whose issuer field is non-null and does not match this value. When empty or absent, the issuer check is skipped entirely. |

#### Sample System Configuration

```toml
[api_key]
issuer = "https://portal.example.com"
```

**Note:**

Inside the `gateway/build.yaml`, ensure the policy module is added under `policies:`:

```yaml
- name: api-key-auth
  gomodule: github.com/wso2/gateway-controllers/policies/api-key-auth@v1
```

## Reference Scenarios

### Example 1: Basic API Key Authentication (Header)

Apply API key authentication using a custom header

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: weather-api-v1.0
spec:
  displayName: Weather-API
  version: v1.0
  context: /weather/$version
  upstream:
    main:
      url: http://sample-backend:5000/api/v2
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: X-API-Key
        in: header
  operations:
    - method: GET
      path: /{country_code}/{city}
    - method: GET
      path: /alerts/active
    - method: POST
      path: /alerts/active
```

### Example 2: Default Header Name

Use the default API-Key header name

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: weather-api-v1.0
spec:
  displayName: Weather-API
  version: v1.0
  context: /weather/$version
  upstream:
    main:
      url: http://sample-backend:5000/api/v2
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: API-Key
        in: header
  operations:
    - method: GET
      path: /{country_code}/{city}
    - method: GET
      path: /alerts/active
    - method: POST
      path: /alerts/active
```

### Example 3: Custom Header Name

Use a custom header for API key authentication

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: weather-api-v1.0
spec:
  displayName: Weather-API
  version: v1.0
  context: /weather/$version
  upstream:
    main:
      url: http://sample-backend:5000/api/v2
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: X-Custom-Auth
        in: header
  operations:
    - method: GET
      path: /{country_code}/{city}
    - method: GET
      path: /alerts/active
    - method: POST
      path: /alerts/active
```

### Example 4: Route-Specific Authentication

Apply different API key configurations to different routes

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: weather-api-v1.0
spec:
  displayName: Weather-API
  version: v1.0
  context: /weather/$version
  upstream:
    main:
      url: http://sample-backend:5000/api/v2
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: X-Custom-Auth
        in: header
  operations:
    - method: GET
      path: /{country_code}/{city}
      policies:
        - name: api-key-auth
          version: v1
          params:
            key: X-API-Key
            in: header
    - method: GET
      path: /alerts/active
      policies:
        - name: api-key-auth
          version: v1
          params:
            key: Authorization
            in: header
    - method: POST
      path: /alerts/active
```

### Example 5: Stripping a Value Prefix

Extract the API key from an `Authorization` header that carries a `Bearer ` prefix. The prefix is removed before validation, so a request sending `Authorization: Bearer <api-key>` is validated against `<api-key>`.

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: weather-api-v1.0
spec:
  displayName: Weather-API
  version: v1.0
  context: /weather/$version
  upstream:
    main:
      url: http://sample-backend:5000/api/v2
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: Authorization
        in: header
        valuePrefix: "Bearer "
  operations:
    - method: GET
      path: /{country_code}/{city}
    - method: GET
      path: /alerts/active
    - method: POST
      path: /alerts/active
```

### Example 6: Separate Rate Limits per API Key

Give each API key its own budget, without using the key value as the rate-limit key. `advanced-ratelimit`
reads the `APIKeyID` property that this policy records, so each key gets its own counter, and the
counter is unaffected when the key is regenerated. `api-key-auth` must come before `advanced-ratelimit`.

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: orders-api-v1.0
spec:
  displayName: Orders-API
  version: v1.0
  context: /orders
  upstream:
    main:
      url: http://orders-backend:8080
  policies:
    - name: api-key-auth
      version: v1
      params:
        key: Authorization
        in: header
        valuePrefix: "Bearer "
    - name: advanced-ratelimit
      version: v1
      params:
        quotas:
          - name: requests
            keyExtraction:
              - type: apiname
              - type: authproperty
                key: APIKeyID
              - type: constant
                key: requests
            limits:
              - limit: 1000
                duration: 1h
  operations:
    - method: GET
      path: /
```

Avoid keying rate limits on the credential header itself (`type: header`, `key: Authorization`): the raw key
value then becomes the rate-limit key, and appears in debug logs and the request metadata.

## How it Works

- On each request, the gateway policy reads `key` and `in` from the policy configuration and validates that required parameters are present.

- Based on `in`, it extracts the API key from a request header (case-insensitive header lookup).

- If `valuePrefix` is configured, the policy strips the prefix from the extracted value (case-insensitive) before validation. If the value does not start with the configured prefix, the resulting key is empty and the request is rejected as malformed.

- If the key is missing, empty, or the required API context values are unavailable, the policy short-circuits the request and returns `401 Unauthorized` with a JSON error response.

- For valid inputs, the policy calls the API key store validator using API and operation context (`apiId`, operation path, HTTP method) to determine whether the key is allowed for the target operation.

- If an `issuer` is configured at the system level, the policy additionally verifies that the API key's issuer field matches the configured value. Keys with a non-null issuer that does not match are rejected.

- On successful validation, the request continues upstream and authentication metadata is added to the shared context (`auth.success=true`, `auth.method=api-key`). The policy does not modify response traffic.

- From v1.3.2, a successful validation also records the following properties in the request's auth context
  (`AuthContext.Properties`). They identify the key without carrying its value, so a later policy can tell keys apart:

  | Property | Value |
  |----------|-------|
  | `APIKeyID` | The key's unique ID. It stays the same when the key is regenerated. |
  | `APIKeyName` | The key's name, unique within the API. |
  | `APIKeyOwner` | The user who created the key. Empty if not recorded. |
  | `APIKeyOperations` | The operations the key may call (`*`, or a JSON array). |
  | `ApplicationID`, `ApplicationName` | The application the key belongs to, when one is mapped. |

- Key lifecycle and control-plane capabilities still apply, but are handled outside this gateway runtime policy: quota enforcement (including `remaining_api_key_quota` in key management APIs), key generation/regeneration, key format, secure hashing/storage, masking, access control, and audit logging.


## Notes:

- API keys offer a lightweight, secure authentication mechanism for internal services, partner and third-party integrations, legacy systems, development and testing environments, and service-to-service communication, providing a practical alternative to complex OAuth flows while ensuring controlled access through HTTPS-only transmission, secure hashing, masking, and constant-time validation.

- Store API keys securely, never exposing them in client-side code, logs, or version control systems.

- The platform enforces access control, audit logging, and quota limits to prevent abuse and support traceability. To maintain security over time, keys should be regenerated regularly, handled carefully in logs and query parameters, and revoked immediately if compromised.

- Use clear, descriptive naming and maintain separate keys per environment (development, staging, production) to simplify management.

- Always transmit API keys over HTTPS only and ensure logging practices do not inadvertently expose sensitive key material.

## Fault reporting

From v1.3, every rejection this policy makes is also reported to the gateway as a **fault**:
a stable code and type alongside the response. A gateway that supports fault policies uses it
for the analytics event and hands it to the API's fault policies (for example `log-message`, to
log the failure). On a REST, MCP or LLM API the status and body the client receives are the same
as in v1.2; on an Agent (A2A) API, a JSON-RPC caller receives the failure as a JSON-RPC error
envelope. A gateway without fault policy support ignores the fault, and the policy behaves
exactly as v1.2.

| When | Status | Code | Type |
|------|--------|------|------|
| No API key, or a malformed one | `401` | `900902` | `authentication` |
| The API key is not recognised or is invalid | `401` | `900901` | `authentication` |
| The policy is misconfigured, or the key could not be validated | `401` | `900900` | `authentication` |

The fault's `Description` carries the internal reason, for example `API key not recognised`.
It is passed to fault policies and analytics only, never to the client.
