---
title: "Overview"
---
# HMAC Signer

**Version:** v1.0.0 · **Category:** Security / Transformation

Computes an HMAC-SHA256 (or SHA-512) signature over a configurable canonical string built from request components, using a gateway-managed signing key, and injects the result as a request header before forwarding to the backend. The backend recomputes the HMAC with the shared secret and rejects requests whose signatures do not match, verifying both request integrity (not tampered in transit) and authenticity (only the gateway — holder of the shared secret — can produce a valid signature).

The signing key is configured as a gateway secret and loaded at deploy time — callers cannot influence which key is used, and the secret never appears in request headers or logs.

---

## Configuration parameters

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `secret` | string | **yes** | — | Shared HMAC signing key. Use `{{ secret "handle" }}` to reference a gateway secret. |
| `outputHeader` | string | no | `x-signature` | Header written to the upstream request (always lowercased). |
| `algorithm` | `sha256`/`sha512` | no | `sha256` | HMAC hash algorithm. |
| `encoding` | `hex`/`base64` | no | `hex` | Encoding for the digest bytes. |
| `signedContent` | array | no | `["body"]` | Ordered list of content tokens whose values form the signed string. See **Signed content tokens** below. |
| `delimiter` | string | no | `"\n"` | String used to join signed-content components. The default newline is recommended because HTTP method, path, query, and header values cannot contain a newline, making collisions impossible. When signing more than one component, the delimiter must be non-empty; an empty string is only valid when `signedContent` has a single entry. |

### Signed content tokens

Each entry in `signedContent` resolves to a string value; the values are joined with `delimiter` to produce the message passed to HMAC.

| Token | Resolved value |
|---|---|
| `body` | Raw request body bytes as a UTF-8 string (empty string for bodyless requests). |
| `method` | Uppercase HTTP method: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, … |
| `path` | Request path without query string, **as received by the backend**: the API context prefix is stripped and the upstream `basePath` is prepended if one is configured. The raw path is signed (percent-encoding preserved), so `/a%2Fb` and `/a/b` produce different signatures — the backend must not decode the path before verifying. |
| `query` | Raw query string without the leading `?` (empty string when absent). |
| `header:<name>` | Value of the named request header (empty string if absent). **Rejected with HTTP 400 if the header is present more than once** — a multiply-valued header cannot be signed unambiguously. |
| `request-id` | Per-request correlation ID (`SharedContext.RequestID`). The gateway generates this ID but a client can supply their own value via `x-request-id`; if they do, the gateway keeps it. For replay protection the backend should track seen IDs and reject duplicates. |

**Method, path, and query are read from the pre-mutation downstream snapshot.** Header values are read from the live request (after earlier policies have run), so the signature covers what the backend actually receives — including headers the gateway adds, such as a subscription plan or a billing customer ID.

---

## Examples

### Scenario 1 — body only (default)

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "backend-signing-key" }}'
```

Canonical string: `<body bytes>`

---

### Scenario 2 — method + path + body (recommended for REST APIs)

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "backend-signing-key" }}'
    signedContent:
      - method
      - path
      - body
    delimiter: "\n"
```

**Incoming client request** (API context `/api`):
```
POST /api/orders HTTP/1.1
Content-Type: application/json

{"amount":100,"currency":"EUR"}
```

The gateway strips the API context `/api` before forwarding, so the backend receives `POST /orders`.

Canonical string (newline-joined), using the backend path `/orders`:
```
POST
/orders
{"amount":100,"currency":"EUR"}
```

**Header set on upstream request:**
```
x-signature: 3a7f9c1e...   (HMAC-SHA256 of the canonical string)
```

**Backend verification (Python):**
```python
import hmac, hashlib

# Use the path the backend received — the gateway has already stripped the API context.
canonical = "\n".join([
    request.method,
    request.environ["RAW_URI"].split("?")[0],  # raw path — do NOT percent-decode
    request.get_data(as_text=True),
])
expected = hmac.new(shared_secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, request.headers["x-signature"]):
    abort(401)  # always use constant-time compare; never raise on mismatch with assert (stripped by -O)
```

---

### Scenario 3 — method + path + query + body

Includes the query string as a distinct component so that requests to `/orders?status=pending` and `/orders?status=shipped` produce different signatures even with the same body.

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "backend-signing-key" }}'
    signedContent:
      - method
      - path
      - query
      - body
    delimiter: "\n"
```

Client request: `GET /api/orders?status=pending` (API context `/api`). Backend receives `/orders?status=pending`.

Canonical string (backend path `/orders`, no body):
```
GET
/orders
status=pending

```
(The last line is an empty string for the absent body — the trailing newline is intentional and must be included by the backend when reconstructing the canonical string.)

---

### Scenario 4 — include a request header

Sign a client-supplied timestamp header to give the backend a window for replay detection without requiring a nonce store.

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "backend-signing-key" }}'
    signedContent:
      - header:x-timestamp
      - method
      - path
      - body
    delimiter: "\n"
```

The backend reconstructs the canonical string with the same header value and verifies that the timestamp is within an acceptable window (e.g. ±30 seconds). **The backend must reject any request where `x-timestamp` is absent or empty** — an absent header resolves to an empty string in the canonical string, which is a valid signature input, so the check is not automatic.

---

### Scenario 5 — SHA-512 / base64

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "backend-signing-key-512" }}'
    algorithm: sha512
    encoding: base64
    signedContent:
      - method
      - path
      - body
```

---

### Full API definition example

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: MyAPI
spec:
  displayName: "My API"
  context: /api
  version: v1.0.0
  upstream:
    main:
      url: http://backend.svc.cluster.local
  policies:
    - name: hmac-signer
      version: v1
      params:
        secret: '{{ secret "backend-signing-key" }}'
        signedContent:
          - method
          - path
          - body
  operations:
    - method: POST
      path: /orders
```

---

## How It Works

1. `OnRequestBody` is invoked after the full request body is buffered.
2. The signing key is read from the gateway-managed secret configured at deploy time.
3. For each token in `signedContent`, the policy resolves its string value:
   - `body` → body bytes (UTF-8 string; empty for bodyless requests)
   - `method` → uppercase HTTP method from the **downstream snapshot** (pre-mutation)
   - `path` → backend path: API context stripped, upstream basePath prepended if set; raw (percent-encoding preserved); from the **downstream snapshot**
   - `query` → raw query string from the **downstream snapshot** (empty when absent)
   - `header:<name>` → first value of the named header from the **live request** (after earlier policies have run; empty if absent)
   - `request-id` → per-request correlation ID (gateway-generated unless the client supplied `x-request-id`)
4. The resolved values are joined with `delimiter` to produce the canonical string.
5. HMAC is computed over the canonical string's UTF-8 bytes.
6. The digest is encoded as hex or base64 and written to `outputHeader` (lowercased).
7. Every request is signed — there is no unsigned passthrough.

Using the **downstream snapshot** for method, path, and query means the original request line is always covered. Using **live headers** means the signature covers values the gateway adds — such as subscription plan or billing customer ID — which are what the backend actually receives.

---

## Limitations

- **Large bodies require gateway tuning.** The full body is buffered in memory before signing. For endpoints that receive large payloads, raise `router.http_listener.per_connection_buffer_limit_bytes` in the gateway configuration to match the expected maximum body size.
- **No built-in replay protection.** The policy does not enforce freshness on its own. For replay protection, include a client-supplied timestamp (`header:x-timestamp`) or the gateway's `request-id` token in `signedContent`, and validate it at the backend.
- **Static key per deployment.** The signing key is set at deploy time. Each deployed API continues signing with the key it was given at deploy time — updating the gateway secret alone does not change what any running API uses. To rotate the key, update the gateway secret **and redeploy every API that references it**. A controller restart will reload the secret for all deployed APIs at once. During rotation, configure the backend to accept both the old and new key until all APIs have been redeployed.
- **Absent headers and empty bodies produce empty strings.** When a component resolves to an empty string, it is included in the join as an empty string. The canonical string is deterministic, but the backend must handle the same empty-component case.

---

## Security notes

- Always reference the signing key with `{{ secret "handle" }}` — never commit a literal key value to the API YAML.
- Distribute the shared secret to the backend out-of-band and store it securely.
- Use HTTPS between the gateway and backend to protect the signature header in transit.
- Ensure the backend uses a constant-time comparison (e.g. `hmac.compare_digest` in Python, `crypto/subtle.ConstantTimeCompare` in Go) to avoid timing attacks.
- Method, path, and query are taken from the **pre-mutation downstream snapshot**; header values are taken from the live request so that gateway-added headers (e.g. subscription plan, billing customer ID) are covered by the signature.
