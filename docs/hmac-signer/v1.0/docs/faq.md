# HMAC Signer — FAQ

## Where is the signing key stored?

The signing key is a gateway-managed secret configured in the API definition using `{{ secret "handle" }}`. It is loaded at deploy time from the gateway secret store and never travels in request headers or appears in logs. Callers cannot influence which key is used.

## How do I configure the signing key?

Create a Gateway Secret in the platform and reference it in your policy params:

```yaml
- name: hmac-signer
  version: v1
  params:
    secret: '{{ secret "my-backend-key" }}'
```

The `{{ secret "..." }}` template is resolved at deploy time — the raw value is injected into the policy config and is never visible in the API definition stored in the cluster.

## What does the signature cover?

By default (`signedContent: ["body"]`), the signature covers only the raw request body bytes.

You can configure the signature to cover any combination of request components using the `signedContent` parameter. Available tokens:

| Token | What it covers |
|---|---|
| `body` | Raw request body bytes (empty string for bodyless requests) |
| `method` | Uppercase HTTP method (`GET`, `POST`, `PUT`, …) |
| `path` | Request path without query string, as received by the backend (API context stripped; upstream basePath prepended if set). Raw — percent-encoding is preserved, so `/a%2Fb` and `/a/b` produce different signatures. |
| `query` | Raw query string without the leading `?` (empty when absent) |
| `header:<name>` | Value of the named request header (empty string if absent). **Rejected with HTTP 400 if the header appears more than once.** |
| `request-id` | Per-request correlation ID. Gateway-generated, but a client can supply their own value via `x-request-id`. |

For REST APIs, `signedContent: [method, path, body]` is a good starting point — it ensures that a valid signature for `POST /orders` cannot be replayed against `DELETE /orders` with the same body.

The backend must reconstruct the **exact same canonical string** in the same order and join with the same delimiter (default `"\n"`).

## What is the canonical string format?

The canonical string is:

```
<component-1><delimiter><component-2><delimiter>…<component-n>
```

where each component is the string value resolved by its token, and `<delimiter>` defaults to a newline (`"\n"`).

**Example** — `signedContent: [method, path, body]` with `delimiter: "\n"` for `POST /api/orders {"amount":100}` where the API context is `/api`:

The backend receives `POST /orders` (context stripped), so the canonical string is:
```
POST\n/orders\n{"amount":100}
```

(newlines shown as `\n` for clarity)

The backend reconstructs the same string in the same order and verifies the HMAC. Any difference in ordering, delimiter, or component value will produce a different signature.

## What happens for requests with no body (GET, DELETE, etc.)?

The `body` token resolves to an empty string for bodyless requests. The HMAC is computed over the canonical string with an empty body component, producing a consistent, verifiable signature. The backend should use the same empty string when reconstructing the canonical string:

```python
# signedContent: [method, path, body], delimiter: "\n", API context /api
# Backend receives GET /orders (context stripped)
canonical = "\n".join(["GET", "/orders", ""])
expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
```

## Can I use SHA-512 instead of SHA-256?

Yes. Set `algorithm: sha512` in the policy params. The hex digest will be 128 characters (88 base64 characters). Ensure the backend and any intermediary header size limits accommodate the larger value.

## How does the backend verify the signature?

The backend reconstructs the same canonical string in the same order using the configured `signedContent` tokens and `delimiter`, then computes the HMAC and compares it to the `x-signature` header (or whichever header was configured via `outputHeader`).

**Example** — `signedContent: [method, path, body]`, `delimiter: "\n"` (Python):

```python
import hmac, hashlib

# Use the path the backend received — the gateway has already stripped the API context.
# Do NOT percent-decode the path: the gateway signs the raw path as-is.
canonical = "\n".join([
    request.method,
    request.environ["RAW_URI"].split("?")[0],  # raw path, no decoding, no query string
    request.get_data(as_text=True),            # body (empty string if none)
])
expected = hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
if not hmac.compare_digest(expected, request.headers["x-signature"]):
    abort(401)  # always use constant-time compare; never raise on mismatch with assert (stripped by -O)
```

Always use a constant-time comparison (`hmac.compare_digest` in Python, `crypto/subtle.ConstantTimeCompare` in Go) to avoid timing attacks.

## How do I protect against replay attacks?

The body-only HMAC does not include a timestamp or nonce, so it does not prevent replays by itself. Options in order of increasing strength:

1. **Include `method` and `path`** — prevents a valid signature for one operation from being replayed against a different one.
2. **Include a client-supplied timestamp header** (`header:x-timestamp`) — have the backend reject requests where the timestamp is outside an acceptable window (e.g. ±30 seconds). This requires the backend to track nothing. **The backend must also reject any request where the timestamp header is absent or empty** — an absent header resolves to an empty string in the canonical string, which is a valid signature input, so the check is not automatic.
3. **Include `request-id`** — the gateway generates a per-request ID, but clients can supply their own via `x-request-id`. The backend should track seen IDs and reject duplicates; note that a client that reuses an ID it previously sent will be rejected as a replay.

```yaml
signedContent:
  - header:x-timestamp
  - method
  - path
  - body
```

## Why are method, path, and query read from the downstream snapshot but headers from the live request?

**Method, path, and query** come from the **pre-mutation downstream snapshot** so the signature always covers what the client originally sent. This prevents an earlier policy from changing, say, the method or path without the backend noticing.

**Header values** come from the **live request** (after earlier policies have run). This is intentional: upstream gateway policies may add or modify headers such as `x-gw-tenant` and `x-subscription-plan` after earlier policies execute. If the signer read from the snapshot, those headers would be absent or contain the client's original (potentially attacker-controlled) value, and the backend could not trust them.

Note that for the `path` token the policy adjusts the snapshot value before signing: it strips the API context prefix (which the gateway always removes before forwarding) and prepends the upstream `basePath` if one is set. The result is the path the backend actually receives, which is what the backend can verify.

## How do I handle large request bodies?

The policy buffers the full request body in memory before signing. For endpoints that receive large payloads, raise `router.http_listener.per_connection_buffer_limit_bytes` in the gateway configuration to match your expected maximum body size. Without this, the gateway rejects large bodies before the policy runs — Envoy returns 413 for bodies over 1 MiB by default.

## Why is the output header always lowercased?

HTTP/2 mandates lowercase header names, and many HTTP/1.1 implementations normalize to lowercase as well. The policy lowercases `outputHeader` at load time so downstream consumers always see a consistent name regardless of how it was configured.
