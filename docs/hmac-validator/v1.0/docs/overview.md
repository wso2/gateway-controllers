---
title: "Overview"
---
# HMAC Validator

**Version:** v1.0.0 · **Category:** Security

Validates an HMAC-SHA256 (or SHA-512) signature supplied by the client on each inbound request. The client computes HMAC over a canonical string — an ordered concatenation of configurable request components — and sends the base64- (or hex-) encoded digest in a header. The gateway recomputes the HMAC using the secondary key resolved from the configured `keys` array and rejects requests (HTTP 401) whose signatures do not match.

A two-level key indirection pattern separates what the client sends from the actual signing secret: the client names its primary key in a header (`keyHeader`), and the gateway resolves the corresponding secondary key from the policy configuration. Multiple keys can be active simultaneously, enabling a rotation overlap period where the old and new keys are both accepted — once all clients have migrated to the new key, the old entry is removed and the policy is redeployed.

After successful validation:
- The request is forwarded to the upstream unchanged.
- The auth context is **not** populated and no `x-wso2-application-id` metadata is set — `hmac-validator` is a pure request-integrity check, not an identity policy. Place `subscription-validation` after a separate auth policy (e.g. `client-secret-basic`) if subscription enforcement is also required.
- Both the `key` header and the `x-signature` header remain on the upstream request. Add `remove-headers` or `header-transform` downstream if the backend must not receive them.

**Policy ordering constraints:**
- `hmac-validator` must run **before** any policy that modifies the request **body**. The body bytes and their byte-length are part of the canonical string; a body mutated before validation will always mismatch.
- Earlier policies may freely modify live headers. All `header:` tokens are read from the **original downstream request snapshot** (the client's headers before any gateway mutation), so a prior policy that modifies a signed header does **not** affect HMAC validation.

---

## Configuration parameters

| Parameter | Type | Required | Default | Description |
|---|---|---|---|---|
| `keys` | array | **Yes** | — | One or more `{name, secret}` pairs mapping primary key names to secondary signing keys. See [Key indirection](#key-indirection). |
| `signatureHeader` | string | No | `x-signature` | Request header carrying the client's HMAC digest (case-insensitive). |
| `keyHeader` | string | No | `key` | Request header carrying the client's primary key name (case-insensitive). |
| `algorithm` | string | No | `sha256` | HMAC hash function. `sha256` or `sha512`. Must match the client. |
| `encoding` | string | No | `base64` | Encoding of the client's digest. `base64` or `hex`. For `base64`, both standard (`+/=`) and URL-safe (`-_=`) variants are accepted. |
| `signedContent` | array | No | `[body, header:Content-Type, body-length, header:X-Request-Id]` | Ordered list of tokens whose resolved values are joined with `delimiter` to form the canonical string. See [signedContent tokens](#signedcontent-tokens). |
| `delimiter` | string | No | `""` | String used to join `signedContent` components. Empty string (default) means direct concatenation. Use `"\n"` for newline-delimited canonical strings. |
| `keys[].secretEncoding` | string | No | `utf8` | How to decode each key's `secret` value into raw HMAC key bytes. `utf8`: raw UTF-8 string bytes (default; compatible with Node.js `crypto.createHmac` and Go `[]byte(secret)`). `base64`: standard or URL-safe base64-encoded binary key. `hex`: hex-encoded binary key. Each key entry can use a different encoding. |
| `signaturePrefix` | string | No | `""` (none) | Literal prefix to strip from the signature header value before decoding (e.g. `"sha256="` for GitHub/Stripe-style webhook signatures). Requests whose signature does not start with this prefix are rejected with HTTP 401. |
| `autoSelectKey` | boolean | No | `false` | When `true`, the gateway tries every key in the `keys` array until a match is found (webhook pattern — no `keyHeader` required). Performance cost scales with the number of keys. When `false` (default), the client must name its key in `keyHeader`. |
| `nonceHeader` | string | No | `""` (disabled) | Request header containing the per-request nonce. When set, the gateway records the nonce after HMAC passes; a repeated nonce within `replayWindow` seconds is rejected with HTTP 401. The header **must** appear in `signedContent` as `header:<name>` (enforced at deploy time). Example: `"X-Request-Id"` (already in the default `signedContent`). |
| `replayWindow` | integer | No | `300` | How long (in seconds) the gateway remembers a nonce. Repeated nonces within this window are rejected. Range: 1–86400. Only effective when `nonceHeader` is set. |
| `allowedContentTypes` | array | No | `[]` (any) | Whitelist of accepted `Content-Type` values (parameters such as `; charset=utf-8` are stripped before comparison). Requests with other types are rejected with HTTP 415 before HMAC validation. Strongly recommended when using `delimiter: ""` to prevent canonical-string collisions. Example: `["application/json", "application/xml"]`. |

### keys array

Each entry in `keys` maps a primary key name (the value the client sends in `keyHeader`) to a secondary signing key (the actual HMAC secret). Use gateway secret references for the `secret` value.

```yaml
keys:
  - name: my-primary-key-name
    secret: '{{ secret "my-hmac-secret" }}'
```

| Field | Type | Required | Description |
|---|---|---|---|
| `name` | string | Yes | Primary key name as sent by the client in `keyHeader`. |
| `secret` | string | Yes | Secondary signing key. Use a gateway secret reference. |

### signedContent tokens

| Token | Resolved value |
|---|---|
| `body` | Raw request body bytes (empty string when body is absent) |
| `body-length` | Decimal byte length of the body (`"0"` when absent). Computed from the buffered body bytes, **not** from the `Content-Length` header. |
| `body-hash` | `hex(sha256\|sha512(body))` using the same algorithm as the HMAC. Empty body produces the hash of an empty string. Useful when signing a fixed-length representation rather than the raw body. |
| `method` | Uppercase HTTP method (`GET`, `POST`, …) |
| `path` | Request path without query string |
| `query` | Raw query string (empty string when absent) |
| `query-param:<name>` | Value of a single named query parameter (empty string when absent). Use when only specific parameters are part of the signed canonical string. |
| `header:<name>` | First value of the named request header (empty string when absent) |
| `request-id` | Per-request correlation ID (`SharedContext.RequestID`). Resolves to the value of the client's `X-Request-Id` header when present; the gateway generates an ID only when the client sends none. Use `header:X-Request-Id` instead when the client controls and signs this value. |

---

## Examples

### Minimal — single key

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: client-key-v1
          secret: '{{ secret "my-hmac-secret" }}'
```

**Client request (accepted):**

```bash
BODY='{"amount":100}'
CT="application/json"
BODY_LEN=$(printf '%s' "$BODY" | wc -c | tr -d ' ')   # 14 (byte count)
RID="request-id-abc-123"
CANONICAL="${BODY}${CT}${BODY_LEN}${RID}"
SIG=$(printf '%s' "$CANONICAL" | openssl dgst -sha256 -hmac "my-secret-value" -binary | base64 | tr -d '\n')

curl -X POST https://gateway.example.com/api/path \
  -H "Content-Type: $CT" \
  -H "key: client-key-v1" \
  -H "x-signature: $SIG" \
  -H "X-Request-Id: $RID" \
  -d "$BODY"
```

---

### Multi-key — zero-downtime rotation

Register two keys simultaneously to create an overlap period where both are accepted. The client signs with its own secondary key — both the old and new secrets must be listed until all clients have migrated. Once migration is complete, remove the old entry and redeploy.

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: client-key-v2    # new key — clients migrating to this
          secret: '{{ secret "hmac-secret-current" }}'
        - name: client-key-v1    # old key — still accepted during migration
          secret: '{{ secret "hmac-secret-previous" }}'
```

---

### Custom header names

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: my-key
          secret: '{{ secret "my-hmac-secret" }}'
      signatureHeader: x-hmac-signature
      keyHeader: x-hmac-key
```

---

### SHA-512 with hex encoding

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: my-key
          secret: '{{ secret "my-hmac-secret" }}'
      algorithm: sha512
      encoding: hex
```

---

### Custom canonical string — newline delimiter

Adapt to a different signing scheme (e.g. similar to AWS Signature v4 or other HMAC schemes with newline-separated components):

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: my-key
          secret: '{{ secret "my-hmac-secret" }}'
      signedContent:
        - method
        - path
        - body
      delimiter: "\n"
```

**Canonical string** for `POST /api/orders` with body `{"amount":100}`:

```
POST
/api/orders
{"amount":100}
```

---

### Full API definition example

```yaml
apiVersion: gateway.api-platform.wso2.com/v1
kind: RestApi
metadata:
  name: api-10-v1-0-0
  annotations:
    gateway.api-platform.wso2.com/project-id: my-project
spec:
  displayName: API 10
  version: v1.0.0
  context: /api10
  subscriptionPlans:
    - small
  upstream:
    main:
      ref: backend
  upstreamDefinitions:
    - name: backend
      upstreams:
        - url: https://backend.example.com
  policies:
    - name: hmac-validator
      version: v1
      params:
        keys:
          - name: client-key-v1
            secret: '{{ secret "my-hmac-secret" }}'
  operations:
    - method: GET
      path: /api/healthcheck
    - method: POST
      path: /api/validate
```

---

## How it works

### On every inbound request

1. The gateway reads `keyHeader` (default `key`) from the request. If absent or empty → 401 `missing 'key' header`.
2. The primary key name is looked up in the in-memory key map built at deploy time from `keys`. If not found → 401 `unknown key`.
3. The gateway reads `signatureHeader` (default `x-signature`) from the request. If absent or empty → 401 `missing 'x-signature' header`.
4. The gateway builds the **canonical string**: each token in `signedContent` is resolved (see token table above) and the values are joined with `delimiter` (default `""`).
5. The gateway computes `HMAC-algorithm(secondary_key, canonical_string)` using raw UTF-8 bytes of the secondary key.
6. The client's signature is decoded: standard base64, then URL-safe base64 (for `encoding: base64`), or hex (for `encoding: hex`). If the value cannot be decoded → 401 `invalid signature encoding`.
7. The decoded bytes are compared against the computed digest using a **constant-time comparison** (`hmac.Equal`) to prevent timing-based attacks. If they do not match → 401 `signature mismatch`.
8. On success: the request is forwarded to the upstream unchanged.

### Key indirection

```
Client header:  key: client-key-v1
                                │
                                ▼  (resolved at deploy time from keys[])
Gateway:        secondary key = value of HMAC_VALIDATOR_T1_KEY
                                │
                                ▼
                HMAC-SHA256(secondary_key, canonical_string)
```

The primary key name (`key` header) is a stable identifier the client uses across deploys. The secondary key (the actual HMAC secret) is known to both the client and the gateway — rotating it always requires giving the new secret to the client. The `keys` array allows an overlap period where the old and new secrets are both accepted simultaneously, so clients can migrate without a hard cutover.

### Canonical string construction

The default `signedContent` produces a canonical string of the form:

```
canonical = body + Content-Type + body-byte-length + X-Request-Id
```

No separator between components (direct concatenation). Example for `POST` with body `{"amount":100}`, `Content-Type: application/json`, `X-Request-Id: abc-123`:

```
{"amount":100}application/json14abc-123
```

> **body-length** is `len(body)` in Go — the actual byte count of the buffered body, not the value of the `Content-Length` header. Both `len(body)` in Go and `Buffer.byteLength(body, 'utf8')` in Node.js count bytes, not characters; they agree with `printf '%s' "$body" | wc -c` in bash. The only source of disagreement is using a character-count function instead: JavaScript `body.length` or bash `${#body}` count Unicode code points, not bytes, and will produce a wrong `body-length` for any non-ASCII content.

For a `GET` request with no body and no `Content-Type`:

```
canonical = "" + "" + "0" + X-Request-Id  =  "0abc-123"
```

---

## Error responses

All validation failures return HTTP 401 with a JSON body:

```json
{"error":"unauthorized","message":"Unauthorized: <detail>"}
```

| Condition | HTTP status | `message` |
|---|---|---|
| `keyHeader` absent or empty | 401 | `Unauthorized: missing 'key' header` |
| Primary key name not in `keys` array | 401 | `Unauthorized: unknown key` |
| `signatureHeader` absent or empty | 401 | `Unauthorized: missing 'x-signature' header` |
| Signature value cannot be decoded (bad base64 / hex) | 401 | `Unauthorized: invalid signature encoding` |
| HMAC recomputation does not match | 401 | `Unauthorized: signature mismatch` |
| Request context is nil | pass-through | — (logged as warning, request forwarded) |
| `allowedContentTypes` set and Content-Type not in list | 415 | `Content-Type not allowed: <value>` |
| `nonceHeader` set, header absent | 401 | `Unauthorized: missing '<name>' header` |
| Nonce seen before within `replayWindow` | 401 | `Unauthorized: replay detected: nonce already used within the replay window` |

---

## Limitations

- **No auth context.** `hmac-validator` does not set `AuthType`, `Subject`, `CredentialID`, or `x-wso2-application-id`. It is a request-integrity check, not an identity policy. `subscription-validation` downstream will not find an application ID from this policy alone.
- **Nonce cache is per-pod.** When `nonceHeader` is set, the gateway tracks seen nonces in an in-memory cache. In a horizontally scaled deployment (multiple gateway replicas), a captured request replayed on a different pod within the window is not detected. For complete cross-replica replay prevention, also deduplicate nonces at the backend service within the same `replayWindow`.
- **Static keys only.** There is no dynamic key lookup (e.g. per-tenant key resolution from an external store). All valid keys must be declared in the `keys` array at deploy time.
- **No runtime rotation without redeployment.** Adding or removing a key requires updating the `keys` array in the API definition and redeploying.
- **In-process key map only.** Key resolution is in-memory per gateway replica, built at policy load time. There is no cross-replica coordination.
- **`Content-Length` mismatch.** Using the `body-length` token with a client that reads `Content-Length` from the HTTP header (rather than computing it from the body) will produce a canonical string mismatch when intermediaries alter the body. Always compute body length from the actual body bytes.
- **Body size limit.** The policy engine buffers the full request body before calling `OnRequestBody`. The default limit is **2 MiB** per connection; bodies larger than this receive HTTP **413 Request Entity Too Large** before the policy runs. To raise the limit, increase `router.http_listener.per_connection_buffer_limit_bytes` in the gateway configuration.
- **Compressed bodies.** The policy engine decompresses the request body (gzip, deflate, etc.) before policies run. `body`, `body-length`, and the computed HMAC are therefore always over the **decompressed** bytes, regardless of the `Content-Encoding` header. Clients must sign the decompressed content.

---

## Security notes

- Store `secret` values in gateway-managed secrets and reference them with `{{ secret "<handle>" }}` — never commit literal values to YAML.
- Signature comparison uses `crypto/hmac.Equal` (constant-time). Do not replace it with string equality (`==`), which is vulnerable to timing attacks.
- The `signatureHeader` and `keyHeader` headers are **not** stripped before forwarding to the upstream. Add a `remove-headers` policy downstream if the backend must not receive them.
- The `body-length` token makes the signature sensitive to the exact byte length of the body. If a client and the gateway disagree on the encoding of a multi-byte body, every request will fail. Restrict test bodies to ASCII when first validating a deployment.
- The two-level key indirection is not a security boundary — the primary key name in the `key` header is a lookup key, not a secret. An attacker who guesses or observes a valid primary key name still cannot forge a signature without the secondary key.

### Canonical-string collision (direct concatenation)

When `delimiter: ""` is used (the default), the canonical string is formed by directly concatenating token values. This creates an **ambiguity**: two different requests can produce the same canonical string if bytes are shifted between adjacent tokens. Example:

| | body | Content-Type | body-length |
|---|---|---|---|
| Legitimate | `{"amount":100}` (14 bytes) | `application/json` | `14` |
| Crafted | `{"am` (4 bytes) | `ount":100}application/json1` | `4` |

Both produce `{"amount":100}application/json14<rid>` — identical canonical strings, so the crafted request matches a captured valid signature.

**Mitigations (choose one or both):**

1. **`allowedContentTypes`** (recommended) — restricts the Content-Type to a known set (e.g. `["application/json", "application/xml"]`). The crafted Content-Type above is not `application/json`, so the request is rejected with 415 before HMAC is attempted.
2. **`delimiter: "\n"`** — newline-separates the tokens, making the concatenation unambiguous. Requires all clients to use the same delimiter.

### Method and path not in default `signedContent`

The default `signedContent` does not include `method` or `path`. This means a valid signature for `POST /payments` can be replayed on `PUT /payments/cancel` — the gateway accepts both because the signed canonical string is identical. For APIs where the method or path distinguishes operations, add `method` and `path` to `signedContent` and coordinate the change with the client:

```yaml
signedContent:
  - method
  - path
  - body
  - header:Content-Type
  - body-length
  - header:X-Request-Id
```

### Replay protection

#### Gateway-side: nonce deduplication window

Configure `nonceHeader` to enable gateway-side replay detection. After a request passes HMAC validation, the gateway records the nonce value with an expiry of `replayWindow` seconds (default 300 s). Any subsequent request with the same nonce is rejected with HTTP 401.

The gateway uses its **own clock** — the client sends no timestamp. The nonce is taken from the signed canonical string, so an attacker cannot replace it on a captured request without invalidating the HMAC.

`X-Request-Id` is already in the default `signedContent`, so enabling nonce detection requires only one parameter:

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: client-key-v1
          secret: '{{ secret "my-hmac-secret" }}'
      # signedContent already contains header:X-Request-Id by default
      nonceHeader: X-Request-Id   # header must be in signedContent (enforced at deploy time)
      replayWindow: 300           # 5-minute window (default)
```

If you use a different nonce header name, add it to `signedContent` explicitly:

```yaml
      signedContent:
        - body
        - header:Content-Type
        - body-length
        - header:X-Nonce          # custom nonce header — must be listed here
      nonceHeader: X-Nonce
      replayWindow: 300
```

> **Deploy-time enforcement:** `GetPolicy` returns an error if `nonceHeader` is set but its matching `header:<name>` token is absent from `signedContent`. This prevents misconfiguration at the source.

#### Per-pod limitation and backend deduplication

The nonce cache is **per-pod** (in-memory, `sync.Map`). In a multi-replica gateway deployment, a captured request replayed on a different pod within the window is not detected. For complete cross-replica replay prevention, the backend should also deduplicate `X-Request-Id` values within the same `replayWindow` and reject any ID it has seen before.
