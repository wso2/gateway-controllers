# HMAC Validator — FAQ

## Can I use `hmac-validator` together with `subscription-validation`?

Yes, but `hmac-validator` does not set an application identity in the auth context. To enforce subscription plans you need a separate identity policy (e.g. `jwt-auth`) placed **before** `subscription-validation`. `hmac-validator` can run before or after the identity policy.

```yaml
policies:
  - name: jwt-auth
    version: v1
    params: { ... }
  - name: hmac-validator
    version: v1
    params: { ... }
  - name: subscription-validation
    version: v1
    params: { ... }
```

## How do I stop the `key` and `x-signature` headers from reaching the backend?

Add a `remove-headers` policy after `hmac-validator`:

```yaml
policies:
  - name: hmac-validator
    version: v1
    params: { ... }
  - name: remove-headers
    version: v1
    params:
      headers:
        - key
        - x-signature
```

## How do I debug a signature mismatch?

The most common causes in order:

1. **Wrong canonical string order.** Print the exact canonical string on both sides before hashing. The default order is `body → Content-Type → body-byte-length → X-Request-Id`.
2. **`body-length` from the header, not the bytes.** The gateway uses `len(body)` (buffered bytes), not the `Content-Length` header. Both are byte counts, so they normally agree — but they can differ if an intermediary alters the body without updating `Content-Length`.
3. **Base64 padding or newlines.** Some base64 encoders append `\n` every 76 characters. Strip all whitespace before sending the signature header.
4. **Wrong key name.** The `key` header must match a `name` in the `keys` array exactly (case-sensitive).
5. **Secret encoding mismatch.** By default (`secretEncoding: utf8`) the gateway treats the `secret` value as raw UTF-8 bytes — identical to Node.js `crypto.createHmac(alg, key)` and Go `[]byte(secret)`. If your secret store returns a base64-encoded secret and your client decodes it to raw bytes before signing, set `secretEncoding: base64` on that key entry so the gateway decodes it the same way.

Minimal bash one-liner to reproduce what the gateway computes:

```bash
BODY='{"amount":100}'
CT="application/json"
RID="request-id-abc-123"
BODY_LEN=$(printf '%s' "$BODY" | wc -c | tr -d ' ')   # byte count, not character count
CANONICAL="${BODY}${CT}${BODY_LEN}${RID}"
printf '%s' "$CANONICAL" | openssl dgst -sha256 -hmac "my-secret-value" -binary | base64 | tr -d '\n'
```

## Why does `body-length` differ from `Content-Length`?

The `body-length` token is computed from the **actual buffered body bytes** (`len(body)` in Go, `Buffer.byteLength(body, 'utf8')` in Node.js), not from the `Content-Length` HTTP header. The two values can differ when intermediaries alter the request body without updating `Content-Length`.

**Always have the client compute body-length the same way:** from the actual byte length of the body content, not from the HTTP header.

## How do I rotate keys with zero downtime?

Add the new key entry to the `keys` array alongside the existing one, then deploy:

```yaml
keys:
  - name: my-key-v2          # new key — clients migrating to this
    secret: '{{ secret "hmac-secret-v2" }}'
  - name: my-key-v1          # old key — still accepted until migration completes
    secret: '{{ secret "hmac-secret-v1" }}'
```

Once all clients have migrated to the new key name, remove the old entry and redeploy.

## Why do I get 401 `invalid signature encoding` for a valid base64 string?

The policy tries both standard base64 (`+/=`) and URL-safe base64 (`-_=`) when `encoding: base64`. If neither parses, the signature is rejected. Check that the client is using standard or URL-safe base64 without additional whitespace or line breaks.

## Can I use this with a non-JSON body?

Yes. The `body` token covers the raw body bytes regardless of content type. The default `signedContent` includes `header:Content-Type`, so a text/plain or multipart body will produce a different canonical string than the same body with `Content-Type: application/json`.

## What happens when the body is empty or absent?

- `body` token resolves to `""` (empty string).
- `body-length` token resolves to `"0"`.

The canonical string is built the same way — only the values differ. The client must handle this consistently: use `0` for `body-length` when there is no body.

## Can I use SHA-512 instead of SHA-256?

Yes. Set `algorithm: sha512` in the policy parameters and ensure the client uses the same algorithm. The key and canonical string construction are unchanged.

## What is the difference between `request-id` and `header:X-Request-Id`?

These are two separate tokens that resolve to different values:

- **`request-id`** resolves to `SharedContext.RequestID`. When the client sends an `X-Request-Id` header, `SharedContext.RequestID` is populated with that value — so `request-id` and `header:X-Request-Id` resolve to the same string. The gateway generates its own ID only when the client sends no `X-Request-Id`. Both tokens work for HMAC validation when the client controls and signs the request ID.

- **`header:X-Request-Id`** resolves directly to the `X-Request-Id` header the client sent. This is the clearest choice when the client generates the request ID and signs over it, because the token makes the dependency on that specific header explicit in `signedContent`.

Use `header:X-Request-Id` when the client generates the request ID and includes it in the header before signing — it is clearer and avoids any ambiguity about which field `request-id` resolves from.

## How do I allow Dev Portal users to call the API without an HMAC signature?

`hmac-validator` always requires the signature — there is no optional mode. Dev Portal users must either obtain an HMAC key or use a separate API route that does not include this policy.

For a single endpoint that must serve both Dev Portal and machine-to-machine callers, the recommended pattern is to place the endpoint behind a different policy chain (e.g. `subscription-validation` only) for Dev Portal applications, and use `hmac-validator` exclusively for the machine-to-machine integration.

## How do I limit the replay window?

Set `nonceHeader` to the name of the header carrying the per-request nonce. The gateway records the nonce after each successful HMAC validation; a repeated nonce within `replayWindow` seconds is rejected with HTTP 401.

`X-Request-Id` is already in the default `signedContent`, so the minimal configuration is:

```yaml
nonceHeader: X-Request-Id   # header:X-Request-Id is already in the default signedContent
replayWindow: 300           # 5-minute window (default)
```

The replay check runs **after** HMAC validation — unauthenticated requests see `401 signature mismatch`, not `401 replay detected`, which prevents probing the nonce cache without a valid key.

The gateway uses its **own clock** to manage the window; the client sends no timestamp.

> **Important:** the nonce header must appear in `signedContent` as `header:<name>`. `GetPolicy` returns an error if it does not, so this is caught at deploy time, not at runtime.

> **Multi-replica limitation:** the nonce cache is per-pod. For complete replay prevention across gateway replicas, also deduplicate nonces at the backend within the same window.

## How do I validate GitHub webhook signatures?

GitHub sends the HMAC-SHA256 signature in the `X-Hub-Signature-256` header with a `sha256=` prefix (e.g. `sha256=abc123...`). Use `signatureHeader`, `signaturePrefix`, and `encoding` to match GitHub's format:

```yaml
policies:
  - name: hmac-validator
    version: v1
    params:
      keys:
        - name: webhook-secret
          secret: '{{ secret "GITHUB_WEBHOOK_SECRET" }}'
      signatureHeader: x-hub-signature-256   # GitHub's signature header
      signaturePrefix: "sha256="             # strip the "sha256=" prefix before decode
      autoSelectKey: true                    # GitHub does not send a key-name header
      signedContent:
        - body                               # GitHub signs the raw request body
      encoding: hex                          # GitHub uses hex encoding
```

> **Stripe is not supported.** Stripe's `Stripe-Signature` header combines a timestamp and one or more `v1=<hmac>` components in a single value, and the signed payload includes that timestamp. This format requires timestamp extraction and a custom canonical-string construction that this policy does not implement. Validate Stripe webhooks at the backend service using Stripe's official SDK.

## When should I use `body-hash` instead of `body`?

Use `body-hash` when:

- The signing scheme specifies a **hash of the body** rather than the raw body in the canonical string (e.g. AWS Signature v4 uses `x-amz-content-sha256: hex(sha256(body))` and puts that hash — not the raw body — in the canonical request).
- The body is **large**: signing only the hash produces a fixed-length canonical string regardless of body size.
- The signing string must be **representable as a string** at the client side (e.g. JSON serialization) without embedding raw binary content.

For most HMAC-over-HTTP schemes (standard webhook patterns), `body` is correct — the client hashes the full body implicitly as the HMAC input. Use `body-hash` only when the scheme explicitly puts a body hash in the canonical string.

## Why is `delimiter` empty by default?

The default `delimiter: ""` means the signed components are directly concatenated with no separator. If the client uses a newline-delimited canonical string (a common pattern in AWS Signature v4 and similar schemes), set `delimiter: "\n"`.

> **Note:** direct concatenation is ambiguous — see the [Canonical-string collision](overview.md#canonical-string-collision-direct-concatenation) section in the overview for the attack and mitigations.
