---
title: "Overview"
---
# Consent Enforcement

## Overview

The Consent Enforcement policy checks every request against an Open Banking consent service before it reaches the backend, and refuses the request on that service's own verdict.

A valid access token says the caller is authenticated and holds the right scope. It does not say the PSU consented to *this* account, *this* data cluster or *this* amount — that lives in the consent record, and only the consent service can read it. This policy asks, per request, rather than inventing a verdict of its own.

Per request it:

1. reads the **consent id** from the bearer token's configured claim
2. builds a JWT describing the call — headers, body, consent id, elected resource, resource, HTTP method, API context, user id and client id
3. **signs** that JWT (RS512 by default) and POSTs it to the consent validation service
4. acts on the verdict:
   - **valid** → forward the request, optionally replacing the body with the service's `modifiedPayload` and attaching `consentInformation` as a header
   - **not valid** → reject with the service's own `errorCode`, `errorMessage` and `httpCode`
   - **no `isValid` at all** → 500, because that is a service fault rather than a denial

> **This policy makes a blocking outbound call on the request path.** Every request to a route carrying it waits for the consent service, so that service's latency and availability become this API's. `timeoutMs` bounds the wait; it does not remove the dependency.

It also **buffers the request body**, and buffering is chain-wide: every policy on the route buffers once this one is attached.

## Features

- Validates each request against an Open Banking consent service and acts on the service's verdict
- Signs the validation request as a JWT, so the service can tell it came from this gateway
- Replaces the request body with the service's `modifiedPayload` when one is returned, accepting it as a JSON value or as a JSON string holding JSON
- Attaches `consentInformation` to the upstream request as a configurable header
- Relays a denial with the service's own error code, message and status
- Distinguishes a service **fault** from a **denial**: a missing `isValid` is a 500, never a rejection of the caller
- Verifies the consent service's TLS chain, with an optional private CA bundle and an optional name check
- Declares every rejection to the gateway, so the analytics event carries the failure and the API's fault policies run
- Refuses a misconfigured attachment at deployment time rather than on a live request

## Prerequisites

**An authentication policy must run before this one.** The consent id is read from the bearer token **without verifying its signature**, which is safe only because a policy such as `jwt-auth` has already verified it. Placed ahead of authentication, this policy lets a caller forge any consent id.

**A reachable consent validation service.** `consentServiceBaseUrl` is resolved from *inside* the gateway runtime container, so `localhost` means that container, not your host.

**A PEM RSA private key**, readable at `signingKeyPath` inside the gateway runtime container. The consent service verifies this signature. To take the key out of a WSO2 keystore:

```bash
keytool -importkeystore -srckeystore wso2carbon.jks \
  -destkeystore k.p12 -deststoretype PKCS12
openssl pkcs12 -in k.p12 -nodes -nocerts -legacy -out signing-key.pem
```

`-legacy` is required: the keystores use RC2-40-CBC, which OpenSSL 3 refuses without it. PKCS#1 (`RSA PRIVATE KEY`) and PKCS#8 (`PRIVATE KEY`) are both accepted. Pointing `signingKeyPath` at a *certificate* rather than a key fails with `no PEM private key block found` at attach time.

## Configuration

| Name | Type | Default | Description |
|---|---|---|---|
| `consentIdClaimName` | string | — | **Required.** Token claim holding the consent id. A request whose token lacks it is rejected. |
| `consentServiceBaseUrl` | string | — | **Required.** Absolute http(s) base URL of the consent validation service, resolved inside the gateway runtime container. |
| `consentServiceBasicAuthCredentials` | string | — | **Required.** Base64 of `user:password`, sent as `Authorization: Basic <value>`. The `Basic ` prefix is added by the policy. |
| `signingKeyPath` | string | — | **Required.** Path to the PEM RSA private key used to sign the validation request, inside the gateway runtime container. |
| `consentValidateEndpoint` | string | `/api/fs/consent/validate/validate` | Path appended to the base URL. Must start with `/`. |
| `consentServiceCACertPath` | string | — | PEM bundle of extra CAs to trust for the consent service, on top of the system roots. |
| `consentServiceVerifyHostName` | boolean | `true` | Whether the service's certificate must also match the host in `consentServiceBaseUrl`. The chain is verified either way. |
| `timeoutMs` | integer | `15000` | Timeout for the whole consent service exchange. |
| `signingAlgorithm` | string | `RS512` | JWS algorithm. One of `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`. |
| `apiContext` | string | — | The API's context path. Sent as `resourceParams.context`, and stripped from the request path to derive `electedResource`. |
| `userIdClaim` | string | `sub` | Token claim used as `userId` in the validation request. |
| `clientIdHeader` | string | `x-wso2-client-id` | Header consulted first for the client id. Falls back to `clientIdClaims`. |
| `clientIdClaims` | string[] | `[client_id, azp, sub]` | Token claims tried in order when the header is absent. |
| `tokenHeaders` | string[] | `[authorization, x-forwarded-authorization]` | Headers to look for the bearer token in, tried in order. |
| `infoHeaderName` | string | `Account-Request-Information` | Header carrying `consentInformation` upstream when the service returns it. |

### Securing the credentials

`consentServiceBasicAuthCredentials` is stored as configuration, so anyone who can read the API definition or the controller database recovers it. Base64 is an encoding, not encryption. The same applies to anyone who can read `signingKeyPath`: that key is the gateway's identity to the consent service, and whoever holds it can forge validation requests.

## Examples

### Attach after authentication, per operation

Attach it **after** an authentication policy, and **only** on the operations that need an existing consent. Consent-management operations such as `/account-access-consents` must not require one.

```yaml
  operations:
    - path: /accounts
      method: GET
      policies:
        - name: consent-enforcement
          version: v1
          params:
            consentIdClaimName: consent_id
            consentServiceBaseUrl: https://consent-service:9446
            consentValidateEndpoint: /api/fs/consent/validate/validate
            consentServiceBasicAuthCredentials: <base64 of user:password>
            signingKeyPath: /certs/signing-key.pem
            apiContext: /open-banking/v3.1/aisp
```

`version` is the major version (`v1`), not the full `v1.0.0` in `policy-definition.yaml`.

### A consent service behind a private CA

```yaml
        - name: consent-enforcement
          version: v1
          params:
            consentIdClaimName: consent_id
            consentServiceBaseUrl: https://consent-service:9446
            consentServiceBasicAuthCredentials: <base64 of user:password>
            signingKeyPath: /certs/signing-key.pem
            consentServiceCACertPath: /certs/consent-service-ca.pem
            timeoutMs: 5000
```

### A server certificate with no subjectAltName

Set `consentServiceVerifyHostName: false` only for a server certificate that carries no `subjectAltName` — Go refuses the legacy Common Name fallback outright, so with such a certificate no URL can ever pass the name check. The WSO2 Identity Server's default self-signed certificate is one of these.

```yaml
        - name: consent-enforcement
          version: v1
          params:
            consentIdClaimName: consent_id
            consentServiceBaseUrl: https://localhost:9446
            consentServiceBasicAuthCredentials: <base64 of user:password>
            signingKeyPath: /certs/signing-key.pem
            consentServiceCACertPath: /certs/consent-service-ca.pem
            consentServiceVerifyHostName: false
```

This gives up **only** the name match. The certificate chain is still verified against the system roots plus `consentServiceCACertPath`, and validity dates and key usage are still enforced. Prefer reissuing the certificate with `subjectAltName = DNS:<the host in consentServiceBaseUrl>` and leaving this at `true`.

## Behaviour worth knowing

**`electedResource` is the concrete path, not the matched route template.** The consent service is sent `/accounts/abc-123`, not `/accounts/{AccountId}`, because the gateway does not expose the matched template to a policy. A consent service that pattern-matches on templates will see something it does not recognise. Set `apiContext` correctly so that at least the context is stripped. This is the likeliest thing to need attention in a real deployment.

**The token is read from the request as it arrived**, not from the live headers. Every header-phase policy on the route runs before any body-phase policy, so by the time this one executes another policy may have replaced the `Authorization` header or moved the token elsewhere. Reading the live headers would then find the wrong value, or none.

**A missing `httpCode` on a denial floors at 401.** The service's status is passed through as sent; one that omits it, or sends something unusable, would otherwise produce a broken response. `errorCode` and `errorMessage` fall back to `Unauthorized` and `Consent validation failed` the same way.

**A bodyless request sends `{}`** — what the consent service expects for a GET or DELETE.

**Verdicts are never cached.** A consent can be revoked at any moment, and a cached allow would outlive the revocation.

## Error codes

Every rejection carries a stable `CSE-<n>` error code naming the exact check that failed, alongside the fields this policy returns:

```json
{
  "errorCode": "CSE-105",
  "code": "Unauthorized",
  "title": "Consent Enforcement Error",
  "description": "consent_id claim is not found in the JWT token"
}
```

`code` and `title` keep the values the Open Banking error shape expects, so a client that already parses them is unaffected; `errorCode` is additional.

**`CSE-101` to `CSE-106` all return the same description.** Every way of failing to find the consent id is reported to the caller as the claim being absent. The code is what tells an operator which one actually happened.

| Error code | Status | Meaning and what to do |
|---|---|---|
| `CSE-101` | 401 | No `Authorization` header on the request. |
| `CSE-102` | 401 | The `Authorization` header carries a Basic credential, not a bearer token. Usually a `set-headers` policy running ahead of this one. |
| `CSE-103` | 401 | The token is not a three-part JWT. |
| `CSE-104` | 400 | The token payload is not valid base64url JSON — malformed or truncated. |
| `CSE-105` | 401 | The token decoded, but carries no claim by the configured name. Check `consentIdClaimName` against what the key manager issues. |
| `CSE-106` | 401 | The claim is present but is not a non-empty string. |
| `CSE-201` | 400 | The request body is not a JSON object. |
| `CSE-301` | 500 | The signing key at `signingKeyPath` could not be read or parsed. A certificate file where a private key is expected is the usual cause. |
| `CSE-302` | 500 | The validation request could not be signed — the key and `signingAlgorithm` disagree. |
| `CSE-401` | 500 | The HTTP client for the consent service could not be built. Check the TLS material in the configuration. |
| `CSE-402` | 500 | The validation request could not be built. Check `consentServiceBaseUrl`. |
| `CSE-403` | 500 | The consent validation service could not be reached — DNS, TLS, refused or timed out. |
| `CSE-404` | 500 | The service answered, but its response could not be read. |
| `CSE-405` | 500 | The service answered with something that is not JSON. |
| `CSE-406` | 500 | The service answered with JSON that does not say `isValid`. Treated as a service fault, not a denial — hence 500 rather than turning the caller away. |
| `CSE-407` | 500 | The modified payload could not be appended to the request. |
| `CSE-501` | the service's own | The service said the consent is **not valid**. The only code that means a genuine denial; `code` and `description` are relayed from the service, and the status is the one it asked for. |
| `CSE-901` | 500 | The attachment became unusable at request time. Check the gateway log. |

A shipped code is never reused or renumbered — retired codes leave their numbers unused. The unit tests keep this table and the catalogue in step, and fail the build if they drift apart.

## Fault details

Every rejection is declared to the gateway, so it reaches analytics and the API's `faultPolicies` rather than appearing as a bare status code. The fault code is an SDK constant, chosen by what actually failed:

| Rejections | Fault code | Fault type |
|---|---|---|
| `CSE-101` | `FaultCodeAuthMissingCredentials` | authentication |
| `CSE-102` – `CSE-106` | `FaultCodeAuthInvalidCredentials` | authentication |
| `CSE-201` | `FaultCodeInvalidRequestBody` | validation |
| `CSE-301` – `CSE-407`, `CSE-901` | `FaultCodeMediationFailed` | mediation |
| `CSE-501` | `FaultCodeAuthForbidden` | authorization |

`CSE-501` is the only rejection that files as a verdict on the caller. Everything in the `CSE-3xx` and `CSE-4xx` ranges is a failure of this policy or of the service it depends on, so it files as a mediation failure and is not counted against the caller.

The fault's `Message` is the same client-safe sentence the response body carries; the `CSE-` code goes to `Description`, which reaches fault policies and analytics but never the client.
