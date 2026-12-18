---
title: "Overview"
---
# mTLS Enforcement

## Overview

The mTLS Enforcement policy turns away any caller that does not present a client certificate, before the request reaches authentication or the backend.

Open Banking APIs are mutual-TLS by rule: a TPP identifies itself with a transport certificate as well as a token. Something has to insist on that, and it has to do so first — there is no point verifying a token for a caller who was never entitled to open the connection. This policy is that gate, and it answers with the Open Banking error shape when it closes.

The certificate reaches the policy by one of two routes, selected by `transportCertAsHeaderEnabled`:

| `transportCertAsHeaderEnabled` | Where the certificate is | Rejects when |
|---|---|---|
| `true` | a header, set by a TLS-terminating proxy in front of the gateway | the header is absent, or its value will not parse as X.509 |
| `false` (default) | the TLS connection itself | no client certificate was presented, or (by default) the gateway reported no positive verification verdict |

This policy only *requires* a certificate; it does not decide which issuers are acceptable. To authenticate the caller against a set of client certificate authorities, with SAN or thumbprint narrowing, use the [Mutual TLS Authentication](../../../mtls-auth/v0.10/docs/mtls-authentication.md) policy instead.

## Features

- Rejects a request that presents no client certificate, in the request header phase, before any token work is done
- Reads the certificate either from the TLS connection or from a header relayed by a TLS-terminating proxy
- In connection mode, checks the gateway's verification verdict rather than mere presence, and treats a missing verdict as a failure
- Parses both header encodings a proxy produces: a PEM body flattened to spaces, and base64 that may be URL-encoded and may still be PEM-wrapped
- Answers with the Open Banking error shape, plus a stable `MTE-<n>` code naming the exact check that failed
- Declares the rejection to the gateway, so the analytics event carries the failure and the API's fault policies run
- Refuses a misconfigured attachment at deployment time rather than on a live request

## Prerequisites

**Connection mode** (`transportCertAsHeaderEnabled: false`) requires a gateway whose TLS listener asks the client for a certificate. If the listener never requests one, no certificate is ever on the connection and every request is rejected with `MTE-201`. Where the gateway sits behind a TLS-terminating proxy, use header mode.

**Header mode** (`transportCertAsHeaderEnabled: true`) requires a proxy in front of the gateway that terminates TLS and relays the client certificate in a header, and requires that nothing but that proxy can reach the gateway — a caller that can reach the gateway directly can set the header itself.

## Configuration

| Name | Type | Default | Description |
|---|---|---|---|
| `transportCertAsHeaderEnabled` | boolean | `false` | Selects header mode over connection mode. |
| `transportCertHeaderName` | string | — | Name of the header carrying the certificate. **Required** in header mode, ignored otherwise. Matched case-insensitively, as HTTP header names are. |
| `isClientCertificateEncoded` | boolean | `false` | The header's encoding. `false` is a PEM body whose line breaks were flattened to spaces; `true` is base64, optionally URL-encoded and optionally still PEM-wrapped. |
| `requireValidPeerCert` | boolean | `true` | Connection mode only. Requires a positive verification verdict from the gateway, not just a present certificate. |

Every rejection is a 401, and that is not configurable: the one thing this policy decides is whether the caller presented a client certificate, and a caller who did not is unauthenticated. An API that needs a different status, or a different body, shapes the rejection in a fault policy under `faultPolicies` — the fault details below are what such a policy reads.

## Examples

### Header mode, behind a TLS-terminating proxy

Attach the policy at API level and **first in the list**, so a caller without a client certificate is turned away before any token work is done.

```yaml
spec:
  displayName: AccountandTransactionAPI
  version: v3.1
  context: /open-banking/$version/aisp
  policies:
    - name: mtls-enforcement
      version: v1
      params:
        transportCertAsHeaderEnabled: true
        transportCertHeaderName: x-wso2-mutual-auth-cert
        isClientCertificateEncoded: false
```

### Connection mode, where the gateway terminates TLS

The defaults are connection mode with the verification verdict required, so no parameters are needed:

```yaml
    - name: mtls-enforcement
      version: v1
```

### Connection mode, accepting mere presence

```yaml
    - name: mtls-enforcement
      version: v1
      params:
        requireValidPeerCert: false
```

An operation-level attachment (`spec.operations[].policies`) works too, for an API where only some resources demand mTLS.

## Rejection response

A rejection is a 401 with the Open Banking error shape, and an `errorCode` alongside it:

```json
{
  "errorCode": "MTE-201",
  "code": "Unauthorized",
  "title": "MTLS Enforcement Error",
  "description": "Certificate not found in the request"
}
```

`code` and `title` keep the values the Open Banking error shape expects, so a client that already parses them is unaffected; `errorCode` is additional.

## Error codes

`1xx` is header mode, `2xx` connection mode, `9xx` configuration. A shipped code is never reused or renumbered — retired codes leave their numbers unused.

| Error code | Meaning and what to do |
|---|---|
| `MTE-101` | Header mode: the configured header was absent or blank. Check that the TLS-terminating proxy in front of the gateway is setting it, and that `transportCertHeaderName` matches the name it uses. |
| `MTE-102` | Header mode: the header was present but did not parse as X.509. Usually `isClientCertificateEncoded` does not match what the proxy actually sends. |
| `MTE-201` | Connection mode: no client certificate was presented. If every request fails this way, the gateway's TLS listener is not asking for a client certificate — use header mode. |
| `MTE-202` | Connection mode: a certificate was presented but the gateway reported no positive verification verdict. A missing verdict counts as a failure; set `requireValidPeerCert: false` to accept mere presence. |
| `MTE-901` | The attachment became unusable at request time. Check the gateway log. |

Each rejection is also declared to the gateway as a fault, so it reaches analytics and the API's `faultPolicies`. The `MTE-<n>` code travels in the fault description:

| Error code | Fault code | Fault type |
|---|---|---|
| `MTE-101`, `MTE-201` | `900902` (missing credentials) | `authentication` |
| `MTE-102`, `MTE-202` | `900901` (invalid credentials) | `authentication` |
| `MTE-901` | `960000` (mediation failed) | `mediation` |

## Notes

**Connection mode checks the verdict, not just presence.** It is not enough that a certificate arrived. The gateway's TLS listener does **not** close a connection whose client certificate failed verification — it reports the verdict and leaves the decision to a policy, so a certificate can be present *and* invalid. `requireValidPeerCert` (default `true`) requires a positive verdict, and treats a missing verdict as a failure rather than as "not checked, therefore fine".

**Connection mode never falls back to a header.** The TLS facts are read from the connection only, because a header is something a caller could forge. A deployment that terminates TLS at a proxy must say so with `transportCertAsHeaderEnabled: true`.

**URL decoding in header mode is conditional, on purpose.** With `isClientCertificateEncoded: true` the value is decoded only when it actually contains a percent-escape. Decoding unconditionally would corrupt certificates: URL decoding turns `+` into a space, and base64 uses `+` as a digit, so a base64 value that was never URL-encoded loses a byte wherever a `+` appeared and is then rejected as unparseable though nothing was wrong with it. A correctly URL-encoded value spells `+` as `%2B`, so it still contains `%` and is still decoded.

**Bad configuration is refused at deployment.** A header-mode attachment with no `transportCertHeaderName` is rejected when the policy is attached, so the mistake surfaces then rather than on a live request.

**The policy reads headers only.** It requests no body phase, so it never forces the policy chain to buffer a request.
