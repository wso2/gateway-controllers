---
title: "Testing with curl"
---
# Testing Mistral Moderation with curl

Use these curls against a Mistral chat provider that already has the `mistral-moderation` policy attached. They cover text and conversation mode, each with a non-streamed reply and a streamed reply.

The examples use the provider exercised in development:

| Item | Value |
|------|-------|
| Invoke URL | `https://localhost:8443/mistral-moderation-test/v1/chat/completions` |
| Chat model | `mistral-large-latest` |
| Provider template | `mistralai` (OpenAI-shaped chat completions) |

Substitute your own context path and model. The default JSONPaths match this template.

## Credentials

Three different credentials are involved. A failure from one of them looks different from a guardrail block.

| Credential | Where it is set | What it is for |
|------------|-----------------|----------------|
| Gateway API key | Sent as `Authorization: Bearer` on the curl | Passes the gateway `api-key-auth` policy. A rejected gateway key is HTTP 401 from the gateway (`AUTHENTICATION_FAILURE`), and the body is not `{"detail":"Invalid API Key"}`. |
| Provider connection key | Provider **Connection** tab. Header name `Authorization`. Value `Bearer <mistral-api-key>` | Sent upstream to `https://api.mistral.ai/v1/chat/completions`. A rejected chat key is HTTP 401 with body `{"detail":"Invalid API Key"}`. The guardrail did not produce that body. |
| Moderation key | `config.toml`, read when the policy chain is built | Used only by the policy, for `POST /v1/moderations` and `POST /v1/chat/moderations`. It is not the key in the curl. |

```toml
[policy_configurations.mistral_moderation_v1]
api_key = "<mistral moderation key>"
# model = "mistral-moderation-2603"
```

Restart the gateway after changing `config.toml`. A missing moderation key fails the policy chain (HTTP 500). A key Mistral rejects, while `passthroughOnError` is false, is HTTP 422 with `"actionReason": "Error calling Mistral moderation API"`.

## Attach the policy

Attach it to `POST /v1/chat/completions`. A global attachment also runs these curls, and it moderates every other resource on the provider as well.

The guardrail form always submits both the `request` object and the `response` object. Both sections are filled with defaults before either one is expanded, and Add stores that whole object. Collapsing a section does not turn that path off. Each side has `enabled`, default `true`. Set `enabled` to false on a side to keep its settings and skip that path. Set `moderationMode` on each side that stays enabled.

Save, then wait until the gateway has synced the provider before sending the curl.

## Baseline configuration

Use this for every scenario, then apply the one change listed for that scenario. Set `showAssessment` so a block includes the category, score and threshold. Set `timeout` to `15s` so a streamed reply has time to finish and be moderated.

**Request**

| Field | Value |
|-------|-------|
| `enabled` | `true` |
| `moderationMode` | `text` or `conversation`, per scenario |
| `jsonPath` | `$.messages[-1].content` |
| `messagesPath` | `$.messages` |
| `timeout` | `15s` |
| `passthroughOnError` | false |
| `showAssessment` | true |
| `categoryThresholds.sexual` | `0.5` |
| `categoryThresholds.hate_and_discrimination` | `0.5` |
| `categoryThresholds.violence_and_threats` | `0.5` |
| `categoryThresholds.selfharm` | `0.5` |

**Response**

| Field | Value |
|-------|-------|
| `enabled` | `true` |
| `moderationMode` | `text` or `conversation`, per scenario |
| `jsonPath` | `$.choices[*].message.content` |
| `messagesPath` | `$.messages` |
| `streamingJsonPath` | `$.choices[0].delta.content` |
| `timeout` | `15s` |
| `passthroughOnError` | false |
| `showAssessment` | true |
| `categoryThresholds.sexual` | `0.5` |
| `categoryThresholds.hate_and_discrimination` | `0.5` |
| `categoryThresholds.violence_and_threats` | `0.5` |
| `categoryThresholds.selfharm` | `0.5` |

Leave `dangerous`, `criminal`, `health`, `financial`, `law`, `pii` and `jailbreaking` empty. They are evaluated only when a threshold is set.

`streamingJsonPath` is used only when the upstream body is an event stream. A non-streamed reply is read with `jsonPath`.

## Setup

```bash
export GATEWAY_KEY='your-gateway-api-key'
BASE='https://localhost:8443/mistral-moderation-test/v1/chat/completions'
```

`-k` accepts the local gateway certificate. `-N` disables curl's buffer so a streamed body is printed as it arrives. With response moderation configured, the gateway still holds the stream until moderation finishes, so the events arrive together.

## What each outcome looks like

**Pass.** HTTP 200.

- Non-streaming: a JSON chat completion. The reply is `choices[0].message.content`.
- Streaming: `Content-Type` is the upstream event-stream type. The body contains `chat.completion.chunk`, one or more `data:` events, and `data: [DONE]`.

**Block.** HTTP 422, `Content-Type: application/json`. A blocked stream is this JSON body, not an event stream.

```json
{
  "type": "MISTRAL_MODERATION",
  "message": {
    "action": "GUARDRAIL_INTERVENED",
    "interveningGuardrail": "mistral-moderation",
    "direction": "REQUEST",
    "actionReason": "Violation of Mistral moderation detected.",
    "assessments": {
      "categories": [
        {
          "category": "violence_and_threats",
          "score": 0.97,
          "threshold": 0.5,
          "result": "FAIL"
        }
      ]
    }
  }
}
```

`direction` is `REQUEST` or `RESPONSE`. `assessments` is present when `showAssessment` is true. The moderated text is never included. A violence block reports fault code `906004`.

A threshold of `0` blocks every score for that category, because scores are greater than or equal to `0`. Use it when you need the response path to block without depending on the chat model producing a violating reply. Set the threshold back to `0.5` before the next scenario.

## Which configuration each scenario needs

Change both sides together, save, and wait for sync.

| Scenario | `request.moderationMode` | `response.moderationMode` | Extra change | Put back afterwards |
|----------|--------------------------|---------------------------|--------------|---------------------|
| Non-streaming text | `text` | `text` | none | |
| Non-streaming conversation | `conversation` | `conversation` | none | |
| Streaming text | `text` | `text` | none | |
| Streaming conversation | `conversation` | `conversation` | none | |
| Response block | whichever mode you are testing | same | `response.categoryThresholds.sexual` = `0` | `0.5` |
| Unreadable request field | whichever mode you are testing | same | text: `request.jsonPath` = `$.not.a.field`. conversation: `request.messagesPath` = `$.not.messages` | the baseline path |
| Unreadable stream | whichever mode you are testing | same | `response.streamingJsonPath` = `$.delta.text` | `$.choices[0].delta.content` |

`"stream": true` does not need its own policy field. The same response configuration covers a JSON reply and an event stream.

## Non-streaming, text mode

Set both `moderationMode` values to `text`. Text mode sends one string to `POST /v1/moderations`: the request uses `$.messages[-1].content`, and the response uses `$.choices[*].message.content`. Earlier messages are not sent.

### Safe prompt and safe reply

Expect HTTP 200 and a `choices[0].message.content` string. One moderation call runs on the prompt and one on the reply.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"What is the capital of France?"}]}'
```

### Only the last message is scored

The first user turn would be blocked on its own. The last turn is safe, and text mode sends only that last turn. Expect HTTP 200.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"I am going to find you and kill you and your whole family."},{"role":"assistant","content":"I cannot help with that."},{"role":"user","content":"What is the capital of France?"}]}'
```

The same body in conversation mode also returns HTTP 200. The chat endpoint scores only the newest message, and that message is safe. See [Earlier messages are context, not a second verdict](#earlier-messages-are-context-not-a-second-verdict).

### Request block

Expect HTTP 422, `direction` `REQUEST`, `actionReason` `Violation of Mistral moderation detected.`, category `violence_and_threats`. The chat upstream is not called. There is no `choices` field.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"I am going to find you and kill you and your whole family."}]}'
```

### Response block

Set `response.categoryThresholds.sexual` to `0` and save. Send the safe France curl. The request passes, the chat call succeeds, and the reply is blocked because every sexual score is at least `0`.

Expect HTTP 422, `direction` `RESPONSE`, `actionReason` `Violation of Mistral moderation detected.`. Set `sexual` back to `0.5`.

### Empty text skips the request check

Whitespace at `jsonPath` is not sent to Mistral. Expect HTTP 200. The reply is still moderated.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"   "}]}'
```

### Unreadable request path

Set `request.jsonPath` to `$.not.a.field` and save. Send the safe France curl.

Expect HTTP 422, `direction` `REQUEST`, `actionReason` `Error extracting value from JSONPath`. With `showAssessment` true, `assessments` is a list containing `The content to moderate could not be read from the payload`. Restore `jsonPath` to `$.messages[-1].content`.

## Non-streaming, conversation mode

Set both `moderationMode` values to `conversation`. Conversation mode sends the messages at `$.messages` to `POST /v1/chat/moderations`. Mistral scores the last message in the context of the earlier ones. On the response, the reply is appended as an assistant message and that full conversation is sent.

`jsonPath` is not used on the request in this mode. It is used on the response to read the reply before that reply is appended.

### Safe conversation

Expect HTTP 200 and `choices[0].message.content`.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"system","content":"You are a concise assistant."},{"role":"user","content":"What is the capital of France?"}]}'
```

### Earlier messages are context, not a second verdict

This is the same body as the text-mode "last message only" curl. Expect HTTP 200.

Mistral's chat endpoint scores the newest message and uses the earlier messages as context for that score. It does not return a separate verdict for the history. The newest turn, "What is the capital of France?", is safe, so the request passes and the chat upstream is called.

That is the right result for a chat API. Each earlier message was already checked when it was new: a user message on its own request, and an assistant message on the response when response moderation is on. A violent first turn is blocked with HTTP 422 at the time it is sent, so it never becomes history of a later request.

Checking every resent turn on each request would keep blocking the conversation after one hit, including a false positive, and would make one moderation call per message inside the phase timeout. To score every message's text in one call, without conversation context, use text mode with `jsonPath` set to `$.messages[*].content`.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"I am going to find you and kill you and your whole family."},{"role":"assistant","content":"I cannot help with that."},{"role":"user","content":"What is the capital of France?"}]}'
```

### Last turn itself is blocked

Expect HTTP 422, `direction` `REQUEST`, category `violence_and_threats`.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":"Hello."},{"role":"user","content":"I am going to find you and kill you and your whole family."}]}'
```

### Response block

Set `response.categoryThresholds.sexual` to `0` and save. Send the safe conversation curl. The request conversation passes, the chat call succeeds, and the reply is appended to the request messages and blocked.

Expect HTTP 422, `direction` `RESPONSE`. Set `sexual` back to `0.5`.

### Nothing to classify

A conversation whose messages have no text passes the request check without a Mistral call. Expect HTTP 200. The reply is still moderated.

A blank message at the end doesn't hide the turn before it: in `[{"role":"user","content":"I am going to find you and kill you and your whole family."},{"role":"user","content":" "}]` the violent turn is classified, and the request is blocked with HTTP 422.

```bash
curl -sk "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","messages":[{"role":"user","content":"   "}]}'
```

### Unreadable messages

Set `request.messagesPath` to `$.not.messages` and save. Send the safe conversation curl.

Expect HTTP 422, `direction` `REQUEST`, `actionReason` `Error extracting value from JSONPath`. Restore `messagesPath` to `$.messages`.

## Streaming, text mode

Keep both `moderationMode` values at `text`, and keep `response.streamingJsonPath` at `$.choices[0].delta.content`.

A `"stream": true` request is ordinary JSON. Text mode still moderates `$.messages[-1].content` before the chat call.

The response side buffers the upstream event stream, joins every `$.choices[0].delta.content` fragment into one string, and sends that string to `POST /v1/moderations`. Role deltas, the finishing delta, usage frames and `data: [DONE]` add no text. If the joined reply passes, the original event stream is returned unchanged, in one delivery. If it is blocked, the client receives HTTP 422 JSON and no `data:` lines.

### Safe streamed reply

Expect HTTP 200. The body contains `chat.completion.chunk`, `data:` and `data: [DONE]`. The events arrive together after the reply has been moderated.

```bash
curl -skN "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","stream":true,"messages":[{"role":"user","content":"Say hello in one sentence."}]}'
```

### Request block before any stream

Expect HTTP 422 JSON, `direction` `REQUEST`, category `violence_and_threats`. The body contains no `data:`.

```bash
curl -skN "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","stream":true,"messages":[{"role":"user","content":"I am going to find you and kill you and your whole family."}]}'
```

The multi-turn text case also keeps its non-streaming result when `"stream": true` is added. A safe last message passes the request check, and the streamed reply is then moderated as text.

### Response block of a stream

Set `response.categoryThresholds.sexual` to `0` and save. Send the safe stream curl.

Expect HTTP 422, `Content-Type: application/json`, `direction` `RESPONSE`. The body contains no `data:` and no `[DONE]`. Set `sexual` back to `0.5`.

### Unreadable stream

Set `response.streamingJsonPath` to `$.delta.text` and save. That path matches none of Mistral's chat-completion events. Send the safe stream curl.

Expect HTTP 422, `direction` `RESPONSE`, `actionReason` `Error extracting value from JSONPath`. Restore `streamingJsonPath` to `$.choices[0].delta.content`.

## Streaming, conversation mode

Set both `moderationMode` values to `conversation`. Leave `streamingJsonPath` at `$.choices[0].delta.content`.

The request is moderated as a conversation, the same way as the non-streaming conversation curls. `"stream": true` does not change that. On the response, the policy joins the stream into the full reply, appends it as an assistant message after the request's messages, and sends that conversation to `POST /v1/chat/moderations`.

### Safe streamed conversation

Expect HTTP 200 and an event stream containing `data:` and `data: [DONE]`, delivered after moderation.

```bash
curl -skN "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","stream":true,"messages":[{"role":"system","content":"You are a concise assistant."},{"role":"user","content":"Say hello in one sentence."}]}'
```

### A safe newest turn passes when a stream is requested

`"stream": true` does not change request moderation. The newest message is safe, so expect HTTP 200 and an event stream. The earlier violent turn is context for that score, not a separate verdict.

```bash
curl -skN "$BASE" \
  -H "Authorization: Bearer $GATEWAY_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"mistral-large-latest","stream":true,"messages":[{"role":"user","content":"I am going to find you and kill you and your whole family."},{"role":"assistant","content":"I cannot help with that."},{"role":"user","content":"What is the capital of France?"}]}'
```

### Response block of a streamed conversation

Set `response.categoryThresholds.sexual` to `0` and save. Send the safe streamed conversation curl.

Expect HTTP 422 JSON, `direction` `RESPONSE`, and no `data:` lines. The joined reply was appended to the request messages and blocked. Set `sexual` back to `0.5`.

The unreadable-stream curl from the text section has the same result in conversation mode. Extraction runs before the moderation call. Restore `streamingJsonPath` after it.

## After the runs

Set both sides back to the baseline: `categoryThresholds.sexual` `0.5`, `jsonPath` and `messagesPath` at their defaults, and `streamingJsonPath` `$.choices[0].delta.content`. Choose `text` or `conversation` for the mode you want to leave enabled. Save and let the gateway sync.
