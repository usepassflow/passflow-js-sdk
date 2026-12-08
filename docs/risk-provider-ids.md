# Browser risk provider ids

An app can turn on browser risk providers on the server: Fingerprint, Stytch and Castle. Their public values
come in `GET /app/settings`, only when a provider is on:

```json
"attack_protection": {
  "fingerprint": { "public_key": "pk_...", "region": "eu" },
  "stytch": { "public_token": "public-token-live-..." },
  "castle": { "publishable_key": "pk_..." },
  "challenge": true
}
```

`challenge: true` comes when the app's attack protection may ask for a challenge; it makes federated
starts go out as a POST ([anti-bot.md](anti-bot.md#federated-sign-in)). The risk-id code ignores it:
a block with only `challenge` sends no provider id header and logs no warning.

The server judges a sign-in with the id each provider's browser agent gives. The SDK sends it on two
requests, and only these:

| Method | Request | `operation` |
|---|---|---|
| `signIn` | `POST /auth/login` | `'sign-in'` |
| `signUp` | `POST /auth/register` | `'sign-up'` |

| Provider | Header | Id |
|---|---|---|
| Fingerprint | `X-Passflow-Fingerprint-Event` (`FINGERPRINT_EVENT_HEADER_KEY`) | the agent's `event_id` |
| Stytch | `X-Passflow-Stytch-Telemetry` (`STYTCH_TELEMETRY_HEADER_KEY`) | the telemetry id |
| Castle | `X-Passflow-Castle-Token` (`CASTLE_REQUEST_TOKEN_HEADER_KEY`) | the request token from `createRequestToken()`; the server accepts at most 8 KiB |

## Giving the SDK the ids

The SDK loads no vendor script. Load the provider's agent in your app and give the SDK a function
that returns the id:

```typescript
passflow.setRiskIdProvider(async (context) => {
  switch (context.provider) {
    case 'fingerprint':
      // context.publicKey, context.region
      return (await fingerprintAgent.get()).event_id;
    case 'stytch':
      // context.publicToken
      return stytch.getTelemetryId({ publicToken: context.publicToken });
    case 'castle':
      // context.publishableKey
      return castle.createRequestToken();
  }
});
```

The SDK calls it before each `signIn` and `signUp` request, once for each provider that is on, with
that provider's public values and the `operation`. The providers are asked at the same time, and
at the same time as the anti-bot value. A resend (after a [forced challenge](anti-bot.md#forced-challenge))
calls it again, so each request carries a fresh id. This matters most for Castle: a request token is
single use, so never cache it and hand the same one out twice.

The request waits for the function. Resolve quickly; wrap the vendor call in your own timeout if it
can hang. `setRiskIdProvider(undefined)` removes the function.

## When there is no id

The sign-in always goes on. The header for a provider is left out, and a warning is logged, when:

- no function is set while a provider is on;
- the function rejects, or resolves `''` for that provider. The other providers' headers are still sent.

The server then treats the missing id as the app's policy says. No header is sent at all when the
settings have no `attack_protection`, carry no provider, or cannot be read; the function is not
called then.

## Refused sign-ins

When attack protection refuses a sign-in, the call rejects with a plain `PassflowError` whose `id` is
`error.api.sign_in.refused` (`SIGN_IN_REFUSED_ERROR_ID`) and whose message comes from the server. It
is not resent and the session does not change.
