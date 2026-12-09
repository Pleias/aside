# Agent instructions

## Fork scope

This fork adds a fetch API to Rota, a Go proxy server with a Next.js dashboard and TimescaleDB. The first route is `/api/v0/fetch`. Keep its forwarding and classification logic separate from the handler so later endpoints can use it. Leave the existing `/api/v1` routes and proxy listener unchanged.

Repository references, relative to the root:

```text
README.md                             Upstream application and local setup
docs/scraping/METHOD.md               Collection method and failure labels
core/internal/api/server.go           Go API routes
core/internal/proxy/pool_selector.go  Pool selection
core/internal/proxy/pool_chain.go     Existing retry loop
core/internal/proxy/transport.go      Existing proxy transport
```

## Fetch contract (planned)

```http
METHOD /api/v0/fetch?z=<percent-encoded absolute target URL>
```

The proposed v0 defaults are `GET`, `HEAD`, and `POST`, one configured pool, and `Accept` for an explicit content type. Confirm the methods, pool selection, and expected-format signal before implementation.

1. Authenticate the caller with a fetch-specific credential. Never send that credential to the target.
2. Require exactly one `z` value. Allow only approved HTTP or HTTPS destinations. Enforce address restrictions at the proxy exit, including on redirects. Never forward credentials across origins.
3. Select a proxy from the pool. Return `503` if none is available. Never connect directly as a fallback.
4. Forward the method, target path and query, original body bytes, and end-to-end header values, including repeated values. Set `Host` from `z`. Strip connection-specific headers, incoming forwarding headers, and service credentials. Do not promise wire-level header order or casing.
5. Check the response before sending it to the caller. Bound the bytes held for verification. For an expected PDF, check the `%PDF-` header and `%%EOF` trailer. Without an expected format, a complete transfer does not prove document identity. Do not require a body for `HEAD`.
6. Return the upstream status, safe response headers, and original body on success. Preserve terminal upstream error statuses. For invalid content with status `200`, return `502` with a failure class. Do not serve active upstream HTML or set upstream cookies on the dashboard origin.

Reuse pool selection, not `PoolChain.SendWithRetry`. That loop accepts the first HTTP response and clones requests without copying their bodies. Use a transport that verifies TLS certificates. The existing transport disables verification.

## First failure and retry policy

Make the first request without a workaround. Classify the observed failure before choosing the next action. Keep document failures separate from proxy health. A `403` alone does not establish a geographic restriction.

| Evidence | Next action |
| --- | --- |
| Cannot connect to the selected proxy | Try another healthy proxy from the pool. |
| Interrupted transfer or temporary upstream `503` | Back off and retry through the same proxy. |
| Upstream `429` | Apply a shared cooldown for the target. Honor `Retry-After`. Return `429` if the wait exceeds the deadline. |
| Login, CAPTCHA, access challenge, or access denial | Report the observed class and stop. Do not change proxies to bypass the restriction. |
| Missing document or complete but wrong content | Report the document failure and stop. |

Retry only `GET` and `HEAD`. Send `POST` once, even if its response gets lost. Use at most three total attempts and one deadline per call. Stop on success, a terminal outcome, cancellation, or budget exhaustion. Log the request ID, proxy ID, attempt, class, action, and duration. Do not log bodies, credentials, or target query strings.

## End-to-end tests

Use this CSV directly as the test case source:

```text
docs/scraping/scraping_targets.csv
```

Read it with a CSV parser. Select columns by header. Use `Name` to identify each case. `Host / URL` can contain notes or no URL. Use **`Scrape Status`** for the expected difficulty and first-failure action, not `Validation Status` or `Training Priority`. The label is a test expectation, not input to the production classifier.

| `Scrape Status` | Local case and expected action |
| --- | --- |
| `easily scrapeable` | Return valid content on the first attempt. Also use a case with a failed proxy connection to verify recovery. |
| `bot-wall` | Return a challenge page instead of the expected document. Expect a `bot-wall` verdict and no retry. Include a challenge with status `200`. |
| `login` | Require authentication. Expect a `login` verdict and no retry. |
| `captcha` | Return an interactive CAPTCHA page. Expect a `captcha` verdict and no retry. |
| `unverified` | Do not assume a failure class. Check that the action matches the actual local response. |
| `not applicable` | Skip the case and report the reason. |

Fail test setup on an unknown label. Run the Go API, TimescaleDB, two proxies, and a controlled target as real local services. Map CSV cases to that target. Do not contact the listed sites during the suite.

Check what the target actually received: method, query, repeated headers, body bytes, and request count. Check the first failure class, the next action, and the final response. Include a lost `POST` response, shared `429` backoff, and retry exhaustion. Verify that neither the target nor the logs receive the fetch credential.
