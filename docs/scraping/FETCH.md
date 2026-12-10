# Fetch API v0

`GET|HEAD|POST /api/v0/fetch?z=<percent-encoded absolute URL>`

## Enable fetch

1. Set `FETCH_POOL_ID` to the ID of an enabled pool of trusted proxies.
2. Set `FETCH_ALLOWED_ORIGINS=*` to permit all public HTTP and HTTPS sites.
3. Restart the core service with the new environment.
4. Sign in to the dashboard as an admin over HTTPS.
5. Open **API Keys** and select **Create key**.
6. Enter a name that identifies the integration.
7. Copy the key to your secret manager before you close the dialog.

One deployment represents one organization. Keys belong to that organization, not to proxy users. A key grants access to fetch only. The core stores the key hash, not the secret. The dashboard cannot show a lost key again.

To restrict fetch to specific sites, set `FETCH_ALLOWED_ORIGINS` to exact origins instead of `*`. For example, use `https://docs.example.org,https://files.example.org:8443`. The rule applies to the target in `z` and to every redirect. Both modes block private, loopback, and link-local addresses. A hostname must resolve only to permitted addresses.

Use `*` alone. An empty or invalid origin policy disables fetch. A caller cannot change the policy or select another pool. Fetch also stays disabled without a positive pool ID. An empty pool returns `503`.

Use HTTP CONNECT, HTTPS CONNECT, or SOCKS5 proxies. The core checks target addresses and gives the proxy a numeric destination. The proxy must honor this address. An HTTP proxy must support CONNECT to the target port, even for an HTTP target. The core checks TLS certificates against system roots. It never connects directly to a target.

## Request a document

| Header | Who receives it |
| --- | --- |
| `Z-Authorization: Bearer <organization-key>` | Rota only. Send exactly one value. |
| `Authorization: <target-credential>` | The approved HTTPS target only. Optional. |
| `X-API-Key: <target-key>` | The approved HTTPS target only. Optional. |

Use HTTPS between the client and Rota outside local tests. The organization key is a bearer credential. Anyone who has it can use fetch until an admin revokes it.

This example reads the organization key and an optional target token from your shell variables. It keeps both secrets out of the `curl` arguments.

```sh
{
  printf 'Z-Authorization: Bearer %s\n' "${ROTA_FETCH_KEY:?}"
  if [ -n "${TARGET_TOKEN:-}" ]; then printf 'Authorization: Bearer %s\n' "$TARGET_TOKEN"; fi
} | curl --fail --show-error --header @- --header 'Accept: application/pdf' --get \
  --data-urlencode 'z=https://documents.example.org/report.pdf' \
  --output report.pdf 'https://rota.example.org/api/v0/fetch'
```

Send exactly one `z` parameter. The target gets the method, path, query, body bytes, and end-to-end header values. The core removes `Z-Authorization`, cookies, forwarding headers, and connection-specific fields. Header order and casing can change. Do not put Rota keys in target URLs, bodies, or headers.

`GET` and `HEAD` can follow redirects to approved public destinations. Each redirect uses one attempt. A redirect to a different origin drops all caller headers, including target credentials. A redirect within the same HTTPS origin keeps target credentials. The core rejects cross-origin redirects with a request body. It rejects HTTPS-to-HTTP redirects. For an approved `POST` redirect, it returns the status without a `Location` header.

## Rotate or revoke keys

1. In **API Keys**, create a replacement key for the integration.
2. Switch the integration to the replacement key.
3. Confirm that fetch works with the replacement key.
4. Select **Revoke key** for the old key and confirm.

The next request with the revoked key returns `401`. Revocation does not cancel requests that already passed authentication. Other keys stay active.

For key management, send the dashboard admin JWT in `Authorization: Bearer <admin-jwt>`. An organization key cannot manage keys.

| Method and route | Result |
| --- | --- |
| `POST /api/v1/api-keys` with `{"name":"example integration"}` | `201` with `key` metadata and the one-time `secret`. |
| `GET /api/v1/api-keys` | `200` with a `keys` list. Each record contains `id`, `name`, `created_at`, and `revoked_at`. |
| `DELETE /api/v1/api-keys/{id}` | `204` for an existing key. The record stays in the list with its revocation time. |

### Upgrade from the shared token

The new core does not read `FETCH_TOKEN`. There is no fallback to `Authorization` for fetch authentication. Never send both the old shared token and a new organization key. The old core can forward `Z-Authorization` to the target.

1. Deploy the new Caddy log filters before you send new keys.
2. Deploy the new core and dashboard. Old fetch clients will receive `401` on the new core.
3. Create an organization key for each integration.
4. Remove the old `Authorization` header from the integrations.
5. Send the organization key in `Z-Authorization` only to an updated core.
6. Remove `FETCH_TOKEN` from your deployment secrets after the switch.

## Read the result

`X-Fetch-Class` gives the result. `X-Request-ID` identifies the attempt logs. A local error also has a JSON `class` field, except on `HEAD`.

| Class | Meaning |
| --- | --- |
| `verified` | The decoded document starts with `%PDF-` and ends with `%%EOF`, apart from trailing PDF whitespace. This is not a full PDF validation. |
| `content-type-match` | The upstream media type matches the single explicit `Accept` type. This does not prove document identity. |
| `complete` | The transfer completed without a specific format check, or HTTP did not require a body. |
| `unauthorized` | `401`. The organization key is missing, malformed, unknown, or revoked. |
| `auth-unavailable` | `503`. The core could not check the key. It did not contact a proxy or target. |
| `insecure-target-credentials` | `400`. The request specified an HTTP target and included `Authorization` or `X-API-Key`. |
| `invalid-target-credentials` | `400`. A target credential used the `rota_fetch_` prefix or contained a dashboard JWT signed by this deployment. |

Use one explicit `Accept` media type to request a format check. A missing value, a wildcard, or a list of alternatives does not specify one format. The core accepts identity and gzip encoding for body checks. On success, it sends the original body bytes, not the decoded copy.

The limit is 8 MiB per request body and 16 MiB each for the encoded and decoded response. The core checks the response before it sends body bytes. It returns content as a download, changes active or unknown media types to `application/octet-stream`, and removes upstream cookies.

## Attempts and failures

One 30-second deadline covers authentication, the request body, proxy selection, waits, and upstream work. The core makes at most three total attempts for `GET` or `HEAD`. It sends `POST` at most once, even after a lost response.

| First failure | Action |
| --- | --- |
| Cannot connect to the proxy | Try a different proxy from the same pool. |
| Interrupted transfer or temporary upstream `503` | Wait before a retry through the same proxy. |
| Upstream `429` | Apply an origin cooldown to all callers of this core process. Honor `Retry-After`. Return `429` if the wait cannot fit the deadline. |
| Login, CAPTCHA, access challenge, or access denial | Stop. Do not switch proxies or attempt to pass the restriction. |
| Missing document or complete but wrong content | Stop. Do not change proxy health. |

Upstream error statuses stay intact. A challenge or invalid document with upstream status `200` returns `502` instead of the upstream body.

## Run the end-to-end suite

Use a disposable local TimescaleDB cluster. The test role must be able to create databases and install TimescaleDB. The suite creates and drops its own database. It starts the Go API, two proxy listeners, and controlled targets on loopback. It does not use public proxies or request the sites in the CSV.

1. Start a test database, or use an existing disposable cluster.

   ```sh
   export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
   docker run --detach --rm --name rota-fetch-test-db \
     -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD -e TIMESCALEDB_TELEMETRY=off \
     timescale/timescaledb:2.22.1-pg17
   ```

2. Check that the database accepts TCP connections.

   ```sh
   docker exec rota-fetch-test-db pg_isready -h 127.0.0.1 -U postgres
   ```

3. Run the suite with an explicit loopback connection URL.

   ```sh
   cd core
   FETCH_E2E_DSN="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/postgres?sslmode=disable" \
     go test -tags=e2e -count=1 -v ./e2e/fetch
   ```

4. To run through Caddy, set `FETCH_E2E_CADDY` to the path of a local Caddy binary.

   ```sh
   FETCH_E2E_CADDY="$(command -v caddy)" \
   FETCH_E2E_DSN="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/postgres?sslmode=disable" \
     go test -race -tags=e2e -count=1 -v ./e2e/fetch
   ```

5. To include the browser test, build the dashboard for the same origin. Start in the `core` directory from step 3.

   ```sh
   (cd ../dashboard && pnpm install --frozen-lockfile && pnpm build)
   ```

6. Run the full suite with Caddy, a local Chromium executable, and its compatible `playwright-core` module.

   ```sh
   FETCH_E2E_DASHBOARD=1 \
   FETCH_E2E_CHROMIUM=/absolute/path/to/chromium \
   FETCH_E2E_PLAYWRIGHT=/absolute/path/to/node_modules/playwright-core \
   FETCH_E2E_CADDY="$(command -v caddy)" \
   FETCH_E2E_DSN="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/postgres?sslmode=disable" \
     go test -race -tags=e2e -count=1 -v ./e2e/fetch
   ```

   The test starts the built dashboard and a new browser profile. It creates two keys through the sidebar and uses both to fetch a document. It revokes one and checks that only the other still works. It also checks browser storage, logs, and requests at the target for key leaks.

7. If you started the test container, stop it.

   ```sh
   docker stop rota-fetch-test-db
   unset POSTGRES_PASSWORD
   ```
