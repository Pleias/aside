# Fetch API v0

`GET|HEAD|POST /api/v0/fetch?z=<percent-encoded absolute URL>`

## Enable the endpoint

1. Set `FETCH_TOKEN` to a random secret that no other service uses.
2. Set `FETCH_POOL_ID` to the ID of one enabled pool of trusted proxies.
3. Set `FETCH_ALLOWED_ORIGINS` to a comma-separated list of exact HTTP or HTTPS origins, including nonstandard ports.
4. Restart the core service.

The endpoint stays disabled without these settings. A caller cannot select a pool or add an origin. An empty pool returns `503`.

Use HTTP CONNECT, HTTPS CONNECT, or SOCKS5 proxies. The core checks the target addresses and gives the proxy a numeric destination. The proxy must honor this address. An HTTP proxy must support CONNECT to the target port, even for an HTTP target. The core checks TLS certificates against system roots. It does not connect directly to a target.

## Request a document

```sh
printf 'Authorization: Bearer %s\n' "$FETCH_TOKEN" | curl --fail --show-error \
  --header @- --header 'Accept: application/pdf' --get \
  --data-urlencode 'z=https://documents.example.org/report.pdf' \
  --output report.pdf 'https://rota.example.org/api/v0/fetch'
```

Send exactly one `z` parameter. The target gets the method, path, query, body bytes, and end-to-end header values. The core removes the fetch credential, cookies, forwarding headers, and connection-specific fields. Header order and casing can change.

`GET` and `HEAD` can follow redirects to approved public destinations. Each redirect uses one attempt. A change of origin drops caller headers. The core rejects a cross-origin redirect with a request body. It does not follow HTTPS-to-HTTP redirects. For an approved `POST` redirect, it returns the status without a `Location` header.

## Read the result

`X-Fetch-Class` gives the result. `X-Request-ID` identifies the attempt logs. A local error also has a JSON `class` field, except on `HEAD`.

| Class | Meaning |
| --- | --- |
| `verified` | The decoded document starts with `%PDF-` and ends with `%%EOF`, apart from trailing PDF whitespace. This is not a full PDF validation. |
| `content-type-match` | The upstream media type matches the single explicit `Accept` type. This does not prove document identity. |
| `complete` | The transfer completed without a specific format check, or HTTP did not require a body. |

Use one explicit `Accept` media type to request a format check. A missing value, a wildcard, or a list of alternatives does not specify one format. The core accepts identity and gzip encoding for body checks. On success, it sends the original body bytes, not the decoded copy.

The limit is 8 MiB per request body and 16 MiB each for the encoded and decoded response. The core checks the response before it sends body bytes. It returns content as a download, changes active or unknown media types to `application/octet-stream`, and removes upstream cookies.

## Attempts and failures

One 30-second deadline covers the request body, proxy selection, waits, and upstream work. The core makes at most three total attempts for `GET` or `HEAD`. It sends `POST` at most once, even after a lost response.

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

4. If you started the test container, stop it.
4. To run the full suite through Caddy, set `FETCH_E2E_CADDY` to the path of a local Caddy binary.

   ```sh
   FETCH_E2E_CADDY="$(command -v caddy)" \
   FETCH_E2E_DSN="postgres://postgres:${POSTGRES_PASSWORD}@127.0.0.1:55432/postgres?sslmode=disable" \
     go test -race -tags=e2e -count=1 -v ./e2e/fetch
   ```

5. If you started the test container, stop it.

   ```sh
   docker stop rota-fetch-test-db
   unset POSTGRES_PASSWORD
   ```
