# Toy: what the instrumentation logs, and where

[`main.go`](main.go) is about 40 lines. A client GETs `/search` from a frontend, and the frontend's handler GETs
`/backend` with a context derived from its request's context (like the Go blog's
[context example](https://go.dev/blog/context)). Each `// [n]` in it marks a line that triggers event `n` below.

## `context_id` overview

See the `go-inlibrary.patch`.

- `conn.readRequest` (server.go): each request a server reads gets a fresh ID in its context (`conftamerStampServer`).
- `Client.do` (client.go): a request gets a fresh ID only if its context has none (`conftamerStampID`).

So `search`'s request to `/backend` keeps the ID of the `/search` request it was handling, through
`context.WithTimeout`. The client's request in `main` starts from `context.Background()` and gets its own ID.

## Events

| # | `kind` | toy line | logged by (patched `net/http`) | `message` keys | `context_id` |
|---|---|---|---|---|---|
| 1 | Request sent | [20](main.go#L20) | `Transport.roundTrip` (transport.go) | `req.Method` `req.URL.Host` `req.URL.Path` `req.URL.RawQuery` | 1 |
| 2 | Request received | [27](main.go#L27) | `serverHandler.ServeHTTP` (server.go) | `req.Method` `req.URL.Path` `req.URL.RawQuery` | 2 |
| 3 | Request routed | [27](main.go#L27) | `ServeMux.ServeHTTP` (server.go) | `pattern` `req.Method` `req.URL.Path` | 2 |
| 4 | Request sent | [31](main.go#L31) | `Transport.roundTrip` | as 1 | 2 |
| 5 | Request received | [40](main.go#L40) | `serverHandler.ServeHTTP` | as 2 | 3 |
| 6 | Response sent | [41](main.go#L41) | `response.WriteHeader` (server.go) | `code` `req.Method` `req.URL.Path` | 3 |
| 7 | Response received | [31](main.go#L31) | `persistConn.readLoop` (transport.go), then again in `Client.do` (client.go)* | `resp.StatusCode` `req.Method` `req.URL.Path` | 2 |
| 8 | Response sent | [37](main.go#L37) | `response.WriteHeader` | as 6 | 2 |
| 9 | Response received | [20](main.go#L20) | as 7* | as 7 | 1 |

\* Two events each; the analysis scripts keep the `Client.do` one.
