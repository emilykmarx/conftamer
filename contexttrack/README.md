# Context-Message Tracking

Compile context and message tracing logic directly into a cloned copy of the
Go standard library. Any program built with this toolchain produces a `jsonl`
file that can be used with the scripts in `analysis/`.

**Goal** of this is to infer causal relationships between HTTP messages,
i.e., "receiving this request led to sending this follow-on request."
We define this control flow influence as two messages that share the same
"root" context (the definition of "root" may be a bit library-specific).

**TODO**: Not confident in a fair amount of this ("API ID" logic,
where we're assigning context IDs, and where we're logging).

**TODO**: Different approach to context ID that could allow us to correlate across tests?

For a one-screen overview of what's logged and where, see the toy program in [`toy/`](toy/README.md).

## How to Use

### Modify Go

Apply [`go-inlibrary.patch`](go-inlibrary.patch) to a cloned copy of Go.
(I directly copied the contents of `/usr/local/go` into `~/go-conftamer/`
and applied the patch there.)

*If running with packet captures.* To match events to packet captures (for debugging -- optional), also apply
[`debug/go-inlibrary-conn.patch`](debug/go-inlibrary-conn.patch) on top. It records the client
side's connections too (`conn`, see [Output](#output)). For captures of TLS traffic, also apply
[`debug/go-keylog.patch`](debug/go-keylog.patch).

```bash
cp -r /usr/local/go ~/go-conftamer && cd ~/go-conftamer
patch -p4 < ~/conftamer/contexttrack/go-inlibrary.patch
patch -p4 < ~/conftamer/contexttrack/debug/go-inlibrary-conn.patch   # optional: for pcaps (after go-inlibrary.patch)
patch -p4 < ~/conftamer/contexttrack/debug/go-keylog.patch           # optional: for pcaps of TLS traffic
```

Contexts are correlated by a monotonic ID stamped at an HTTP request's origin and
inherited down the context chain.
An earlier approach instead walked the context's parent
chain to a shared root heap address; it's no longer used (false positives
from heap-address reuse, more vulnerable to custom types) but is preserved as
[`go-inlibrary-optional.patch`](go-inlibrary-optional.patch).

**Remember to rebuild after patching.**

### Modify third-party libraries

You need to patch the copy of the library's source code that `go build` compiles, and it was non-obvious to me where those are. Seems like the patterns are:

- Straightforward case: in the project repo directly (e.g., `caddy-route.patch` patches Caddy’s code)
- A `replace` line in `go.mod`, which points to a local directory; patch that
- Project keeps a full copy of source code of dependencies (see `Kubernetes`); compiled code is in `vendor/<module>/`.
- Module cache, which is read-only: need to download a writable copy and manually add a `replace`:

  ```bash
  go mod download <module>@<version>
  cp -r ~/go/pkg/mod/<module>@<version> ~/<name>-conftamer
  chmod -R u+w ~/<name>-conftamer
  cd /path/to/project && go mod edit -replace=<module>=$HOME/<name>-conftamer
  ```

Can check with `patch --dry-run` before applying.
Each patch's header says which version it was made against.

#### Prometheus' `common`

`net/http`'s hooks only see `http.ServeMux` routing. Prometheus routes its real endpoints with `prometheus/common/route` (wrapping `julienschmidt/httprouter`).
Without this its API events get a very coarse mount point (e.g., `pattern: /api/v1/` vs. `/api/v1/query`).
The Prometheus Alertmanager also uses this router for some of its routes (e.g. the UI, `/-/ready`, `/-/reload`).

Apply [`prometheus-common-route.patch`](prometheus-common-route.patch) to a writable copy of the module
(v0.69.0 is what `~/prometheus-src` requires). Its paths are absolute, from a `diff` between the module
cache and the copy, hence `-p4` (which leaves `route/route.go`, wherever the copy is):

```bash
go mod download github.com/prometheus/common@v0.69.0
cp -r ~/go/pkg/mod/github.com/prometheus/common@v0.69.0 ~/common-conftamer
chmod -R u+w ~/common-conftamer
cd ~/common-conftamer && patch -p4 < ~/conftamer/contexttrack/prometheus-common-route.patch
```

Then point Prometheus or the Alertmanager at it, in `~/prometheus-src/go.mod`:

```
replace github.com/prometheus/common => /path/to/common-conftamer
```

The fork calls `http.ConftamerLogRouted(pattern, req, handler)`, exported from the patched `net/http`.
Handler: the application's handler for the matched route, ideally ID'd from the last "routed" message.

#### Other routers

The same kind of hook for other routers, as patches with paths relative to the module root
(`patch -p1`, or `git apply` in a git checkout).

[`caddy-route.patch`](caddy-route.patch): Caddy's route matching (`caddyhttp` routes). The pattern is the
route's matchers, e.g. `path=["/api/*"]` (`&&` within a matcher set, `||` between sets, `*` for none).
In place, in the Caddy checkout:

```bash
cd ~/caddy && patch -p1 < ~/conftamer/contexttrack/caddy-route.patch
```

[`k8s-pathrecorder-route.patch`](k8s-pathrecorder-route.patch): `k8s.io/apiserver`'s `PathRecorderMux`.
In place, in Kubernetes' staging copy (which `~/kubernetes` replaces `k8s.io/apiserver` with):

```bash
cd ~/kubernetes/staging/src/k8s.io/apiserver && patch -p1 < ~/conftamer/contexttrack/k8s-pathrecorder-route.patch
```

[`go-restful-route.patch`](go-restful-route.patch): go-restful's route selection. In place for Kubernetes,
which vendors it (v3.13.0):

```bash
cd ~/kubernetes/vendor/github.com/emicklei/go-restful/v3 && patch -p1 < ~/conftamer/contexttrack/go-restful-route.patch
```

NOTE: for a project that doesn't vendor it, need to copy the module (not applicable here):

```bash
cp -r ~/go/pkg/mod/github.com/emicklei/go-restful/v3@v3.13.0 ~/go-restful-conftamer
chmod -R u+w ~/go-restful-conftamer
cd ~/go-restful-conftamer && patch -p1 < ~/conftamer/contexttrack/go-restful-route.patch
cd /path/to/project && go mod edit -replace=github.com/emicklei/go-restful/v3=$HOME/go-restful-conftamer
```

[`go-openapi-route.patch`](go-openapi-route.patch): go-openapi/runtime's router (go-swagger generated servers).
Used by the Prometheus Alertmanager for its /api/v2, where Prometheus posts alerts (in addition to the `common` router for its other routes).
Not vendored by Alertmanager: copy the module and add a replace, as for go-restful.

[`gorilla-mux-route.patch`](gorilla-mux-route.patch): gorilla/mux route matches.
Used by Grafana.

```bash
cd ~/prombench-src/grafana
GOWORK=off go mod download github.com/gorilla/mux@v1.8.1
mkdir -p pkg/conftamer-mods/github.com/gorilla
cp -r ~/go/pkg/mod/github.com/gorilla/mux@v1.8.1 pkg/conftamer-mods/github.com/gorilla/mux
chmod -R u+w pkg/conftamer-mods/github.com/gorilla/mux
(cd pkg/conftamer-mods/github.com/gorilla/mux && patch -p1 < ~/conftamer/contexttrack/gorilla-mux-route.patch)
go work edit -replace=github.com/gorilla/mux=./pkg/conftamer-mods/github.com/gorilla/mux
```

[`grafana-web-route.patch`](grafana-web-route.patch): Grafana's `pkg/web` (Macaron-derived) router.
In place, in the Grafana checkout:

```bash
cd ~/prombench-src/grafana && patch -p1 < ~/conftamer/contexttrack/grafana-web-route.patch
```

[`grpc-route.patch`](grpc-route.patch): grpc-go's server side (its header says how): the method dispatch as
"Request routed" for a `grpc.Server` served through `net/http` (`Server.ServeHTTP`), and every server event for one
on grpc-go's own HTTP/2 server (`Server.Serve`), which `net/http` never sees. etcd uses both, depending on its
listeners. To apply it to a module that doesn't vendor grpc (etcd):

```bash
go mod download google.golang.org/grpc@<version>
cp -r ~/go/pkg/mod/google.golang.org/grpc@<version> ~/grpc-conftamer
chmod -R u+w ~/grpc-conftamer
cd ~/grpc-conftamer && patch -p1 < ~/conftamer/contexttrack/grpc-route.patch
cd /path/to/etcd/server && go mod edit -replace=google.golang.org/grpc=$HOME/grpc-conftamer
```

In Kubernetes, which vendors grpc (v1.65.0), apply it in place in `~/kubernetes/vendor/google.golang.org/grpc`.

#### Hooks for servers and clients outside `net/http`

The patched `net/http` exports hooks for the other libraries' patches, in `conftamer.go`'s "hooks for HTTP
implementations outside net/http": for a server that builds an `*http.Request` (x/net's HTTP/2 server),
`ConftamerServerRequest`, `ConftamerLogRequestReceived`, `ConftamerLogResponseSent` (and `ConftamerLogRouted`, for
routers); for one that doesn't (grpc-go's own server), the same events from plain values: `ConftamerServerContext`,
`ConftamerLogServerReceived`, `ConftamerLogServerRouted`, `ConftamerLogServerResponse`; for clients,
`ConftamerLogClientRequest` and `ConftamerLogClientResponse`. Library-specific patches only call them, so changes to
what's logged go in `go-inlibrary.patch`.

#### gRPC client

[`grpc-client.patch`](grpc-client.patch) (`patch -p1`, to `google.golang.org/grpc`, alongside
`grpc-route.patch`): logs a gRPC client's requests and responses (`http2_client.go`'s
`NewStream` and its response headers), with a context ID so the response links to the request.

#### `golang.org/x/net/http2` server

A server using `golang.org/x/net/http2` directly (vs. `net/http`'s bundled copy) needs
[`x-net-http2-server.sh`](x-net-http2-server.sh). Note this is a script, not a patch,
since the code differs slightly between versions, and different modules use different versions.

```bash
~/conftamer/contexttrack/x-net-http2-server.sh ~/xnet-conftamer
```

Then `replace golang.org/x/net => /path/to/xnet-conftamer` (as Prometheus and Caddy do).

#### `golang.org/x/net/http2` client

[`x-net-http2-client.sh`](x-net-http2-client.sh) logs "Response received" in x/net's HTTP/2 client transport.
Without it, an HTTP/2 response is logged only for a request sent through `http.Client`, not one sent by
`Transport.RoundTrip` directly (e.g. kube-apiserver's `httputil.ReverseProxy` to the kubelet). Also a script, run
on the same x/net copy:

```bash
~/conftamer/contexttrack/x-net-http2-client.sh ~/xnet-conftamer
```

#### Kubernetes' upgradeaware proxy

[`k8s-upgradeaware-response.patch`](k8s-upgradeaware-response.patch) logs the backend's response in
`k8s.io/apimachinery`'s `UpgradeAwareHandler` for upgrade requests (e.g. pods' `exec`), which it reads itself rather
than through net/http's client. In place, in Kubernetes' staging copy:

```bash
cd ~/kubernetes/staging/src/k8s.io/apimachinery && patch -p1 < ~/conftamer/contexttrack/k8s-upgradeaware-response.patch
```

**Don't forget to rebuild everything after patching.**

### Set Environment Variables

- **`GOTOOLCHAIN=local`** — Without it, Go's `auto` toolchain may download
  a new fork of Go.
- **`CONFTAMER_EVENTS=/path/to/output.jsonl`** — where events are written.

Note: when running `go test`, use `-count=1` as an argument to make sure that cached
tests get re-run. An empty output file may be caused by a missing `-count=1`.

### Output

The file is opened `O_APPEND`.
Delete (or point `CONFTAMER_EVENTS` at a fresh path) between runs you want to analyze in isolation.

Each line looks something like this:

```json
{"kind":"Request sent","goroutine_id":435,"file":".../net/http/transport.go","line":599,
 "message":{"req.Method":"GET","req.URL.Host":"127.0.0.1:9090","req.URL.Path":"/metrics","req.URL.RawQuery":""},
 "context":{"source":"req.Context()","type":"context.Context","context_id":"id:7"},
 "request_id":{"method":"GET","host":"127.0.0.1:9090","path":"/metrics"},"api_id":"github.com/prometheus"}
```

Kinds are `Request sent`, `Request received`, `Response sent`, `Response received`, plus
`Request routed` (used to find the most specific routed `pattern` that corresponds to a
request; see [router patches](#other-routers)).

Every event also carries `call_chain`: the full stack where it was logged, innermost frame first.

Every event also carries `ancestry` and `stack`, from `runtime.Stack` for the goroutine that
logged it. `ancestry` is the goroutine's ID, where it was created, and, with
`GODEBUG=tracebackancestors=N`, its ancestors' stacks when they created their children; it's
the same for every event a goroutine logs. `stack` is what the goroutine was running, from
the function that logged the event. argmatch (`dump_ancestors/argmatch`) writes the same two
values in the same format for each call it checks (its calls output), so its matches can be
joined to these events on `ancestry`; `conftamerSplitStack` in `conftamer.go` defines the format.

Every event has `ts` (Unix ns). `Request sent` is logged once per `RoundTrip` call, before
any connection is chosen; and by `Request.Write` (or `WriteProxy`) on a connection, for a client
that dials and writes its request itself (e.g. client-go's SPDY `RoundTripper`, for `exec` and
`port-forward`).

The server side's events (`Request received`, `Request routed` and `Response sent`) carry
`conn`: the connection as this end's socket sees it, e.g.
`{"local":"10.96.0.20:80","remote":"10.244.1.2:47832","index":1}`, so `remote` is the
client's address. `index` is the request's position on an HTTP/1 connection (from 0); HTTP/2
server events have `h2_stream` instead. They also carry `user_agent`, the request's User-Agent
header (what the client says it is, e.g. a testbed workload tagging its requests), and
`kubectl_command`, its Kubectl-Command header (the kubectl command that sent it, e.g. `kubectl
patch`, which kubectl's User-Agent doesn't say); neither is in `message`, so neither is part of
the message's label.

`Response sent` is logged when the handler's response header is written (`WriteHeader`). A
handler that hijacks the connection without writing one, such as a WebSocket upgrader that
writes its own `101 Switching Protocols`, gets it from the status line it writes on the
connection (`conftamerHijackedConn` in `conftamer.go`).

With `go-inlibrary-conn.patch`, the client side's `Request sent` carries `conn` too (HTTP/1, and
gRPC clients), and is instead logged once the request has a connection, so once per attempt
(and, when an alternate protocol such as `golang.org/x/net/http2` takes the request, when it's
handed over). `conn` is the key for matching events to packet captures
(`debug/pcap_messages.py`, whose records carry the same `conn` for each end).

A request sent through `http.Client` produces two `Response received` events (one from
the transport read loop, one from `Client.do`); both analysis scripts deduplicate, keeping
`Client.do` (contains `api_id`) if available. `Client.do` logs it with the method and path of
the request as logged sent (a `RoundTripper` can rewrite the URL, and a redirect changes it),
and only if one was, so in-process requests aren't messages: a `RoundTripper` that calls a
handler directly (e.g. Grafana's client of its own API server) logs neither
(`conftamerSentKey` in `conftamer.go`).

Use `analysis/group_by_context.py` to see context groups and `analysis/message_graph.py`
to generate the full graph.

# Running Tests

## Prometheus

All tests:

```bash
cd ~/prometheus-src # or Prometheus directory
unset GOROOT   # a .bashrc-exported GOROOT silently reverts to vanilla stdlib
export GOTOOLCHAIN=local
export CONFTAMER_EVENTS=~/conftamer/contexttrack/events/prom_test.jsonl
rm -f "$CONFTAMER_EVENTS"

~/go-conftamer/bin/go test -count=1 -v ./...
```

Or, just one test, e.g.:

```bash
~/go-conftamer/bin/go test ./scrape/ -run TestTargetScraperScrapeOK -count=1 -v
```

**`-count=1`**: `go test` caches results; a cached package is not re-executed by
default. This forces each test to run once.

**`-v`**: to see output from the test.

**Confirming the clone is linked**: Check for this line:

```
conftamer: enabled — writing "/.../prom_test.jsonl"
```

(or `conftamer: ... open failed: ...` if the output directory is missing).

## Caddy

**TODO**. Caddy seems to configure HTTP/2 via external `golang.org/x/net/http2`
module cache ad sends requests through its internal `caddyhttp.(*Server).ServeHTTP`.
So, the current hooks aren't firing.

All integration tests:

```bash
cd ~/caddy
unset GOROOT
export GOTOOLCHAIN=local
export CONFTAMER_EVENTS=~/conftamer/contexttrack/events/caddy_test.jsonl
rm -f "$CONFTAMER_EVENTS"
~/go-conftamer/bin/go test -count=1 -p 1 ./caddytest/integration/
```

Note: use `-p 1` to disable parallelization.
Each integration test starts a Caddy server on the same port, so we can't
actually execute parallel test processes.

Or, just one test, e.g.:

```bash
~/go-conftamer/bin/go test -count=1 -p 1 ./caddytest/integration/ \
  -run TestReverseProxySubroutes
```

Unit tests:

```bash
~/go-conftamer/bin/go test -count=1 ./modules/caddyhttp/reverseproxy/
```

## Kubernetes

**TODO**. I think that `make`/`hack1/*` builds and fetches a new(?) Go.
I'm not totally clear if this messes us up.

**TODO**. Running `go tests ./...` from the k8s root results in a lot of build erros.
I'm not totally clear why. I think that it's unrelated to us.

I've gotten events from the following subdirectories; I'm sure I'm missing some other
modules that we should run on.

### Staging modules (no etcd)

```bash
cd ~/kubernetes/staging/src/k8s.io/client-go
unset GOROOT
export GOTOOLCHAIN=local
export CONFTAMER_EVENTS=~/conftamer/contexttrack/events/k8s_test.jsonl
rm -f "$CONFTAMER_EVENTS"

~/go-conftamer/bin/go test -count=1 ./transport/... ./rest/... ./tools/...
```

### B. Integration packages (need etcd)

Note: `etcd` must be on `PATH` — the integration test framework calls
`exec.LookPath("etcd")` and fails hard otherwise. If missing:

```bash
cd ~/kubernetes && hack/install-etcd.sh
export PATH="$PATH:$HOME/kubernetes/third_party/etcd"
```

All tests in the endpoints integration package:

```bash
cd ~/kubernetes
unset GOROOT
export GOTOOLCHAIN=local
export CONFTAMER_EVENTS=~/conftamer/contexttrack/events/k8s_test.jsonl
rm -f "$CONFTAMER_EVENTS"

~/go-conftamer/bin/go test -count=1 ./test/integration/endpoints/
```

Or, just one test, e.g.:

```bash
~/go-conftamer/bin/go test -count=1 ./test/integration/endpoints/ -run TestEndpointWithMultiplePods
```

`./test/integration/endpoints` (apiserver) is the primary package.

**TODO**: other packages under `./test/integration/` might have other prereqs.

# Analyzing Output

Run scripts from `analysis/`

```bash
cd /home/tcr6/conftamer
EV=contexttrack/events/caddy_test.jsonl   # or k8s_test.jsonl, prom.jsonl, ...

# Text summary
python3 contexttrack/analysis/group_by_context.py "$EV"

# Graph
python3 contexttrack/analysis/message_graph.py "$EV" --format dot | dot -Tsvg > graph.svg
```

See [`message_graph`](analysis/message_graph.py) for node/edge details.

### Scripts and outputs

In pipeline order (`A` = `analysis/`, `D` = `debug/`). Unless noted, tables go to stdout (or `-o`'s file) and
counts to stderr.

`RUN` = run directory, which contains outputs: each instrumented module's events: `<node>/pods/<ns>_<pod>_<container>_0.jsonl`, captures `<node>/pcap/`, cluster snapshots `cluster/`, and TLS keys `*/*.keys`.

Matching and grouping: use `A/summarize_messages.py` for a top-level summary.

| Script | Writes | Options |
|---|---|---|
| `A/summarize_messages.py RUN` | summary script for evaluating grouping and matching; invokes scripts below | `--api-ids FILE`: logging counts from `go-types.fixed.csv`, and matched with it too; `--reasons`; `-o DIR` (default RUN); `--redo-pcap`; `-j` |
| `A/pmtrack_to_cftmr.py RUN -o OUT` | `OUT/`: symlinks `<node>/pcap`, `cluster`, `<node>/pods/<ns>_<pod>_<container>_0.jsonl`, `keys/<module>.keys` | `--step` (default `5-matches`; `""` for testbeds.py), `--paramtrack` |
| `D/pcap_messages.py RUN` | `RUN/truth.jsonl` (messages), `truth.conns.jsonl` (connections), `truth.report.txt` | `-o`, `--connections`, `--report` move them; `--work` keeps the per-interface pcaps; `-j` tshark jobs |
| `D/pcap_message_types.py truth.jsonl` | wire type pairs, in match_messages' CSV shape (`status` = `observed`) | `--logged RUN`: only requests sent in [the logged window](#the-logged-window), their responses, no replaced pods |
| `A/match_messages.py INPUTS` | type pairs (`matched-exact`, `-pattern`, `-exact-unrouted`, `unmatched-sender`, `-receiver`); with `-o F`, also `F.messages.jsonl` (client-side messages' times and connections) | `--api-ids FILE`: made-up api_ids (`go-types.fixed.csv`) |
| `A/message_groups.py INPUTS` | received requests by (api_id, method, path) and the type each fell in, `truncated` if they differ | none |
| `D/compare_message_types.py GO PCAP RUN OUT` | `OUT`: `wire` rows (class: matched, not paired, sender/receiver/neither not logged) and `go` rows (implied pairs all/some/none seen, or `outside the logged window`); stdout: class totals | `--config`: non-pod endpoints (default `kind_components.json`); GO without `.messages.jsonl`: `go` rows not windowed |
| `D/compare_summary.py RUN COMPARE` | `summary.md` (coverage, expected pairs, matched, reasons), `coverage_misses.csv`, `unpaired.csv`, beside COMPARE | `--fixed`: matched with made-up api_ids, `paired_with_api_ids`; `--reasons`: mismatch categories (else `unclassified`); `--self`: a component's messages to itself too; `-o DIR` |
| `A/group_wire_types.py GO COMPARE` | wire types with both ends instrumented, before/after grouping by route pattern, all and between different components | `-o`: each type's `pattern`, `routed_by` |
| `A/group_logged_types.py GO` | matched logged types between different components, before (client's path) / after (server's pattern) grouping, whole run | `--self loopback\|all`: a component's pairs with itself; `--host`: host in the before type; `--logged RUN`: only the logged window (to compare with the wire); `-o`: each pair |
| `A/grouping_eval.py INPUTS` | per type: `verdict` (ok, over-grouped), `category`; with `-o F`, also `F.merge.csv` (under-grouped pairs) | `--threshold` (0.8), `--status-classes` (`1xx,2xx`; `all`), `--keep-followon-pairs` |

Context groups:

| Script | Writes | Options |
|---|---|---|
| `A/group_by_context.py [EV]` | text: context groups, group sizes, kind pairs, co-occurring pairs | `--unknown`: events with no context ID |
| `A/message_graph.py [EV]` | text nodes, edges, clusters | `--format dot` (summary to stderr); `--recv-sent`: received → later sent edges only |

`INPUTS` are events files or directories (searched recursively); `EV` is one events file.

### Against packet captures

For a run directory with captures (`<node>/pods/*.jsonl`, `<node>/pcap/`, `cluster/`, `**/*.keys`; see
[`pcap_messages.py`](debug/pcap_messages.py)), `summarize_messages.py` runs it all and prints the headline numbers
(`evaluation.md`; all between two different components):

```bash
python3 contexttrack/analysis/summarize_messages.py <run dir> --api-ids FILE  # [--reasons FILE] [-o DIR]
```

Step by step, in this order:

```bash
R=<run dir>; A=contexttrack/analysis; D=contexttrack/debug
python3 $D/pcap_messages.py $R -o $R/truth.jsonl                        # the wire's messages
python3 $D/pcap_message_types.py $R/truth.jsonl --logged $R -o $R/pcap-types.csv  # in the logged window
python3 $A/match_messages.py $R/*/pods -o $R/go-types.csv                # [--api-ids FILE]: made-up api_ids
python3 $D/compare_message_types.py $R/go-types.csv $R/pcap-types.csv $R $R/compare.csv
python3 $D/compare_summary.py $R $R/compare.csv                          # [--fixed ... --reasons ...]: summary.md
python3 $A/group_wire_types.py $R/go-types.csv $R/compare.csv -o $R/wire-groups.csv  # expected pairs, grouped
python3 $A/grouping_eval.py $R/*/pods -o $R/grouping_paths.csv
```

`group_wire_types.py` counts compare_summary's expected pairs before and after grouping (each concrete path replaced
by the route pattern its server would route it to, the client dropped). `group_logged_types.py` counts the same from
the logs: match_messages' pairs (`go-types.fixed.csv` for `--api-ids`' too), before as the client logged them and
after as the server's route pattern. That's over the whole run, logging's own numbers, unless `--logged $R` keeps
only the pairs logged inside [the logged window](#the-logged-window), as the wire's are:

```bash
python3 $A/group_logged_types.py $R/go-types.fixed.csv -o $R/logged-groups.csv  # [--self loopback|all] [--host]
python3 $A/group_logged_types.py $R/go-types.fixed.csv --logged $R               # comparable with the wire's
```

match_messages pairs a sent and a received message only if their api_ids
are equal. It's useful to know when messages should have been paired but weren't due to
mismatched api_id. This is `both ends logged, not paired` + `api_id differs` in compare.csv.
`--api-ids FILE` gives both ends of these messages a hard-coded API ID; this is a form of
developer intervention for messages we know should match.
Comparing that pairing with the wire may be helpful to see how many unpaired messages failed only because their ends' api_ids differed for reasons that were easily fixable with developer intervention:

```bash
python3 $A/match_messages.py $R/*/pods --api-ids FILE -o $R/go-types.fixed.csv
python3 $D/compare_message_types.py $R/go-types.fixed.csv $R/pcap-types.csv $R $R/compare.fixed.csv
python3 $D/compare_summary.py $R $R/compare.csv --fixed $R/compare.fixed.csv [--reasons FILE]
```

#### Reading the comparison

`compare.csv` has a row (`source` = `wire`) for each wire type: (message, sender component, receiver component,
method, path, code), with `n` its messages. Paths are concrete, since the wire has no route patterns. A logged type
*covers* a wire type when its components and method match (and, for a response, its code), the client's path is
the same, and the server's path or route pattern covers it (by the paths the server logged under the pattern, if
it recorded them). Each wire row's `class`:

| `class` | Meaning |
|---|---|
| `matched by match_messages` | a pair match_messages made covers both ends (`note`: its status) |
| `both ends logged, not paired` | each end logged a covering type, but no pair has both (`note`: `api_id differs` or `same api_id`, with each end's api_ids) |
| `receiver not logged` | only the sender logged a covering type |
| `sender not logged` | only the receiver did |
| `neither end logged` | neither did |

The `source` = `go` rows run the other way: each pair match_messages made, and whether the wire saw the component
pairs it implies (`all`, `some` or `no implied pair seen on the wire`). A pair the wire never saw is a sign of a
false pairing or of a message outside the capture. A pair with no client-side message inside
[the logged window](#the-logged-window) is `outside the logged window` instead, and isn't compared: the wire side
has none of its messages either.

compare_summary.py reads only the wire rows, and only those with an instrumented end (a component with a
`<node>/pods/*.jsonl` events file), leaving out a component's messages to itself (e.g. kube-apiserver's own client
over `[::1]:6443`, captured because it's hostNetwork; `--self` counts them). It answers two questions in
`summary.md`:

- **Coverage: did each instrumented component log what it sent and received?** A miss is a wire type whose
  instrumented end logged no covering type: `sender not logged`, `receiver not logged` or `neither end logged`, for
  an end that was instrumented (an uninstrumented end isn't expected to log). `summary.md`'s **Coverage** line
  counts the misses, by type and by message; `coverage_misses.csv` lists them, largest first, with `missing_end`. A
  response whose status the capture didn't decode (no `code`) can't be covered by any logged type, so it's counted
  apart.
- **Matching: when both ends logged a message, did match_messages pair them?** The expected pairs are the wire
  types with both ends instrumented; **matched** is the share that are `matched by match_messages`, by type and by
  message. Of the others, those with an end that logged nothing are coverage misses; `unpaired.csv` lists the
  `both ends logged, not paired` ones, with a `reason`: `api_id mismatch: <category>` (the two ends' libraries gave
  different api_ids; the category from `--reasons`, else `unclassified`), or `same api_id, path not paired`. With
  `--fixed`, the matched share with the made-up api_ids follows, `paired_with_api_ids` says whether they paired each
  one, and **Reasons we fail to pair** gives how much of each reason they fix.

pcap_message_types.py's `--logged` is what makes these fair: without it, wire messages from before every
instrumented component was logging or after the first stopped (outside [the logged window](#the-logged-window)), or
to or from a pod that replaced an instrumented one, count as misses.

#### The logged window

Comparing the logs with the wire is fair only for messages both could have seen, so every comparison counts only
the messages sent inside one window for the whole run, on both sides: the *logged window*
(`match_messages.logged_window`).

- **Bounds.** It starts at the latest of the instrumented pods' first events and ends at the earliest of their last
  (an instrumented pod has a non-empty `<node>/pods/*.jsonl` events file; an event is any line in it with a `ts`):
  it opens when the last component to start logging logs its first message, and closes when the first to stop logs
  its last. A first event is a component's first logged message, not when its logging started, so a component that
  was up but quiet narrows it (and likewise at the end). `pcap_message_types.py --logged`,
  `compare_message_types.py` and `group_logged_types.py --logged` print its length and the pods that bound it.
- **What it means.** Inside it, every instrumented component was logging, so a message between any two of them
  could have been logged at both ends, and a wire message there that an instrumented end didn't log is a real miss.
- **What it doesn't mean.** Outside it, a message's two ends may still both have been logging, only some other
  component wasn't yet, or no longer. Such messages are left out of both sides, not counted as unseen by either. In
  run 2 (msgrun-2026-12-03) the window is +169.6 s to +1528.3 s of the capture, from grafana-core's first event to
  etcd's last: Caddy's startup calls to kube-apiserver (from +160.9 s), kube-apiserver's `/-/ready` checks before
  then and its etcd `Watch` stream (opened at about +101 s) are outside it, though both ends logged them and the
  capture saw them.
- **The wire side** (`pcap_message_types.py --logged RUN_DIR`) keeps a request if its sent copy's packet time is
  inside the window, and a response if its request is kept. It also drops messages by or to a pod that replaced an
  instrumented one.
- **The logs side** (`compare_message_types.py`'s `go` rows, `group_logged_types.py --logged RUN_DIR`) keeps a type
  pair if at least one of its client-side messages (a request's sender's, a response's receiver's; their times in
  `<GO>.messages.jsonl`) was logged inside the window, or has no time. A pair with messages inside and outside counts
  whole, as a wire type does.
- **Edges.** Both sides use the node's clock (a kind cluster's nodes share the host's). A response counts on the
  wire by its request's send time, but in the logs by when its client logged it, so one near an edge (a request
  sent just before the end, answered after it) can count on one side only. A logged time is when the instrumented
  code logged the message, close to but not exactly its packet's time.
- **Not applied** to logging's own numbers: `match_messages.py`'s output and `group_logged_types.py` without
  `--logged` are over the whole run.

## Notes & gotchas

- **Check `GOROOT`** — if the shell exports
  `GOROOT` (e.g. `.bashrc` lines added by version managers like `g`), the patched
  `~/go-conftamer/bin/go` compiles against that stdlib instead of its own patched
  one. Run `unset GOROOT` first, and verify with
  `~/go-conftamer/bin/go env GOROOT`.
- **`GOTOOLCHAIN=local` on every invocation** — results in empty events file
- **Stale server** (Prometheus, Caddy) — Check with `ss -tlnp | grep 9090` (Prometheus)
  or `2999` (Caddy) and kill the stale PID.
- **`-p 1` for Caddy integration tests** — to avoid port collisions
- **`etcd` on `PATH`** (Kubernetes) — `framework.EtcdMain` calls
  `exec.LookPath("etcd")` before any test runs.
- **k8s `./...` "failures" are build failures, not test failures** — expected under
  naive `go test ./...` and unrelated to instrumentation; scope to staging modules
  or integration packages instead (see *Running Kubernetes tests*).
- **504 orphan events** (Kubernetes) — the
  `WithTimeoutForNonLongRunningRequests` filter in apiserver races the request
  handler against a wall-clock deadline. If you see a `resp sent ... 504` with no matching `req received`, up `RequestTimeout` in
  `staging/src/k8s.io/apiserver/pkg/server/config.go`.
- **Append-only output** — `rm` the file between isolated runs.
- **First run after (re)building patched `go` is slow** — any changes to the stdlib
  require a full rebuild. `go test ./...` on a large module (e.g. all of Prometheus)
  recompiles the whole stdlib + module graph from scratch before the first test binary starts,
   which can take several minutes with no output in the meantime. Subsequent runs reuse the cache.
- **Libraries:** HTTP/1.x and bundled HTTP/2 are instrumented.
  If a test uses a mocked library, it won't work.
- **`-count 1`** - run all tests, even if cached.
