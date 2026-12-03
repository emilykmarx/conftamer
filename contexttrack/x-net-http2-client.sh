#!/bin/sh
# x-net-http2-client.sh DIR: instrument golang.org/x/net/http2's client
# transport, in the x/net module at DIR, to log "Response received" when a
# response's headers arrive, as the patched net/http's HTTP/1 read loop does.
# ("Request sent" needs nothing here: net/http's Transport.roundTrip logs it
# before handing an HTTP/2 request to this transport, http2.ConfigureTransports.)
# Without it, an HTTP/2 response is logged only for a request sent through
# http.Client (Client.do), not one sent by Transport.RoundTrip directly, such as
# kube-apiserver's proxy to the kubelet (httputil.ReverseProxy).
# The clientStream keeps only the request's context, so the script adds a field
# with the request, for its method and path. Analysis (event_io.dedup_responses)
# drops this event when Client.do logged the same response.
# A script rather than a .patch, like x-net-http2-server.sh: components link many
# x/net versions. Needs the conftamer-patched Go (http.ConftamerLogClientResponse).
# Idempotent.
set -eu

f=$1/http2/transport.go
[ -f "$f" ] || { echo "x-net-http2-client.sh: no $f" >&2; exit 1; }
grep -q conftamerReq "$f" && exit 0

awk '
/^type clientStream struct \{$/ { st = 1 }
st && /^}/ { st = 0 }
/^func \(cc \*ClientConn\) roundTrip\(req \*http\.Request/ { rt = 1 }
rt && /^}/ { rt = 0 }
/^func \(rl \*clientConnReadLoop\) handleResponse\(cs \*clientStream, / { hr = 1 }
hr && /^}/ { hr = 0 }
# Before the response headers are copied: once per HEADERS frame (1xx too, as
# net/http'"'"'s read loop logs each response it reads).
hr && /^\tfor _, hf := range regularFields \{$/ {
    print "\thttp.ConftamerLogClientResponse(cs.ctx, cs.conftamerReq.Method, cs.conftamerReq.URL.Path, statusCode)"; n++
}
{ print }
st && /^\tctx +context\.Context$/ {
    print "\tconftamerReq *http.Request // conftamer: for the logged response'"'"'s method and path"; n++
}
rt && /^\t\tctx: +ctx,$/ {
    print "\t\tconftamerReq: req,"; n++
}
END { if (n != 3) { print "x-net-http2-client.sh: matched " n " of 3 points" > "/dev/stderr"; exit 1 } }
' "$f" > "$f.conftamer"
mv "$f.conftamer" "$f"
