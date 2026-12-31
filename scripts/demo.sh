#!/usr/bin/env bash
# Reproducible ZTF-JS demo. Starts Redis + the policy service + the example app as real
# processes, then walks through the ten required behaviours, asserting each HTTP status.
#   npm run build:libs && bash scripts/demo.sh
# Env overrides: PDS_PORT DEMO_PORT REDIS_PORT  MONGODB_URI (use MongoDB for audit instead of memory)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PDS_PORT="${PDS_PORT:-4100}"; DEMO_PORT="${DEMO_PORT:-3100}"; REDIS_PORT="${REDIS_PORT:-6390}"
SVC_KEY="demo-service-key-0123456789-abcdefghijkl"; ADMIN_KEY="demo-admin-key-0123456789-abcdefghijkl"; JWT_SECRET="demo-jwt-secret-0123456789abcdef"
WORK="$(mktemp -d)"; PIDS=()
FAILS=0
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done; wait 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT

cp "$ROOT/examples/express-demo/policies/policies.json" "$WORK/policies.json"
PDS="http://127.0.0.1:$PDS_PORT"; APP="http://127.0.0.1:$DEMO_PORT"

wait_for() { for _ in $(seq 1 50); do curl -s -o /dev/null "$1" && return 0; sleep 0.2; done; echo "timeout waiting for $1"; exit 1; }
status() { curl -s -o /dev/null -w "%{http_code}" "$@"; }
check() { # check "<description>" <expected> <actual>
  if [ "$2" = "$3" ]; then printf "  PASS  %s (HTTP %s)\n" "$1" "$3"; else printf "  FAIL  %s (expected %s, got %s)\n" "$1" "$2" "$3"; FAILS=$((FAILS+1)); fi
}
token() { curl -s -X POST "$APP/login" -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$1-pw\"}" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).token))'; }
get()   { status "$APP$1" -H "authorization: Bearer $2"; }
admin() { curl -s -H "authorization: Bearer $ADMIN_KEY" -H 'content-type: application/json' "$@"; }
json()  { node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log($1)})"; }

echo "== starting infrastructure =="
redis-server --port "$REDIS_PORT" --save "" --appendonly no >/dev/null 2>&1 & PIDS+=($!)
ZTF_PDS_PORT=$PDS_PORT ZTF_SERVICE_KEYS=$SVC_KEY ZTF_ADMIN_KEYS="ops:admin:$ADMIN_KEY" ZTF_POLICY_FILE="$WORK/policies.json" \
  REDIS_URL="redis://127.0.0.1:$REDIS_PORT" ZTF_CACHE_TTL=30 ZTF_LOG_LEVEL=warn ${MONGODB_URI:+MONGODB_URI=$MONGODB_URI} \
  node "$ROOT/packages/ztf-policy-service/dist/bin.js" & PDS_PID=$!; PIDS+=($PDS_PID)
wait_for "$PDS/healthz"
PORT=$DEMO_PORT JWT_SECRET=$JWT_SECRET ZTF_PDS_URL=$PDS ZTF_SERVICE_KEY=$SVC_KEY node "$ROOT/examples/express-demo/dist/server.js" >/dev/null & PIDS+=($!)
wait_for "$APP/public/health"
sleep 1  # let the Redis client connect
echo "  policy service: $PDS   example app: $APP"

ALICE=$(token alice); ERIN=$(token erin); MIA=$(token mia); ROOT_T=$(token root); SAM=$(token sam)

echo; echo "== 1/2. existing app + ZTF; unauthenticated request to a protected route is rejected =="
check "public route needs no auth" 200 "$(status "$APP/public/health")"
check "no token -> 401" 401 "$(status "$APP/api/orders")"
check "forged/garbage token -> 401" 401 "$(get /api/orders not.a.jwt)"

echo; echo "== 3. authenticated but unauthorized -> 403; authorized -> 200 =="
check "customer alice reads her own order (ownerOnly policy)" 200 "$(get /api/orders/o1 "$ALICE")"
check "customer alice reads bob's order" 403 "$(get /api/orders/o2 "$ALICE")"
check "customer alice reads invoices" 403 "$(get /api/invoices "$ALICE")"

echo; echo "== 10. second protected endpoint, same middleware, no duplicated engine =="
check "manager mia reads invoices" 200 "$(get /api/invoices "$MIA")"
check "admin root updates an order" 200 "$(status -X PATCH "$APP/api/orders/o1" -H "authorization: Bearer $ROOT_T" -H 'content-type: application/json' -d '{"status":"refunded"}')"

echo; echo "== 5. no matching policy -> default DENY =="
check "employee erin updates an order (no policy allows it)" 403 "$(status -X PATCH "$APP/api/orders/o1" -H "authorization: Bearer $ERIN" -H 'content-type: application/json' -d '{"status":"x"}')"
check "employee erin reads invoices (no policy)" 403 "$(get /api/invoices "$ERIN")"
check "explicit DENY beats admin ALLOW (suspended admin sam)" 403 "$(get /api/orders "$SAM")"

echo; echo "== 6. a policy change changes the decision =="
admin -X POST "$PDS/admin/policies" -d '{"id":"employee-read-invoices","name":"Employees read invoices","enabled":true,"effect":"ALLOW","resource":"invoices","actions":["read"],"conditions":{"roles":["employee"]}}' >/dev/null
check "after adding policy: erin reads invoices" 200 "$(get /api/invoices "$ERIN")"
admin -X PATCH "$PDS/admin/policies/employee-read-invoices/enabled" -d '{"enabled":false}' >/dev/null
check "after disabling policy: erin reads invoices" 403 "$(get /api/invoices "$ERIN")"

echo; echo "== 8. repeated eligible decisions use the Redis cache =="
for _ in 1 2 3; do get /api/invoices "$MIA" >/dev/null; done
HITS=$(admin "$PDS/admin/stats?windowMinutes=5" | json 'j.cacheHits')
if [ "$HITS" -gt 0 ]; then printf "  PASS  cache hits recorded in audit stats (%s)\n" "$HITS"; else printf "  FAIL  no cache hits recorded\n"; FAILS=$((FAILS+1)); fi

echo; echo "== 7. audit events are persisted and queryable =="
N=$(admin "$PDS/admin/audit?principalId=erin&decision=DENY" | json 'j.total')
if [ "$N" -ge 3 ]; then printf "  PASS  audit query: %s DENY events for erin\n" "$N"; else printf "  FAIL  expected >=3 DENY events for erin, got %s\n" "$N"; FAILS=$((FAILS+1)); fi
PC=$(admin "$PDS/admin/audit?eventType=policy_change" | json 'j.total')
if [ "$PC" -ge 2 ]; then printf "  PASS  policy changes are audited (%s)\n" "$PC"; else printf "  FAIL  policy changes not audited (%s)\n" "$PC"; FAILS=$((FAILS+1)); fi
echo "  CLI view:"
ZTF_PDS_URL=$PDS ZTF_ADMIN_KEY=$ADMIN_KEY node "$ROOT/packages/ztf-cli/dist/bin.js" audit --principal erin --limit 4 | sed 's/^/    /'

echo; echo "== 9. policy service outage never silently allows access =="
kill $PDS_PID; wait $PDS_PID 2>/dev/null; sleep 0.5
check "protected route while PDS is down -> 503 (not 200)" 503 "$(get /api/invoices "$MIA")"
check "admin who was allowed a moment ago -> 503" 503 "$(get /api/orders "$ROOT_T")"
check "public route is unaffected" 200 "$(status "$APP/public/health")"

echo
if [ "$FAILS" -eq 0 ]; then echo "ALL DEMO CHECKS PASSED"; else echo "$FAILS DEMO CHECK(S) FAILED"; fi
exit "$FAILS"
