#!/bin/bash
# depfw Docker smoke test. Run from the repo root. Token is read from dependency-firewall/.env
# and replaced by <lab token> in the output.
export PATH="/c/Program Files/Docker/Docker/resources/bin:$PATH"
cd dependency-firewall || exit 1
TOK=$(grep '^DEPFW_ADMIN_TOKEN=' .env | cut -d= -f2-)
PIP="$1"; WORK="$2"
A=http://127.0.0.1:8100
C="docker compose -f docker-compose.yml --project-directory ."
red() { sed "s/$TOK/<lab token>/g"; }
run() { echo; echo "\$ $*" | red; eval "$@" 2>&1 | red; }
code() { curl -s -o /dev/null -w "HTTP %{http_code}\n" "$@"; }
auth=(-H "Authorization: Bearer $TOK" -H "X-Depfw-User: docker-smoke" -H "Content-Type: application/json")

echo "# depfw in Docker, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# docker $(docker version --format '{{.Server.Version}}'), image $(docker inspect depfw --format '{{.Config.Image}}')"

echo; echo "## 1. Container state (make status-ws2)"
run "$C ps --format 'table {{.Name}}\t{{.Status}}\t{{.Ports}}'"
run "curl -s $A/health"

echo; echo "## 2. Contract ports 8100-8103 (guide 5.3)"
run "code http://127.0.0.1:8101/simple/"
run "code http://127.0.0.1:8101/health   # admin routes not on proxy ports"
run "code http://127.0.0.1:8102/lodash"
run "code http://127.0.0.1:8103/github.com/gorilla/mux/@v/list"

echo; echo "## 3. Admin auth"
run "code -X POST $A/admin/quarantine -H 'Content-Type: application/json' -d '{\"purl\":\"pkg:npm/left-pad\",\"reason\":\"no token\"}'   # expect 401"

echo; echo "## 4. Kill-switch hooks (guide 5.8) and persistence across a restart"
run "curl -s -X POST $A/admin/quarantine ${auth[*]@Q} -d '{\"purl\":\"pkg:npm/left-pad\",\"reason\":\"docker smoke test\"}'"
run "docker restart depfw >/dev/null && sleep 6 && echo restarted"
run "curl -s $A/admin/quarantine   # hold must still be listed after restart"
run "curl -s -X POST $A/admin/release ${auth[*]@Q} -d '{\"purl\":\"pkg:npm/left-pad\"}'"

echo; echo "## 5. Real installs through the PyPI proxy (port 8101)"
run "'$PIP' download --no-deps --no-cache-dir -d '$WORK/dl' --index-url http://127.0.0.1:8101/simple/ --trusted-host 127.0.0.1 six==1.16.0 | tail -2   # expect: allowed"
run "'$PIP' download --no-deps --no-cache-dir -d '$WORK/dl' --index-url http://127.0.0.1:8101/simple/ --trusted-host 127.0.0.1 reqeusts | tail -3   # typosquat of requests: expect refused"
run "curl -s '$A/api/evaluate?ecosystem=pypi&name=reqeusts&version=0.0.1'"
run "curl -s '$A/api/evaluate?ecosystem=npm&name=lodahs&version=1.0.0'"
run "curl -s '$A/api/evaluate?ecosystem=npm&name=lodash&version=4.17.21'"

echo; echo "## 6. npm and Go proxies serve real metadata"
run "curl -s http://127.0.0.1:8102/lodash | python -c 'import json,sys; d=json.load(sys.stdin); print(d[\"name\"], len(d[\"versions\"]), \"versions served; latest =\", d[\"dist-tags\"][\"latest\"])'"
run "curl -s http://127.0.0.1:8103/github.com/gorilla/mux/@v/list | tail -3"

echo; echo "## 7. Events recorded (package_decision)"
run "curl -s '$A/api/events?since=0&limit=200' | python -c 'import json,sys,collections; d=json.load(sys.stdin); ev=d if isinstance(d,list) else d.get(\"events\",d.get(\"items\",[])); print(len(ev), \"events;\", dict(collections.Counter((e.get(\"event\") or e).get(\"event_type\") for e in ev)))'"

echo; echo "## 8. Container hardening"
run "docker inspect depfw --format 'user={{.Config.User}} read_only={{.HostConfig.ReadonlyRootfs}} cap_drop={{.HostConfig.CapDrop}} security_opt={{.HostConfig.SecurityOpt}}'"
run "docker exec depfw id"
run "docker exec depfw sh -c 'touch /app/x' ; echo exit=\$?   # read-only root: expect failure"

echo; echo "## 9. down-ws2 then up-ws2 again"
run "$C down 2>&1 | tail -2"
run "s=\$(date +%s); $C up -d 2>&1 | tail -1; for i in \$(seq 1 30); do curl -fs $A/health >/dev/null && break; sleep 1; done; echo healthy after \$(( \$(date +%s) - s ))s"

echo; echo "## server log (last 25 lines)"
docker logs depfw 2>&1 | tail -25 | red
