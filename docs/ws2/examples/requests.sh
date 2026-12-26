#!/bin/sh
# Example calls to the depfw admin API (port 8100). Lab only; tokens come from your .env.
# Run from a container on the trustline-lab network, or use http://127.0.0.1:8100 on the host.
DEPFW=${DEPFW:-http://depfw:8100}

# Health (guide 5.7)
curl -s "$DEPFW/health"

# Kill switch hooks (guide 5.8). Accept DEPFW_ADMIN_TOKEN or the shared TRUSTLINE_API_TOKEN.
curl -s -X POST "$DEPFW/admin/quarantine" \
  -H "Authorization: Bearer $TRUSTLINE_API_TOKEN" -H "X-Depfw-User: ws6-killswitch" \
  -H "Content-Type: application/json" \
  -d '{"purl": "pkg:npm/lodash@4.17.20", "reason": "R9 kill switch: compromise event IR-12"}'
curl -s "$DEPFW/admin/quarantine"
curl -s -X POST "$DEPFW/admin/release" \
  -H "Authorization: Bearer $TRUSTLINE_API_TOKEN" -H "X-Depfw-User: ws6-killswitch" \
  -H "Content-Type: application/json" -d '{"purl": "pkg:npm/lodash@4.17.20"}'

# Decision for one version without downloading it (used by the CI lockfile gate)
curl -s "$DEPFW/api/evaluate?ecosystem=npm&name=lodash&version=4.17.20"

# Review queue, approve with a written reason (DEPFW_ADMIN_TOKEN only)
curl -s "$DEPFW/api/quarantine?status=pending"
curl -s -X POST "$DEPFW/api/quarantine/1/approve" \
  -H "Authorization: Bearer $DEPFW_ADMIN_TOKEN" -H "X-Depfw-User: reviewer" \
  -H "Content-Type: application/json" -d '{"note": "reviewed: fixes CVE, no new capabilities"}'

# Event feed (all events, local copy including _local evidence)
curl -s "$DEPFW/api/events?since=0&limit=50"
