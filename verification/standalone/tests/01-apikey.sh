#!/bin/bash
TEST_NAME=01-apikey; . "$(dirname "$0")/lib.sh"
C=$RUN/01.yaml
# README shape: keys with metadata (JSON-object form), a bare key, and a sha256 keyHash
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        apiKey:
          mode: strict
          keys:
          - key: k-alice-7f0a3c91
            metadata: {user: alice@example.com, team: platform, tier: paid}
          - key: k-ci-prod-abc123
            metadata: {service: github-actions, tier: internal}
          - keyHash: "sha256:c92d1b06ed6196b6e4a64e6d174799078107eb24a2b45db036176d2373c3817f"     # k-bob-456, stored hashed
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "no key -> 401" 401 $GW/get
expect "bad key -> 401" 401 -H 'Authorization: Bearer nope' $GW/get
expect "x-api-key header ignored by default (default location is Authorization: Bearer) -> 401" 401 -H 'x-api-key: k-alice-7f0a3c91' $GW/get
expect "key with metadata via Authorization: Bearer -> 200" 200 -H 'Authorization: Bearer k-alice-7f0a3c91' $GW/get
expect "hashed key (keyHash) -> 200" 200 -H 'Authorization: Bearer k-bob-456' $GW/get
log "-- Authorization seen by backend with alice key: $(backend_auth -H 'Authorization: Bearer k-alice-7f0a3c91' $GW/get)"
expect_nobody "key is stripped before the backend" 'k-alice' -H 'Authorization: Bearer k-alice-7f0a3c91' $GW/headers

# location override + CEL authz on key metadata + stamp metadata into a header
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        apiKey:
          mode: strict
          location: {header: {name: x-api-key}}
          keys:
          - key: k-alice-7f0a3c91
            metadata: {user: alice@example.com, team: platform, tier: paid}
          - key: k-ci-prod-abc123
            metadata: {service: github-actions, tier: internal}
          - key: k-bob-456
        authorization:
          rules:
          - allow: 'apiKey.tier == "paid"'
        transformations:
          request:
            set:
              x-user-id: 'apiKey.user'
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "x-api-key alice (tier=paid) -> 200" 200 -H 'x-api-key: k-alice-7f0a3c91' $GW/get
expect "x-api-key ci (tier=internal) -> 403 by CEL" 403 -H 'x-api-key: k-ci-prod-abc123' $GW/get
expect "x-api-key bob (no metadata) -> 403 by CEL" 403 -H 'x-api-key: k-bob-456' $GW/get
expect "Bearer alice when location=x-api-key -> 401" 401 -H 'Authorization: Bearer k-alice-7f0a3c91' $GW/get
expect_body "metadata stamped into x-user-id for the backend" '"X-User-Id":\s*\[\s*"alice@example.com"' -H 'x-api-key: k-alice-7f0a3c91' $GW/headers

# optional mode
cat > $C <<Y
$ADMIN_CFG
binds:
- port: 13000
  listeners:
  - routes:
    - matches: [{path: {pathPrefix: /}}]
      policies:
        apiKey:
          mode: optional
          keys: [{key: k-bob-456}]
      backends: [{host: 127.0.0.1:18000}]
Y
gw_start $C
expect "optional: no key -> 200" 200 $GW/get
expect "optional: bad key -> 401" 401 -H 'Authorization: Bearer nope' $GW/get
expect "optional: good key -> 200" 200 -H 'Authorization: Bearer k-bob-456' $GW/get
summary
