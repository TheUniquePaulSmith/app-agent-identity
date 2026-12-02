#!/bin/bash
# VM1: make the SPIRE registry match spiffe/registry/entries.json (identity as code).
#   sudo bash apply-registry.sh [--dry-run]
# Creates entries that are missing, recreates entries whose selectors, parent or TTLs changed, and
# deletes every entry under /nodes/ or /agents/ that the file does not list. Entries elsewhere (none
# in this lab) are left alone. Prints one line per entry: "=" kept, "+" created, "-" deleted.
# shellcheck disable=SC1091
. "$(dirname "$0")/lib.sh"

DRY=0; [ "${1:-}" = "--dry-run" ] && DRY=1
SS=/opt/spire/bin/spire-server
SOCK=/run/spire/server/private/api.sock
SERVER_ID="spiffe://$TRUST_DOMAIN/spire/server"
DESIRED=/etc/spire/server/entries.json
render_template "$LAB/spiffe/registry/entries.json" "$DESIRED"

# One line per entry: spiffeId|parentId|sorted selectors|ttls ("node" for node aliases).
desired=$(jq -r --arg srv "$SERVER_ID" '
    (.nodeAliases[] | [.spiffeId, $srv, (.selectors | sort | join(",")), "node"] | join("|")),
    (.workloads[]   | [.spiffeId, .parentId, (.selectors | sort | join(",")), "\(.x509SvidTtl)/\(.jwtSvidTtl)"] | join("|"))' "$DESIRED")
# Existing managed entries, as "<entry id>|<same key>".
existing=$($SS entry show -socketPath $SOCK -output json | jq -r --arg srv "$SERVER_ID" '
    .entries[]? | select(.spiffe_id.path | test("^/(nodes|agents)/"))
    | ("spiffe://" + .spiffe_id.trust_domain + .spiffe_id.path) as $id
    | ("spiffe://" + .parent_id.trust_domain + .parent_id.path) as $p
    | [.id, $id, $p, ([.selectors[] | .type + ":" + .value] | sort | join(",")),
       (if $p == $srv then "node" else "\(.x509_svid_ttl)/\(.jwt_svid_ttl)" end)] | join("|")')

kept=""
while IFS= read -r line; do
    [ -n "$line" ] || continue
    id="${line%%|*}"; key="${line#*|}"
    if grep -qxF -- "$key" <<<"$desired" && ! grep -qxF -- "$key" <<<"$kept"; then
        echo "= ${key%%|*}"; kept+="$key"$'\n'
    else
        echo "- ${key%%|*} (entry $id)"
        [ $DRY -eq 1 ] || $SS entry delete -socketPath $SOCK -entryID "$id" >/dev/null
    fi
done <<<"$existing"

while IFS='|' read -r spiffe parent selectors ttls; do
    [ -n "$spiffe" ] || continue
    grep -qxF -- "$spiffe|$parent|$selectors|$ttls" <<<"$kept" && continue
    echo "+ $spiffe"
    [ $DRY -eq 1 ] && continue
    args=(entry create -socketPath "$SOCK" -spiffeID "$spiffe")
    IFS=',' read -ra sels <<<"$selectors"
    for s in "${sels[@]}"; do args+=(-selector "$s"); done
    if [ "$ttls" = "node" ]; then
        args+=(-node)
    else
        args+=(-parentID "$parent" -x509SVIDTTL "${ttls%/*}" -jwtSVIDTTL "${ttls#*/}")
    fi
    $SS "${args[@]}" >/dev/null
done <<<"$desired"
