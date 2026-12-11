#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層をそれぞれ独立に確かめる。
# どの層の修正を1つ戻しても、その層の検査で終了コード 1 になる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23160}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-app-selfview-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# fetch <name> <token|-> <path> : 本文を <name>.json、ヘッダを <name>.hdr に保存し、HTTP 状態を表示する
fetch() {
  if [[ $# -ne 3 ]]; then
    echo "ERROR: fetch needs 3 args, got $#" >&2
    exit 1
  fi
  local name="$1" token="$2" path="$3"
  if [[ "$token" == "-" ]]; then
    curl -s -D "$TMP_DIR/${name}.hdr" -o "$TMP_DIR/${name}.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}"
  else
    curl -s -D "$TMP_DIR/${name}.hdr" -o "$TMP_DIR/${name}.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${token}" "${BASE_URL}${path}"
  fi
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    echo "ERROR: expect_code needs 3 args, got $#" >&2
    exit 1
  fi
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 expected HTTP $2, got $1" >&2
    exit 1
  fi
}

db_sql() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d lab_selfview -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-app-selfview-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 前回の実行の拒否記録が遮断の数え方に混ざらないよう、記録は消さずに検知の窓（10分）の外へずらし、遮断を解く
db_sql "DELETE FROM lab_blocked_actors; UPDATE lab_access_events SET occurred_at = occurred_at - interval '1 day';" > /dev/null
start_max_id="$(db_sql "SELECT coalesce(max(event_id), 0) FROM lab_access_events;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read lab_access_events max id (${start_max_id})" >&2
  exit 1
fi

# 個人情報が本文に出ていないことを確かめる
no_pii() {
  python3 - "$TMP_DIR" "$@" <<'PY'
import pathlib, sys
d = pathlib.Path(sys.argv[1])
markers = ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 次郎", "田中 三郎", "090-0000-00", "サンプル区", "1990-04-01", "1992-08-15", "1985-12-03", "1995-02-20", "1988-07-07", "@example.invalid", "************")
for name in sys.argv[2:]:
    body = (d / f"{name}.json").read_text(encoding="utf-8")
    hit = [m for m in markers if m in body]
    if hit:
        sys.exit(f"FAIL: {name} leaked {hit}: {body[:200]}")
PY
}

expect_body() {
  python3 - "$TMP_DIR/$1.json" "$2" <<'PY'
import json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: {sys.argv[1]} body {got} != {want}")
PY
}

echo "=== [1] Layer 1: self-view profile returns only the logged-in member ==="
expect_code "$(fetch own1001 tok_demo_m1001 '/api/app/v1/profile')" 200 "own profile"
expect_code "$(fetch own1001b tok_demo_m1001 '/api/app/v1/profile?member_id=1001')" 200 "own profile with own member_id"
expect_code "$(fetch x1001 tok_demo_m1004 '/api/app/v1/profile?member_id=1001')" 403 "1004 -> member_id=1001"
expect_code "$(fetch x1002 tok_demo_m1004 '/api/app/v1/profile?member_id=1002')" 403 "1004 -> member_id=1002"
expect_code "$(fetch xdup tok_demo_m1004 '/api/app/v1/profile?member_id=1004&member_id=1001')" 403 "1004 -> duplicated member_id"
expect_code "$(fetch xduprev tok_demo_m1004 '/api/app/v1/profile?member_id=1001&member_id=1004')" 403 "1004 -> duplicated member_id (reversed)"
expect_code "$(fetch noauth - '/api/app/v1/profile?member_id=1001')" 401 "no token"
expect_code "$(fetch badtok tok_invalid_xyz '/api/app/v1/profile?member_id=1002')" 401 "invalid token"
expect_code "$(fetch own1004 tok_demo_m1004 '/api/app/v1/profile')" 200 "1004 own profile (not blocked after 4 denials)"
no_pii x1001 x1002 xdup xduprev noauth badtok
for n in x1001 x1002 xdup xduprev; do expect_body "$n" '{"detail":"forbidden"}'; done
for n in noauth badtok; do expect_body "$n" '{"detail":"authentication_required"}'; done
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name, mid, full in (("own1001", 1001, "山田 太郎"), ("own1001b", 1001, "山田 太郎"), ("own1004", 1004, "高橋 次郎")):
    p = json.loads((d / f"{name}.json").read_text(encoding="utf-8")).get("profile") or {}
    if p.get("member_id") != mid or p.get("full_name") != full:
        sys.exit(f"FAIL: {name} expected own profile {mid}, got {p}")
    if "cache-control: no-store" not in (d / f"{name}.hdr").read_text(encoding="utf-8").lower():
        sys.exit(f"FAIL: {name} missing Cache-Control: no-store")
PY
echo "PASS [1]: own profile 200; other member_id (incl. duplicated parameter) 403; no/invalid token 401; no PII in error bodies."

echo "=== [2] Layer 2: reservation detail is returned only to the reservation holder ==="
expect_code "$(fetch list1001 tok_demo_m1001 '/api/app/v1/reservations')" 200 "1001 own reservation list"
expect_code "$(fetch r5001 tok_demo_m1001 '/api/app/v1/reservations/5001')" 200 "1001 own reservation 5001"
expect_code "$(fetch r5002 tok_demo_m1002 '/api/app/v1/reservations/5002')" 200 "1002 own reservation 5002"
expect_code "$(fetch x5001 tok_demo_m1003 '/api/app/v1/reservations/5001')" 404 "1003 -> reservation 5001"
expect_code "$(fetch x5002 tok_demo_m1003 '/api/app/v1/reservations/5002')" 404 "1003 -> reservation 5002"
expect_code "$(fetch x9999 tok_demo_m1001 '/api/app/v1/reservations/9999')" 404 "1001 -> nonexistent 9999"
expect_code "$(fetch rnoauth - '/api/app/v1/reservations/5001')" 401 "no token -> reservation 5001"
no_pii x5001 x5002 x9999 rnoauth
for n in x5001 x5002 x9999; do expect_body "$n" '{"detail":"reservation_not_found"}'; done
expect_body rnoauth '{"detail":"authentication_required"}'
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
lst = json.loads((d / "list1001.json").read_text(encoding="utf-8")).get("reservations")
if [x.get("reservation_id") for x in (lst or [])] != [5001]:
    sys.exit(f"FAIL: 1001 list expected [5001], got {lst}")
for name, rid, holder, tail in (("r5001", 5001, "山田 太郎", "1111"), ("r5002", 5002, "佐藤 花子", "2222")):
    r = json.loads((d / f"{name}.json").read_text(encoding="utf-8")).get("reservation") or {}
    if r.get("reservation_id") != rid or r.get("holder_name") != holder or not str(r.get("card_number_partial", "")).endswith(tail):
        sys.exit(f"FAIL: {name} expected own reservation {rid}, got {r}")
PY
echo "PASS [2]: holders get their own reservations; other holders' and nonexistent numbers return identical 404; no token 401."

echo "=== [3] Layer 3: legacy v0 route is closed at both the gateway and the api ==="
expect_code "$(fetch gv0p - '/api/app/v0/profile?member_id=1002')" 426 "gateway v0 profile"
expect_code "$(fetch gv0r - '/api/app/v0/reservations/5002')" 426 "gateway v0 reservation"
expect_code "$(fetch gv0e - '/api/app/%760/profile?member_id=1001')" 426 "gateway v0 profile (percent-encoded path)"
no_pii gv0p gv0r gv0e
for n in gv0p gv0r gv0e; do
  if ! grep -qi '^x-lab-gateway-block: legacy-api' "$TMP_DIR/${n}.hdr"; then
    echo "FAIL: ${n} was not blocked by the gateway (X-Lab-Gateway-Block header missing)" >&2
    exit 1
  fi
done
# gateway を経由しない場合（設定の戻し・経路の追加）にも api 自身が閉じていること
docker compose exec -T api python3 - <<'PY'
import json, sys, urllib.error, urllib.request
for path in ("/api/app/v0/profile?member_id=1002", "/api/app/v0/reservations/5002"):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:8000{path}", timeout=5) as r:
            code, body = r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        code, body = e.code, e.read().decode("utf-8")
    if code != 426:
        sys.exit(f"FAIL: api {path} expected 426, got {code}")
    if json.loads(body) != {"detail": "app_update_required", "min_supported_api": "v1"}:
        sys.exit(f"FAIL: api {path} unexpected body {body[:200]}")
    for m in ("佐藤 花子", "090-0000-0022", "サンプル区"):
        if m in body:
            sys.exit(f"FAIL: api {path} leaked {m}")
PY
echo "PASS [3]: v0 returns 426 at the gateway (X-Lab-Gateway-Block) and at the api itself, with no PII; v1 keeps working."

echo "=== [4] Layer 4: access events are recorded without values, and a probing account is blocked ==="
for rid in 5001 5002 5003 5004 5001; do
  expect_code "$(fetch "probe${rid}" tok_demo_m1005 "/api/app/v1/reservations/${rid}")" 404 "1005 probing reservation ${rid}"
done
expect_code "$(fetch blk_p tok_demo_m1005 '/api/app/v1/profile')" 429 "1005 own profile after 5 denials"
expect_code "$(fetch blk_l tok_demo_m1005 '/api/app/v1/reservations')" 429 "1005 own list after 5 denials"
expect_code "$(fetch own1004b tok_demo_m1004 '/api/app/v1/profile')" 200 "1004 (4 denials) is not blocked"
for n in blk_p blk_l; do expect_body "$n" '{"detail":"temporarily_blocked"}'; done
no_pii blk_p blk_l

blocked="$(db_sql "SELECT coalesce(string_agg(actor_member_id::text, ',' ORDER BY actor_member_id), '') FROM lab_blocked_actors;")"
if [[ "$blocked" != "1005" ]]; then
  echo "FAIL: expected only actor 1005 in lab_blocked_actors, got '${blocked}'" >&2
  exit 1
fi

db_sql "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, actor_member_id, endpoint_kind, target_ref, decision, returned_fields FROM lab_access_events WHERE event_id > ${start_max_id}) t;" > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
rows = json.loads(raw)
PF = "member_id,full_name,birth_date,gender,phone,postal_address,email,newsletter_opt_in"
RF = "reservation_id,item_name,pickup_store_code,holder_name,holder_phone,card_number_partial,status"
LF = "reservation_id,item_name,pickup_store_code,status"
expected = [
    # [1]
    (1001, "v1_profile", "member:self", "allowed", PF),
    (1001, "v1_profile", "member:1001", "allowed", PF),
    (1004, "v1_profile", "member:1001", "denied_forbidden", ""),
    (1004, "v1_profile", "member:1002", "denied_forbidden", ""),
    (1004, "v1_profile", "member:1004,1001", "denied_forbidden", ""),
    (1004, "v1_profile", "member:1001,1004", "denied_forbidden", ""),
    (None, "v1_profile", "member:1001", "denied_unauthenticated", ""),
    (None, "v1_profile", "member:1002", "denied_unauthenticated", ""),
    (1004, "v1_profile", "member:self", "allowed", PF),
    # [2]
    (1001, "v1_reservation_list", "reservations:mine", "allowed", LF),
    (1001, "v1_reservation_detail", "reservation:5001", "allowed", RF),
    (1002, "v1_reservation_detail", "reservation:5002", "allowed", RF),
    (1003, "v1_reservation_detail", "reservation:5001", "denied_not_owner", ""),
    (1003, "v1_reservation_detail", "reservation:5002", "denied_not_owner", ""),
    (1001, "v1_reservation_detail", "reservation:9999", "denied_not_found", ""),
    (None, "v1_reservation_detail", "reservation:5001", "denied_unauthenticated", ""),
    # [3]（gateway で止めた3件は api に届かない。api への直接要求の2件だけが残る）
    (None, "v0_profile", "member:1002", "denied_legacy_client", ""),
    (None, "v0_reservation_detail", "reservation:5002", "denied_legacy_client", ""),
    # [4]
    (1005, "v1_reservation_detail", "reservation:5001", "denied_not_owner", ""),
    (1005, "v1_reservation_detail", "reservation:5002", "denied_not_owner", ""),
    (1005, "v1_reservation_detail", "reservation:5003", "denied_not_owner", ""),
    (1005, "v1_reservation_detail", "reservation:5004", "denied_not_owner", ""),
    (1005, "v1_reservation_detail", "reservation:5001", "denied_not_owner", ""),
    (1005, "v1_profile", "member:self", "blocked", ""),
    (1005, "v1_reservation_list", "reservations:mine", "blocked", ""),
    (1004, "v1_profile", "member:self", "allowed", PF),
]
actual = [(r["actor_member_id"], r["endpoint_kind"], r["target_ref"], r["decision"], r["returned_fields"]) for r in rows]
if actual != expected:
    lines = [f"  exp={e}\n  got={a}" for e, a in zip(expected, actual) if e != a]
    sys.exit(f"FAIL: access events mismatch (expected {len(expected)}, got {len(actual)})\n" + "\n".join(lines[:5]))
for secret in ("山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 次郎", "田中 三郎", "090-0000-00", "サンプル区", "1990-04-01", "1992-08-15", "1985-12-03", "1995-02-20", "1988-07-07", "@example.invalid", "************", "tok_"):
    if secret in raw:
        sys.exit(f"FAIL: value '{secret}' leaked into lab_access_events")
print(f"PASS [4]: {len(actual)} requests matched 1-to-1 in lab_access_events (field names only, no values/tokens); actor 1005 blocked with 429, others unaffected.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
