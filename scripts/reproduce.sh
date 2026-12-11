#!/usr/bin/env bash
# main（脆弱な構成）で、4つの層の穴がそれぞれ再現することを確かめる。
# 1件でも期待どおりでなければ終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23160}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-app-selfview-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# fetch <name> <token|-> <path> : 本文を $TMP_DIR/<name>.json に保存し、HTTP 状態を表示する
fetch() {
  if [[ $# -ne 3 ]]; then
    echo "ERROR: fetch needs 3 args, got $#" >&2
    exit 1
  fi
  local name="$1" token="$2" path="$3"
  if [[ "$token" == "-" ]]; then
    curl -s -o "$TMP_DIR/${name}.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}"
  else
    curl -s -o "$TMP_DIR/${name}.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${token}" "${BASE_URL}${path}"
  fi
}

# expect_code <actual> <expected> <label>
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

db_scalar() {
  docker compose exec -T db psql -U postgres -d lab_selfview -t -A -c "$1"
}

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
ready_variant=""
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if ready_variant="$(echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(1) if d.get("service")!="jusnity-app-selfview-lab" else print(d.get("variant",""))' 2>/dev/null)"; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi
if [[ "$ready_variant" != "vulnerable-main" ]]; then
  echo "NOTE: /ready reported variant='${ready_variant}' (expected 'vulnerable-main'); continuing to check whether vulnerabilities reproduce." >&2
fi

pre_events="$(db_scalar "SELECT count(*) FROM lab_access_events;")"
if ! [[ "$pre_events" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read lab_access_events count (${pre_events})" >&2
  exit 1
fi

echo "=== [1] Self-view profile: a logged-in member reads other members' profiles by member_id ==="
expect_code "$(fetch own1001 tok_demo_m1001 '/api/app/v1/profile')" 200 "own profile (control)"
expect_code "$(fetch p_1001 tok_demo_m1004 '/api/app/v1/profile?member_id=1001')" 200 "member 1004 -> member_id=1001"
expect_code "$(fetch p_1002 tok_demo_m1004 '/api/app/v1/profile?member_id=1002')" 200 "member 1004 -> member_id=1002"
expect_code "$(fetch p_dup tok_demo_m1004 '/api/app/v1/profile?member_id=1004&member_id=1001')" 200 "member 1004 -> duplicated member_id"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
def prof(n):
    return json.loads((d / f"{n}.json").read_text(encoding="utf-8")).get("profile") or {}
own = prof("own1001")
if own.get("full_name") != "山田 太郎":
    sys.exit(f"FAIL: control own profile unexpected: {own}")
checks = [("p_1001", "山田 太郎", "090-0000-0011", "1990-04-01"),
          ("p_1002", "佐藤 花子", "090-0000-0022", "1992-08-15"),
          ("p_dup", "山田 太郎", "090-0000-0011", "1990-04-01")]
for name, full, phone, birth in checks:
    p = prof(name)
    if p.get("full_name") != full or p.get("phone") != phone or p.get("birth_date") != birth or "サンプル区" not in str(p.get("postal_address")):
        sys.exit(f"FAIL: {name} did not leak the expected profile: {p}")
print("REPRODUCED [1]: member 1004 read profiles of 1001/1002 (name, birth date, gender, phone, address) via member_id, incl. duplicated parameter.")
PY

echo "=== [2] Reservation detail: a logged-in member reads other members' reservations by sequential number ==="
expect_code "$(fetch r_5001 tok_demo_m1003 '/api/app/v1/reservations/5001')" 200 "member 1003 -> reservation 5001"
expect_code "$(fetch r_5002 tok_demo_m1003 '/api/app/v1/reservations/5002')" 200 "member 1003 -> reservation 5002"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name, holder, phone, card in (("r_5001", "山田 太郎", "090-0000-0011", "1111"), ("r_5002", "佐藤 花子", "090-0000-0022", "2222")):
    r = json.loads((d / f"{name}.json").read_text(encoding="utf-8")).get("reservation") or {}
    if r.get("holder_name") != holder or r.get("holder_phone") != phone or not str(r.get("card_number_partial", "")).endswith(card):
        sys.exit(f"FAIL: {name} did not leak the expected reservation: {r}")
print("REPRODUCED [2]: member 1003 read reservations 5001/5002 (name, phone, partial card number) of other members.")
PY

echo "=== [3] Legacy app route (v0): no token needed ==="
expect_code "$(fetch v0p - '/api/app/v0/profile?member_id=1002')" 200 "v0 profile without token"
expect_code "$(fetch v0r - '/api/app/v0/reservations/5001')" 200 "v0 reservation without token"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
p = json.loads((d / "v0p.json").read_text(encoding="utf-8")).get("profile") or {}
r = json.loads((d / "v0r.json").read_text(encoding="utf-8")).get("reservation") or {}
if p.get("full_name") != "佐藤 花子" or r.get("holder_name") != "山田 太郎":
    sys.exit(f"FAIL: legacy v0 route did not leak as expected: {p} / {r}")
print("REPRODUCED [3]: legacy v0 route returned profile 1002 and reservation 5001 without any token.")
PY

echo "=== [4] Monitoring: repeated probing by one account is neither recorded nor blocked ==="
for rid in 5001 5002 5003 5004 5001 5002 5003 5004; do
  expect_code "$(fetch "probe_${rid}" tok_demo_m1005 "/api/app/v1/reservations/${rid}")" 200 "member 1005 probing reservation ${rid}"
done
expect_code "$(fetch own1005 tok_demo_m1005 '/api/app/v1/profile')" 200 "member 1005 still served after probing"
post_events="$(db_scalar "SELECT count(*) FROM lab_access_events;")"
blocked="$(db_scalar "SELECT count(*) FROM lab_blocked_actors;")"
if [[ "$post_events" != "$pre_events" || "$blocked" != "0" ]]; then
  echo "FAIL: expected no access events and no blocks on vulnerable main (events ${pre_events}->${post_events}, blocked=${blocked})" >&2
  exit 1
fi
echo "REPRODUCED [4]: 8 probes by member 1005 were all served; new access events = 0, blocked actors = 0."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
