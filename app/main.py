"""教材用の会員アプリ API（脆弱な構成：main ブランチ）。

アプリの画面は「ログイン中の本人」の情報だけを表示するが、サーバー側は
アプリが送ってくる会員番号・予約番号をそのまま信じて返してしまう。
"""
import hashlib
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-app-selfview-lab"
app = FastAPI(title="Demo Member App API", docs_url=None, redoc_url=None, openapi_url=None)

PROFILE_FIELDS = ("member_id", "full_name", "birth_date", "gender", "phone", "postal_address", "email", "newsletter_opt_in")
RESERVATION_FIELDS = ("reservation_id", "item_name", "pickup_store_code", "holder_name", "holder_phone", "card_number_partial", "status")


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def to_json(row: dict, fields) -> dict:
    out = {}
    for k in fields:
        v = row.get(k)
        out[k] = v.isoformat() if isinstance(v, (date, datetime)) else v
    return out


def authenticate(conn, authorization: Optional[str]) -> Optional[int]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute("SELECT member_id FROM lab_sessions WHERE token_sha256 = %s", (digest,))
        row = cur.fetchone()
    return row["member_id"] if row else None


def load_profile(conn, member_id: int) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM lab_members WHERE member_id = %s", (member_id,))
        return cur.fetchone()


def load_reservation(conn, reservation_id: int) -> Optional[dict]:
    with conn.cursor() as cur:
        cur.execute("SELECT * FROM lab_reservations WHERE reservation_id = %s", (reservation_id,))
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "members_seeded": cnt}


# ---- 現行版アプリ（v1）向け ----

@app.get("/api/app/v1/profile")
def v1_profile(member_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        me = authenticate(conn, authorization)
        if me is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        # 脆弱：アプリが送ってきた member_id をそのまま使う（本人かどうかを確かめない）
        target = member_id if member_id is not None else me
        row = load_profile(conn, target)
    if row is None:
        raise HTTPException(status_code=404, detail="member_not_found")
    return {"profile": to_json(row, PROFILE_FIELDS)}


@app.get("/api/app/v1/reservations")
def v1_reservation_list(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        me = authenticate(conn, authorization)
        if me is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        with conn.cursor() as cur:
            cur.execute(
                "SELECT reservation_id, item_name, pickup_store_code, status FROM lab_reservations WHERE member_id = %s ORDER BY reservation_id",
                (me,),
            )
            rows = cur.fetchall()
    return {"reservations": rows}


@app.get("/api/app/v1/reservations/{reservation_id}")
def v1_reservation_detail(reservation_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        me = authenticate(conn, authorization)
        if me is None:
            raise HTTPException(status_code=401, detail="authentication_required")
        # 脆弱：予約番号だけで引き、予約した本人かどうかを確かめない
        row = load_reservation(conn, reservation_id)
    if row is None:
        raise HTTPException(status_code=404, detail="reservation_not_found")
    return {"reservation": to_json(row, RESERVATION_FIELDS)}


# ---- 旧版アプリ（v0）向け：ログインの仕組みが入る前の経路が残っている ----

@app.get("/api/app/v0/profile")
def v0_profile(member_id: int):
    # 脆弱：トークンを見ない。旧版アプリが端末内の会員番号を送るだけで返す
    with get_conn() as conn:
        row = load_profile(conn, member_id)
    if row is None:
        raise HTTPException(status_code=404, detail="member_not_found")
    return {"profile": to_json(row, PROFILE_FIELDS)}


@app.get("/api/app/v0/reservations/{reservation_id}")
def v0_reservation_detail(reservation_id: int):
    with get_conn() as conn:
        row = load_reservation(conn, reservation_id)
    if row is None:
        raise HTTPException(status_code=404, detail="reservation_not_found")
    return {"reservation": to_json(row, RESERVATION_FIELDS)}
