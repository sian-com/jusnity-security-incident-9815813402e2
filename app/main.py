"""教材用の会員アプリ API（多層修正済み：solution ブランチ）。

層1 本人表示：プロフィールは常にトークンで確かめた本人だけを返す。
層2 予約の本人確認：予約詳細は予約者本人だけ。本人以外と存在しない番号は同じ 404。
層3 旧版経路の停止：/api/app/v0/ は個人情報を返さず 426（gateway でも閉じる）。
層4 記録・遮断：本人向け表示への要求を値なしで記録し、拒否が続く利用者を 429 で止める。
"""
import hashlib
import logging
import os
from datetime import date, datetime
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-app-selfview-lab"
DENY_THRESHOLD = int(os.environ.get("LAB_DENY_THRESHOLD", "5"))
DENY_WINDOW_MINUTES = int(os.environ.get("LAB_DENY_WINDOW_MINUTES", "10"))

logger = logging.getLogger("lab_app")
app = FastAPI(title="Demo Member App API", docs_url=None, redoc_url=None, openapi_url=None)

PROFILE_FIELDS = ("member_id", "full_name", "birth_date", "gender", "phone", "postal_address", "email", "newsletter_opt_in")
RESERVATION_FIELDS = ("reservation_id", "item_name", "pickup_store_code", "holder_name", "holder_phone", "card_number_partial", "status")
LIST_FIELDS = ("reservation_id", "item_name", "pickup_store_code", "status")
NO_STORE = {"Cache-Control": "no-store"}


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def to_json(row: dict, fields) -> dict:
    out = {}
    for k in fields:
        v = row.get(k)
        out[k] = v.isoformat() if isinstance(v, (date, datetime)) else v
    return out


def reply(status: int, body: dict) -> JSONResponse:
    return JSONResponse(status_code=status, content=body, headers=NO_STORE)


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


# ---- 層4：記録と遮断 ----

def record_event(conn, actor: Optional[int], endpoint_kind: str, target_ref: str, decision: str, returned_fields=()) -> None:
    """値（氏名・電話・カード番号・トークン）は残さず、誰が・何を・どう判定したか・返した項目名だけを残す。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO lab_access_events (actor_member_id, endpoint_kind, target_ref, decision, returned_fields)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (actor, endpoint_kind, target_ref[:120], decision, ",".join(returned_fields)),
        )
    conn.commit()


def is_blocked(conn, actor: int) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM lab_blocked_actors WHERE actor_member_id = %s", (actor,))
        return cur.fetchone() is not None


def note_denial(conn, actor: int) -> None:
    """直近 DENY_WINDOW_MINUTES 分の拒否が DENY_THRESHOLD 回に達した利用者を止める。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT count(*) AS cnt FROM lab_access_events
            WHERE actor_member_id = %s
              AND starts_with(decision, 'denied')
              AND occurred_at > now() - make_interval(mins => %s)
            """,
            (actor, DENY_WINDOW_MINUTES),
        )
        cnt = cur.fetchone()["cnt"]
        if cnt >= DENY_THRESHOLD:
            cur.execute(
                """
                INSERT INTO lab_blocked_actors (actor_member_id, reason)
                VALUES (%s, %s) ON CONFLICT (actor_member_id) DO NOTHING
                """,
                (actor, f"denied>={DENY_THRESHOLD} within {DENY_WINDOW_MINUTES}min"),
            )
            logger.warning("actor %s blocked after %s denials", actor, cnt)
    conn.commit()


def deny(conn, actor: Optional[int], kind: str, target: str, decision: str, status: int, detail: str) -> JSONResponse:
    record_event(conn, actor, kind, target, decision)
    if actor is not None:
        note_denial(conn, actor)
    return reply(status, {"detail": detail})


def gate(conn, authorization: Optional[str], kind: str, target: str):
    """認証と遮断の確認。通せないときは応答を、通せるときは会員番号を返す。"""
    me = authenticate(conn, authorization)
    if me is None:
        record_event(conn, None, kind, target, "denied_unauthenticated")
        return None, reply(401, {"detail": "authentication_required"})
    if is_blocked(conn, me):
        record_event(conn, me, kind, target, "blocked")
        return None, reply(429, {"detail": "temporarily_blocked"})
    return me, None


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "members_seeded": cnt}


# ---- 層1：本人表示 ----

@app.get("/api/app/v1/profile")
def v1_profile(request: Request, authorization: Optional[str] = Header(default=None)):
    kind = "v1_profile"
    raw_ids = request.query_params.getlist("member_id")
    clean_ids = [v if v.isdigit() and len(v) <= 12 else "invalid" for v in raw_ids[:4]]
    target = f"member:{','.join(clean_ids)}" if clean_ids else "member:self"
    with get_conn() as conn:
        me, err = gate(conn, authorization, kind, target)
        if err is not None:
            return err
        if len(raw_ids) > 1:
            return deny(conn, me, kind, target, "denied_forbidden", 403, "forbidden")
        if len(raw_ids) == 1:
            try:
                req_id = int(raw_ids[0])
            except ValueError:
                return deny(conn, me, kind, target, "denied_forbidden", 403, "forbidden")
            if req_id != me:
                return deny(conn, me, kind, target, "denied_forbidden", 403, "forbidden")
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM lab_members WHERE member_id = %s", (me,))
            row = cur.fetchone()
        if row is None:
            return deny(conn, me, kind, target, "denied_not_found", 404, "member_not_found")
        record_event(conn, me, kind, target, "allowed", PROFILE_FIELDS)
    return reply(200, {"profile": to_json(row, PROFILE_FIELDS)})


# ---- 層2：予約の本人確認 ----

@app.get("/api/app/v1/reservations")
def v1_reservation_list(authorization: Optional[str] = Header(default=None)):
    kind = "v1_reservation_list"
    target = "reservations:mine"
    with get_conn() as conn:
        me, err = gate(conn, authorization, kind, target)
        if err is not None:
            return err
        with conn.cursor() as cur:
            cur.execute(
                "SELECT reservation_id, item_name, pickup_store_code, status FROM lab_reservations WHERE member_id = %s ORDER BY reservation_id",
                (me,),
            )
            rows = cur.fetchall()
        record_event(conn, me, kind, target, "allowed", LIST_FIELDS)
    return reply(200, {"reservations": [to_json(r, LIST_FIELDS) for r in rows]})


@app.get("/api/app/v1/reservations/{reservation_id}")
def v1_reservation_detail(reservation_id: int, authorization: Optional[str] = Header(default=None)):
    kind = "v1_reservation_detail"
    target = f"reservation:{reservation_id}"
    with get_conn() as conn:
        me, err = gate(conn, authorization, kind, target)
        if err is not None:
            return err
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM lab_reservations WHERE reservation_id = %s", (reservation_id,))
            row = cur.fetchone()
        if row is None:
            return deny(conn, me, kind, target, "denied_not_found", 404, "reservation_not_found")
        if row["member_id"] != me:
            # 本人以外にも「存在しない」と同じ応答を返し、番号の有無を区別させない
            return deny(conn, me, kind, target, "denied_not_owner", 404, "reservation_not_found")
        record_event(conn, me, kind, target, "allowed", RESERVATION_FIELDS)
    return reply(200, {"reservation": to_json(row, RESERVATION_FIELDS)})


# ---- 層3：旧版アプリ向け経路の停止（gateway でも 426 を返す。ここは gateway を外れた場合の二重化）----

def legacy_closed(kind: str, target: str) -> JSONResponse:
    with get_conn() as conn:
        record_event(conn, None, kind, target, "denied_legacy_client")
    return reply(426, {"detail": "app_update_required", "min_supported_api": "v1"})


@app.get("/api/app/v0/profile")
def v0_profile(member_id: Optional[str] = None):
    return legacy_closed("v0_profile", f"member:{(member_id or 'none')[:20]}")


@app.get("/api/app/v0/reservations/{reservation_id}")
def v0_reservation_detail(reservation_id: str):
    return legacy_closed("v0_reservation_detail", f"reservation:{reservation_id[:20]}")


@app.api_route("/api/app/v0/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def v0_any(rest: str):
    return legacy_closed("v0_other", f"path:{rest[:40]}")
