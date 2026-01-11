import os
import json
import uuid
import shutil
import secrets
import time
import hashlib
from datetime import timezone, timedelta
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple

from fastapi import APIRouter, UploadFile, File, Request, Form, Body, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from fastapi.templating import Jinja2Templates
from filelock import FileLock

# ============================================================
# APP: Agendamiento de Capacitaciones
# - Invitaciones (usando users existentes)
# - Fecha/hora, temática, descripción, temas
# - Meet opcional / requerido
# - Material (adjuntos)
# - Reporte (texto + adjuntos)
# - Asistencia por código (sin código no marca)
# - Estados: PROGRAMADA / APLAZADA / CANCELADA / COMPLETADA
# ============================================================

# ============================================================
# CONFIG
# ============================================================
router = APIRouter(prefix="/capacitaciones", tags=["Capacitaciones"])
templates = Jinja2Templates(directory="templates")

BASE_DIR = Path(os.getcwd())

STORAGE_DIR = BASE_DIR / "storage"
DATA_DIR = STORAGE_DIR / "data"
ATTACH_DIR = STORAGE_DIR / "attachments"  # materiales + reportes

DATA_DIR.mkdir(parents=True, exist_ok=True)
ATTACH_DIR.mkdir(parents=True, exist_ok=True)

# ✅ Reusa el mismo DB si ya lo venías usando (así no pierdes users/sessions)
DB_FILE = DATA_DIR / "db.json"
LOCK_FILE = DATA_DIR / "db.json.lock"

BOGOTA_TZ = timezone(timedelta(hours=-5))
SESSION_COOKIE = "sm_sid"

# ---- Sync employees/users ----
EMPLOYERS_URL = "https://backend.salchimonster.com/employers-basic"
EMPLOYERS_SYNC_TTL_SECONDS = 3600

# ---- Seguridad ----
BOOTSTRAP_ADMIN_USER = os.getenv("ADMIN_USER", "andrew19f")
BOOTSTRAP_ADMIN_PASS = os.getenv("ADMIN_PASS", "change-me-please")

# Adjuntos: tamaño máximo
MAX_ATTACH_MB = float(os.getenv("MAX_ATTACH_MB", "25"))
MAX_ATTACH_BYTES = int(MAX_ATTACH_MB * 1024 * 1024)

ALLOWED_ATTACH_EXT = {
    "pdf", "png", "jpg", "jpeg", "webp",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "csv",
    "zip", "rar",
    "mp3", "wav",
    "mp4", "mov",
    "py", "js", "html", "css", "json", "sql"
}

TRAINING_STATUSES = {"PROGRAMADA", "APLAZADA", "CANCELADA", "COMPLETADA"}


# ============================================================
# Helpers JSON
# ============================================================
def _now_ts() -> float:
    return time.time()


def _read_json_file_nolock(path: Path, default):
    if not path.exists():
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _write_json_file_nolock(path: Path, data):
    tmp = str(path) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def _pbkdf2_hash_password(password: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    if salt_hex is None:
        salt = secrets.token_bytes(16)
        salt_hex = salt.hex()
    else:
        salt = bytes.fromhex(salt_hex)

    dk = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"), salt, 200_000)
    return salt_hex, dk.hex()


def _verify_password(password: str, salt_hex: str, hash_hex: str) -> bool:
    _, calc = _pbkdf2_hash_password(password, salt_hex=salt_hex)
    return secrets.compare_digest(calc, hash_hex)


def _sha256_hex(s: str) -> str:
    return hashlib.sha256((s or "").encode("utf-8")).hexdigest()


def _normalize_role(s: str) -> str:
    return (s or "").strip().upper()


def _is_admin(user: Dict[str, Any]) -> bool:
    r = (user or {}).get("role") or ""
    return str(r).strip().upper() in ("ADMIN", "MANAGER")


def _count_admins(db: Dict[str, Any]) -> int:
    return sum(1 for u in (db.get("users") or []) if u.get("is_active", True) and _is_admin(u))


def _audit(db: Dict[str, Any], action: str, actor_user_id: str, meta: Dict[str, Any]):
    db.setdefault("audit", [])
    db["audit"].append({
        "ts": _now_ts(),
        "action": action,
        "actor_user_id": actor_user_id,
        "meta": meta
    })


# ============================================================
# ✅ PASSWORD RULE (para empleados)
# clave SIEMPRE: cedula al revés + '---' + cedula normal
# Ej: '123' => '321---123'
# ============================================================
def _password_from_dni(dni: str) -> str:
    d = str(dni or "").strip()
    return f"{d[::-1]}---{d}" if d else ""


# ============================================================
# DB Schema (users + sessions + trainings)
# ============================================================
def _ensure_training_defaults(t: Dict[str, Any]):
    t.setdefault("title", "")
    t.setdefault("thematic", "")          # tematica
    t.setdefault("description", "")
    t.setdefault("topics", [])            # list[str]
    t.setdefault("status", "PROGRAMADA")
    t.setdefault("start_ts", 0.0)
    t.setdefault("end_ts", 0.0)
    t.setdefault("timezone", "America/Bogota")

    t.setdefault("meet_required", False)
    t.setdefault("meet_url", "")

    # invitados son user_ids (de db["users"])
    t.setdefault("invited_user_ids", [])  # list[str]

    # asistencia: list[{user_id, marked_at, method, present}]
    t.setdefault("attendance", [])

    # código de asistencia (hash + salt)
    t.setdefault("attendance_code_salt", "")
    t.setdefault("attendance_code_hash", "")
    t.setdefault("attendance_code_enabled", True)

    # material y reporte
    t.setdefault("materials", [])  # list[attachment_meta]
    t.setdefault("report", {
        "text": "",
        "attachments": [],
        "created_at": 0.0,
        "created_by": "",
    })

    t.setdefault("created_at", _now_ts())
    t.setdefault("created_by", "system")
    t.setdefault("updated_at", 0.0)
    t.setdefault("updated_by", "")


def _ensure_db_schema(db_raw: Any) -> Dict[str, Any]:
    now = _now_ts()

    if isinstance(db_raw, dict):
        db = db_raw

        # base
        db.setdefault("users", [])
        db.setdefault("sessions", {})
        db.setdefault("audit", [])
        db.setdefault("employers_last_sync_ts", 0)
        db.setdefault("employers_last_hash", "")

        # app capacitaciones
        db.setdefault("trainings", [])

        # normalize users
        for u in db["users"]:
            u.setdefault("role", "EMPLEADO")
            u.setdefault("role_locked", bool(u.get("role_locked", False)))
            u.setdefault("is_active", True)
            u.setdefault("created_at", u.get("created_at", now))
            u.setdefault("created_by", u.get("created_by", "system"))
            u.setdefault("dni", u.get("dni", u.get("username")))
            u.setdefault("gender", u.get("gender", ""))
            u.setdefault("position", u.get("position", u.get("role")))
            u.setdefault("site_name", u.get("site_name", ""))
            u.setdefault("external_id", u.get("external_id", None))
            u.setdefault("password_sig", u.get("password_sig", ""))

        # normalize trainings
        if not isinstance(db.get("trainings"), list):
            db["trainings"] = []
        for t in db["trainings"]:
            if not isinstance(t, dict):
                continue
            _ensure_training_defaults(t)

            st = (t.get("status") or "").strip().upper()
            t["status"] = st if st in TRAINING_STATUSES else "PROGRAMADA"

            if not isinstance(t.get("topics"), list):
                t["topics"] = []

            if not isinstance(t.get("invited_user_ids"), list):
                t["invited_user_ids"] = []
            # ✅ normaliza a strings
            t["invited_user_ids"] = [str(x) for x in t["invited_user_ids"] if str(x).strip()]

            if not isinstance(t.get("attendance"), list):
                t["attendance"] = []

            if not isinstance(t.get("materials"), list):
                t["materials"] = []

            if not isinstance(t.get("report"), dict):
                t["report"] = {"text": "", "attachments": [], "created_at": 0.0, "created_by": ""}

        return db

    return {
        "users": [],
        "sessions": {},
        "trainings": [],
        "audit": [],
        "employers_last_sync_ts": 0,
        "employers_last_hash": "",
    }


def load_db() -> Dict[str, Any]:
    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        _write_json_file_nolock(DB_FILE, db)
        return db


def save_db(db: Dict[str, Any]) -> None:
    with FileLock(str(LOCK_FILE)):
        _write_json_file_nolock(DB_FILE, db)


# ============================================================
# Find helpers
# ============================================================
def _find_user(db: Dict[str, Any], user_id: str) -> Optional[Dict[str, Any]]:
    uid = str(user_id or "")
    for u in db.get("users") or []:
        if str(u.get("id") or "") == uid:
            return u
    return None


def _find_user_by_username(db: Dict[str, Any], username: str) -> Optional[Dict[str, Any]]:
    ukey = (username or "").strip().lower()
    for u in db.get("users") or []:
        if (u.get("username") or "").strip().lower() == ukey:
            return u
    return None


def _find_training(db: Dict[str, Any], training_id: str) -> Optional[Dict[str, Any]]:
    tid = str(training_id or "")
    for t in db.get("trainings") or []:
        if str(t.get("id") or "") == tid:
            return t
    return None


# ============================================================
# Bootstrap Admin + SYNC users
# ============================================================
def _bootstrap_admin_if_needed(db: Dict[str, Any]):
    for u in db.get("users") or []:
        if u.get("is_active", True) and _is_admin(u):
            return

    uid = uuid.uuid4().hex[:12]
    salt, pw_hash = _pbkdf2_hash_password(BOOTSTRAP_ADMIN_PASS)
    db["users"].append({
        "id": uid,
        "username": BOOTSTRAP_ADMIN_USER,
        "display_name": "Admin",
        "role": "ADMIN",
        "role_locked": True,
        "is_active": True,
        "salt": salt,
        "password_hash": pw_hash,
        "password_sig": _sha256_hex(BOOTSTRAP_ADMIN_PASS),
        "dni": "",
        "gender": "",
        "position": "ADMIN",
        "site_name": "",
        "external_id": None,
        "created_at": _now_ts(),
        "created_by": "system",
    })
    _audit(db, "user_bootstrap_admin_created", "system", {"username": BOOTSTRAP_ADMIN_USER})


def _normalize_employees_payload(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, list):
        return []

    out: List[Dict[str, Any]] = []
    for it in payload:
        if not isinstance(it, dict):
            continue

        dni = str(it.get("dni") or "").strip()
        if not dni:
            continue

        password_plain = _password_from_dni(dni)

        out.append({
            "external_id": it.get("id"),
            "dni": dni,
            "username": dni,
            "display_name": (it.get("name") or "").strip() or dni,
            "gender": (it.get("gender") or "").strip(),
            "position": (it.get("position") or "").strip(),
            "role": _normalize_role(it.get("position") or "EMPLEADO") or "EMPLEADO",
            "site_name": (it.get("site_name") or "").strip(),
            "password_plain": password_plain,
        })

    by_dni: Dict[str, Dict[str, Any]] = {}
    for x in out:
        by_dni[x["dni"]] = x

    final = list(by_dni.values())
    final.sort(key=lambda x: (x.get("dni"), str(x.get("external_id"))))
    return final


def _hash_employees_for_cache(items: List[Dict[str, Any]]) -> str:
    clean = []
    for x in items:
        clean.append({
            "external_id": x.get("external_id"),
            "dni": x.get("dni"),
            "display_name": x.get("display_name"),
            "gender": x.get("gender"),
            "role": x.get("role"),
            "site_name": x.get("site_name"),
        })
    raw = json.dumps(clean, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def sync_users_if_stale(force: bool = False) -> Dict[str, Any]:
    now = _now_ts()

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        _bootstrap_admin_if_needed(db)

        last = float(db.get("employers_last_sync_ts", 0) or 0)
        if (not force) and (now - last) < EMPLOYERS_SYNC_TTL_SECONDS:
            _write_json_file_nolock(DB_FILE, db)
            return {"status": "fresh", "last_sync_ts": last, "users_count": len(db.get("users") or [])}

        import urllib.request
        try:
            req = urllib.request.Request(
                EMPLOYERS_URL,
                headers={"User-Agent": "SalchiManager/2.0"}
            )
            with urllib.request.urlopen(req, timeout=25) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
            payload = json.loads(body)
        except Exception as e:
            # ⚠️ no “marques fresh” si hubo error, pero sí guarda timestamp para no martillar el endpoint
            db["employers_last_sync_ts"] = now
            _write_json_file_nolock(DB_FILE, db)
            return {"status": "error", "error": str(e), "last_sync_ts": last}

        employees = _normalize_employees_payload(payload)
        payload_hash = _hash_employees_for_cache(employees)
        old_hash = db.get("employers_last_hash") or ""

        users = db.get("users") or []
        by_username: Dict[str, Dict[str, Any]] = {}
        for u in users:
            by_username[(u.get("username") or "").strip()] = u

        incoming_usernames = set()
        added: List[Dict[str, Any]] = []
        updated: List[Dict[str, Any]] = []
        pw_updated_count = 0

        for emp in employees:
            uname = (emp.get("username") or "").strip()
            incoming_usernames.add(uname)

            existing = by_username.get(uname)
            password_plain = emp.get("password_plain") or ""
            pw_sig = _sha256_hex(password_plain) if password_plain else _sha256_hex("")

            if not existing:
                uid = uuid.uuid4().hex[:12]
                salt, pw_hash = _pbkdf2_hash_password(password_plain)
                new_user = {
                    "id": uid,
                    "username": uname,
                    "display_name": emp.get("display_name") or uname,
                    "role": emp.get("role") or "EMPLEADO",
                    "role_locked": False,
                    "is_active": True,
                    "salt": salt,
                    "password_hash": pw_hash,
                    "password_sig": pw_sig,
                    "dni": emp.get("dni") or uname,
                    "gender": emp.get("gender") or "",
                    "position": emp.get("position") or emp.get("role") or "",
                    "site_name": emp.get("site_name") or "",
                    "external_id": emp.get("external_id"),
                    "created_at": now,
                    "created_by": "sync",
                }
                users.append(new_user)
                by_username[uname] = new_user
                added.append({"username": uname, "user_id": uid, "role": new_user["role"], "site_name": new_user["site_name"]})
            else:
                if not existing.get("is_active", True):
                    existing["is_active"] = True

                changed = False
                new_dn = emp.get("display_name") or uname
                new_site = emp.get("site_name") or existing.get("site_name") or ""
                new_gender = emp.get("gender") or existing.get("gender") or ""
                new_pos = emp.get("position") or existing.get("position") or ""
                new_ext = emp.get("external_id")

                incoming_role = _normalize_role(emp.get("role") or existing.get("role") or "EMPLEADO") or "EMPLEADO"

                if (existing.get("display_name") or "") != new_dn:
                    existing["display_name"] = new_dn
                    changed = True

                if (existing.get("site_name") or "") != new_site:
                    existing["site_name"] = new_site
                    changed = True

                if (existing.get("gender") or "") != new_gender:
                    existing["gender"] = new_gender
                    changed = True

                if (existing.get("position") or "") != new_pos:
                    existing["position"] = new_pos
                    changed = True

                if existing.get("dni") != (emp.get("dni") or uname):
                    existing["dni"] = emp.get("dni") or uname
                    changed = True

                if existing.get("external_id") != new_ext:
                    existing["external_id"] = new_ext
                    changed = True

                if not existing.get("role_locked", False):
                    if _normalize_role(existing.get("role") or "") != incoming_role:
                        existing["role"] = incoming_role
                        changed = True

                if (existing.get("password_sig") or "") != pw_sig:
                    salt, pw_hash = _pbkdf2_hash_password(password_plain)
                    existing["salt"] = salt
                    existing["password_hash"] = pw_hash
                    existing["password_sig"] = pw_sig
                    pw_updated_count += 1
                    changed = True

                if changed:
                    updated.append({"username": uname, "user_id": existing.get("id"), "role": existing.get("role"), "site_name": existing.get("site_name")})

        removed_count = 0
        sessions = db.get("sessions") or {}

        for u in users:
            if _is_admin(u):
                continue
            uname = (u.get("username") or "").strip()
            if uname and uname not in incoming_usernames:
                if u.get("is_active", True):
                    u["is_active"] = False
                    removed_count += 1
                    to_del = [sid for sid, s in sessions.items() if s.get("user_id") == u.get("id")]
                    for sid in to_del:
                        sessions.pop(sid, None)

        db["users"] = users
        db["sessions"] = sessions

        if payload_hash != old_hash:
            _audit(db, "users_synced", "system", {
                "added_count": len(added),
                "updated_count": len(updated),
                "removed_count": removed_count,
                "password_updates": pw_updated_count,
                "added_preview": added[:50],
                "updated_preview": updated[:50],
                "total_payload": len(employees),
            })

        db["employers_last_sync_ts"] = now
        db["employers_last_hash"] = payload_hash
        _write_json_file_nolock(DB_FILE, db)

        return {
            "status": "synced",
            "changed": (payload_hash != old_hash),
            "added": len(added),
            "updated": len(updated),
            "removed": removed_count,
            "password_updates": pw_updated_count,
            "total_payload": len(employees),
        }


# ============================================================
# Auth: sesiones con cookie
# ============================================================
def _login_user(db: Dict[str, Any], user_id: str) -> str:
    sid = secrets.token_urlsafe(32)
    db.setdefault("sessions", {})
    db["sessions"][sid] = {"user_id": user_id, "created_at": _now_ts(), "last_seen": _now_ts()}
    return sid


def _logout_sid(db: Dict[str, Any], sid: str):
    if sid and sid in db.get("sessions", {}):
        db["sessions"].pop(sid, None)


def _get_current_user(request: Request) -> Optional[Dict[str, Any]]:
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        _bootstrap_admin_if_needed(db)

        sessions = db.get("sessions") or {}
        s = sessions.get(sid)
        if not s:
            _write_json_file_nolock(DB_FILE, db)
            return None

        user_id = s.get("user_id")
        user = _find_user(db, user_id)
        if not user or not user.get("is_active", True):
            sessions.pop(sid, None)
            db["sessions"] = sessions
            _write_json_file_nolock(DB_FILE, db)
            return None

        s["last_seen"] = _now_ts()
        sessions[sid] = s
        db["sessions"] = sessions
        _write_json_file_nolock(DB_FILE, db)
        return user


def require_user(request: Request) -> Dict[str, Any]:
    user = _get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="No autenticado")
    return user


def require_admin(request: Request) -> Dict[str, Any]:
    user = require_user(request)
    if not _is_admin(user):
        raise HTTPException(status_code=403, detail="Solo admin")
    return user


# ============================================================
# Adjuntos (materiales / reportes)
# ============================================================
def _safe_ext(filename: str) -> str:
    if not filename or "." not in filename:
        return ""
    return filename.rsplit(".", 1)[1].lower().strip()


def _save_attachment(upload: UploadFile, actor_id: str) -> Dict[str, Any]:
    ext = _safe_ext(upload.filename or "")
    if ext not in ALLOWED_ATTACH_EXT:
        raise HTTPException(status_code=400, detail=f"Extensión no permitida: .{ext}")

    attach_id = uuid.uuid4().hex[:10]
    stored_name = f"{attach_id}.{ext}"
    path = ATTACH_DIR / stored_name

    total = 0
    with open(path, "wb") as out:
        while True:
            chunk = upload.file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ATTACH_BYTES:
                try:
                    out.close()
                except Exception:
                    pass
                try:
                    os.remove(path)
                except Exception:
                    pass
                raise HTTPException(status_code=413, detail=f"Adjunto supera {MAX_ATTACH_MB}MB")
            out.write(chunk)

    return {
        "id": attach_id,
        "filename": stored_name,
        "original_name": upload.filename,
        "url": f"/capacitaciones/assets/{stored_name}",
        "size": total,
        "content_type": upload.content_type or "",
        "uploaded_at": _now_ts(),
        "uploaded_by": actor_id,
    }


def _delete_attachment_file_silent(stored_filename: str):
    try:
        fn = (stored_filename or "").replace("\\", "/").split("/")[-1]
        if fn:
            os.remove(ATTACH_DIR / fn)
    except Exception:
        pass


def _training_contains_file(t: Dict[str, Any], stored_name: str) -> bool:
    stored = (stored_name or "").replace("\\", "/").split("/")[-1]
    for a in (t.get("materials") or []):
        if (a.get("filename") or "") == stored:
            return True
    rep = t.get("report") or {}
    for a in (rep.get("attachments") or []):
        if (a.get("filename") or "") == stored:
            return True
    return False


def _user_can_access_attachment(db: Dict[str, Any], user: Dict[str, Any], stored_name: str) -> bool:
    """✅ Seguridad: un usuario NO admin solo puede descargar adjuntos de capacitaciones donde está invitado."""
    if _is_admin(user):
        return True

    uid = str(user.get("id") or "")
    stored = (stored_name or "").replace("\\", "/").split("/")[-1]

    for t in (db.get("trainings") or []):
        if not isinstance(t, dict):
            continue
        _ensure_training_defaults(t)
        if not _training_contains_file(t, stored):
            continue
        invited = set(str(x) for x in (t.get("invited_user_ids") or []))
        return uid in invited

    # si el archivo existe en disco pero no está referenciado en DB => deniega no-admin
    return False


@router.get("/assets/{filename}")
async def get_asset(filename: str, request: Request):
    user = require_user(request)

    name = (filename or "").replace("\\", "/").split("/")[-1]
    path = (ATTACH_DIR / name).resolve()
    if not str(path).startswith(str(ATTACH_DIR.resolve())):
        raise HTTPException(status_code=400, detail="Nombre inválido")

    if not path.exists():
        raise HTTPException(status_code=404, detail="Archivo no existe")

    # ✅ valida acceso por DB (evita que un invitado baje adjuntos de otras capacitaciones adivinando el nombre)
    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

    if not _user_can_access_attachment(db, user, name):
        raise HTTPException(status_code=403, detail="No tienes permiso para descargar este archivo")

    return FileResponse(str(path), filename=name)


# ============================================================
# Códigos de asistencia (hash + salt)
# ============================================================
def _make_attendance_code(length: int = 6) -> str:
    digits = "0123456789"
    return "".join(secrets.choice(digits) for _ in range(max(4, min(int(length or 6), 10))))


def _hash_code(code: str, salt_hex: Optional[str] = None) -> Tuple[str, str]:
    return _pbkdf2_hash_password(code, salt_hex=salt_hex)


def _verify_code(code: str, salt_hex: str, hash_hex: str) -> bool:
    return _verify_password(code, salt_hex, hash_hex)


def _has_marked_attendance(t: Dict[str, Any], user_id: str) -> bool:
    uid = str(user_id or "")
    for a in (t.get("attendance") or []):
        if str(a.get("user_id") or "") == uid and bool(a.get("present", True)):
            return True
    return False


# ============================================================
# Páginas Auth (HTML)
# ============================================================

REDIRECT_URL = "https://gestion.salchimonster.com/capacitaciones"

@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    qp = request.query_params

    q_user = (qp.get("username") or qp.get("user") or "").strip()
    q_pass = (qp.get("password") or "").strip()

    # ✅ Si NO vienen credenciales por query => redirigir
    if not q_user or not q_pass:
        return RedirectResponse(url=REDIRECT_URL, status_code=302)

    # Si sí vienen, renderiza la página (que auto-submit ya lo hace)
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": None,
        },
    )

@router.post("/login")
async def login_action(request: Request, username: str = Form(...), password: str = Form(...)):
    sync_users_if_stale(force=False)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        _bootstrap_admin_if_needed(db)

        user = _find_user_by_username(db, username)
        if not user or not user.get("is_active", True):
            _write_json_file_nolock(DB_FILE, db)
            return templates.TemplateResponse("login.html", {"request": request, "error": "Usuario o contraseña inválidos"}, status_code=401)

        if not _verify_password(password, user.get("salt", ""), user.get("password_hash", "")):
            _write_json_file_nolock(DB_FILE, db)
            return templates.TemplateResponse("login.html", {"request": request, "error": "Usuario o contraseña inválidos"}, status_code=401)

        sid = _login_user(db, user["id"])
        _audit(db, "user_login", user["id"], {"username": user.get("username")})
        _write_json_file_nolock(DB_FILE, db)

    resp = RedirectResponse(url="/capacitaciones/dashboard", status_code=302)
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax", max_age=30 * 24 * 3600, path="/")
    return resp


@router.get("/logout")
async def logout_action(request: Request):
    sid = request.cookies.get(SESSION_COOKIE)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        if sid:
            _logout_sid(db, sid)
        _write_json_file_nolock(DB_FILE, db)

    resp = RedirectResponse(url="https://gestion.salchimonster.com/capacitaciones", status_code=302)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


# ============================================================
# Dashboard (HTML)
# ============================================================
def _format_training_for_user(t: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    invited = str(user.get("id")) in set(str(x) for x in (t.get("invited_user_ids") or []))
    marked = _has_marked_attendance(t, user.get("id"))
    return {
        "id": t.get("id"),
        "title": t.get("title"),
        "thematic": t.get("thematic"),
        "description": t.get("description"),
        "topics": t.get("topics") or [],
        "status": t.get("status"),
        "start_ts": t.get("start_ts"),
        "end_ts": t.get("end_ts"),
        "timezone": t.get("timezone"),
        "meet_required": bool(t.get("meet_required", False)),
        "meet_url": t.get("meet_url") or "",
        "invited": invited,
        "attendance_marked": marked,
    }


def _list_trainings_for_user(db: Dict[str, Any], user: Dict[str, Any]) -> List[Dict[str, Any]]:
    ts_now = _now_ts()
    out = []

    for t in (db.get("trainings") or []):
        _ensure_training_defaults(t)

        if _is_admin(user):
            out.append(_format_training_for_user(t, user))
            continue

        invited_ids = set(str(x) for x in (t.get("invited_user_ids") or []))
        if str(user.get("id")) in invited_ids:
            out.append(_format_training_for_user(t, user))

    def key(x):
        st = float(x.get("start_ts", 0) or 0)
        # futuros primero, luego pasados
        return (0 if st >= ts_now else 1, st if st > 0 else 9e18)

    out.sort(key=key)
    return out


@router.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    sync_users_if_stale(force=False)

    user = _get_current_user(request)
    if not user:
        return RedirectResponse(url="/capacitaciones/login", status_code=302)

    db = load_db()
    trainings = _list_trainings_for_user(db, user)

    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user,
        "trainings": trainings,
        "is_admin": _is_admin(user),
    })


# ============================================================
# Ver detalle de capacitación (HTML)
# ============================================================
@router.get("/t/{training_id}", response_class=HTMLResponse)
async def training_detail_page(request: Request, training_id: str):
    sync_users_if_stale(force=False)

    user = _get_current_user(request)
    if not user:
        return RedirectResponse(url="/capacitaciones/login", status_code=302)

    db = load_db()
    t = _find_training(db, training_id)
    if not t:
        return HTMLResponse("<h1>Capacitación no encontrada</h1>", status_code=404)

    _ensure_training_defaults(t)

    if not _is_admin(user):
        invited_ids = set(str(x) for x in (t.get("invited_user_ids") or []))
        if str(user.get("id")) not in invited_ids:
            raise HTTPException(status_code=403, detail="No estás invitado a esta capacitación")

    # resolver invitados (para pintar nombres)
    by_id = {str(u.get("id")): u for u in (db.get("users") or []) if u.get("is_active", True)}
    invited_users = []
    for uid in (t.get("invited_user_ids") or []):
        u = by_id.get(str(uid))
        if u:
            invited_users.append({
                "id": u.get("id"),
                "display_name": u.get("display_name"),
                "username": u.get("username"),
                "role": u.get("role"),
                "position": u.get("position") or u.get("role"),  # ✅ requerido por tu template
                "site_name": u.get("site_name"),
            })

    # ✅ ordena bonito
    invited_users.sort(key=lambda x: (str(x.get("site_name") or ""), str(x.get("display_name") or ""), str(x.get("username") or "")))

    # asistencia
    attendance = list(t.get("attendance") or [])
    for a in attendance:
        au = by_id.get(str(a.get("user_id") or ""))
        a["_name"] = (au.get("display_name") if au else a.get("user_id"))

    return templates.TemplateResponse("training_detail.html", {
        "request": request,
        "user": user,
        "is_admin": _is_admin(user),
        "training": t,
        "invited_users": invited_users,
        "attendance": attendance,
        "attendance_marked": _has_marked_attendance(t, user.get("id")),
    })


# ============================================================
# API (JSON) usuario
# ============================================================
@router.get("/api/my_trainings")
async def api_my_trainings(request: Request):
    user = require_user(request)
    db = load_db()
    return JSONResponse({"trainings": _list_trainings_for_user(db, user)})


@router.post("/api/t/{training_id}/attendance/mark")
async def api_mark_attendance(training_id: str, request: Request, data: dict = Body(...)):
    user = require_user(request)
    code = str((data.get("code") or "")).strip()

    if not code:
        raise HTTPException(status_code=400, detail="Código requerido")

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")

        _ensure_training_defaults(t)

        if (t.get("status") or "").upper() == "CANCELADA":
            raise HTTPException(status_code=400, detail="Capacitación cancelada")

        invited_ids = set(str(x) for x in (t.get("invited_user_ids") or []))
        if (not _is_admin(user)) and (str(user.get("id")) not in invited_ids):
            raise HTTPException(status_code=403, detail="No estás invitado")

        if not bool(t.get("attendance_code_enabled", True)):
            raise HTTPException(status_code=400, detail="Asistencia deshabilitada")

        salt_hex = t.get("attendance_code_salt") or ""
        hash_hex = t.get("attendance_code_hash") or ""
        if not salt_hex or not hash_hex:
            raise HTTPException(status_code=400, detail="Capacitación sin código configurado")

        if not _verify_code(code, salt_hex, hash_hex):
            raise HTTPException(status_code=400, detail="Código inválido")

        if _has_marked_attendance(t, user.get("id")):
            _write_json_file_nolock(DB_FILE, db)
            return JSONResponse({"status": "ok", "already_marked": True})

        t.setdefault("attendance", [])
        t["attendance"].append({
            "user_id": user.get("id"),
            "marked_at": _now_ts(),
            "method": "code",
            "present": True,
        })

        t["updated_at"] = _now_ts()
        t["updated_by"] = user.get("id")

        _audit(db, "training_attendance_marked", user.get("id"), {"training_id": training_id})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok", "marked": True})


# ============================================================
# ADMIN: CRUD capacitaciones
# ============================================================
@router.post("/admin/trainings/create")
async def admin_create_training(request: Request, data: dict = Body(...)):
    actor = require_admin(request)

    title = (data.get("title") or "").strip()
    thematic = (data.get("thematic") or "").strip()
    description = (data.get("description") or "").strip()
    topics = data.get("topics") or []
    status = (data.get("status") or "PROGRAMADA").strip().upper()
    meet_required = bool(data.get("meet_required", False))
    meet_url = (data.get("meet_url") or "").strip()

    start_ts = float(data.get("start_ts", 0) or 0)
    end_ts = float(data.get("end_ts", 0) or 0)
    tz = (data.get("timezone") or "America/Bogota").strip()

    if not title:
        raise HTTPException(status_code=400, detail="title requerido")
    if status not in TRAINING_STATUSES:
        raise HTTPException(status_code=400, detail="status inválido")

    if not isinstance(topics, list):
        topics = []
    topics = [str(x).strip() for x in topics if str(x).strip()]

    training_id = uuid.uuid4().hex[:10]

    plain_code = _make_attendance_code(length=int(data.get("code_length", 6) or 6))
    code_salt, code_hash = _hash_code(plain_code)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = {
            "id": training_id,
            "title": title,
            "thematic": thematic,
            "description": description,
            "topics": topics,
            "status": status,
            "start_ts": start_ts,
            "end_ts": end_ts,
            "timezone": tz,
            "meet_required": meet_required,
            "meet_url": meet_url,
            "invited_user_ids": [],
            "attendance": [],
            "attendance_code_salt": code_salt,
            "attendance_code_hash": code_hash,
            "attendance_code_enabled": True,
            "materials": [],
            "report": {"text": "", "attachments": [], "created_at": 0.0, "created_by": ""},
            "created_at": _now_ts(),
            "created_by": actor.get("id"),
            "updated_at": 0.0,
            "updated_by": "",
        }
        _ensure_training_defaults(t)

        db.setdefault("trainings", [])
        db["trainings"].insert(0, t)

        _audit(db, "training_created", actor.get("id"), {"training_id": training_id, "title": title})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({
        "status": "ok",
        "training": {"id": training_id, "title": title, "status": status},
        "attendance_code": plain_code
    })


@router.post("/admin/trainings/update")
async def admin_update_training(request: Request, data: dict = Body(...)):
    actor = require_admin(request)

    training_id = (data.get("training_id") or "").strip()
    if not training_id:
        raise HTTPException(status_code=400, detail="training_id requerido")

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        if "title" in data:
            t["title"] = (data.get("title") or "").strip() or t.get("title")
        if "thematic" in data:
            t["thematic"] = (data.get("thematic") or "").strip()
        if "description" in data:
            t["description"] = (data.get("description") or "").strip()

        if "topics" in data:
            topics = data.get("topics") or []
            if not isinstance(topics, list):
                topics = []
            t["topics"] = [str(x).strip() for x in topics if str(x).strip()]

        if "status" in data:
            st = (data.get("status") or "").strip().upper()
            if st and st not in TRAINING_STATUSES:
                raise HTTPException(status_code=400, detail="status inválido")
            if st:
                t["status"] = st

        if "start_ts" in data:
            t["start_ts"] = float(data.get("start_ts") or 0)
        if "end_ts" in data:
            t["end_ts"] = float(data.get("end_ts") or 0)
        if "timezone" in data:
            t["timezone"] = (data.get("timezone") or "America/Bogota").strip()

        if "meet_required" in data:
            t["meet_required"] = bool(data.get("meet_required"))
        if "meet_url" in data:
            t["meet_url"] = (data.get("meet_url") or "").strip()

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_updated", actor.get("id"), {"training_id": training_id})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok"})


@router.post("/admin/trainings/delete")
async def admin_delete_training(request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    training_id = (data.get("training_id") or "").strip()
    if not training_id:
        raise HTTPException(status_code=400, detail="training_id requerido")

    files_to_delete = []

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        kept = []
        found = None
        for t in (db.get("trainings") or []):
            if t.get("id") == training_id:
                found = t
            else:
                kept.append(t)

        if not found:
            raise HTTPException(status_code=404, detail="Capacitación no existe")

        for a in (found.get("materials") or []):
            files_to_delete.append(a.get("filename"))
        rep = found.get("report") or {}
        for a in (rep.get("attachments") or []):
            files_to_delete.append(a.get("filename"))

        db["trainings"] = kept
        _audit(db, "training_deleted", actor.get("id"), {"training_id": training_id})
        _write_json_file_nolock(DB_FILE, db)

    for fn in files_to_delete:
        if fn:
            _delete_attachment_file_silent(fn)

    return JSONResponse({"status": "ok"})


# ============================================================
# ADMIN: invitaciones
# ============================================================
@router.post("/admin/trainings/invite")
async def admin_invite_users(request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    training_id = (data.get("training_id") or "").strip()
    user_ids = data.get("user_ids") or []

    if not training_id:
        raise HTTPException(status_code=400, detail="training_id requerido")
    if not isinstance(user_ids, list) or not [x for x in user_ids if str(x).strip()]:
        raise HTTPException(status_code=400, detail="user_ids requerido (lista)")

    user_ids = [str(x).strip() for x in user_ids if str(x).strip()]

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        # solo usuarios activos
        valid_users = []
        for uid in user_ids:
            u = _find_user(db, uid)
            if u and u.get("is_active", True):
                valid_users.append(str(uid))

        # ✅ preserva orden: deja los existentes y agrega nuevos al final (sin set->list que desordena)
        invited_list = [str(x) for x in (t.get("invited_user_ids") or [])]
        invited_set = set(invited_list)

        before = len(invited_list)
        for uid in valid_users:
            if uid not in invited_set:
                invited_list.append(uid)
                invited_set.add(uid)

        t["invited_user_ids"] = invited_list
        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_users_invited", actor.get("id"), {
            "training_id": training_id,
            "added": max(0, len(invited_list) - before),
            "requested": len(user_ids),
            "valid": len(valid_users),
        })
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok", "invited_count": len(invited_list)})


@router.post("/admin/trainings/uninvite")
async def admin_uninvite_users(request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    training_id = (data.get("training_id") or "").strip()
    user_ids = data.get("user_ids") or []

    if not training_id:
        raise HTTPException(status_code=400, detail="training_id requerido")
    if not isinstance(user_ids, list) or not [x for x in user_ids if str(x).strip()]:
        raise HTTPException(status_code=400, detail="user_ids requerido (lista)")

    user_ids_set = set(str(x).strip() for x in user_ids if str(x).strip())

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        invited = [str(x) for x in (t.get("invited_user_ids") or [])]
        before = len(invited)

        invited = [x for x in invited if x not in user_ids_set]
        t["invited_user_ids"] = invited

        # borrar asistencia de desinvitados
        att = []
        removed_att = 0
        for a in (t.get("attendance") or []):
            if str(a.get("user_id")) in user_ids_set:
                removed_att += 1
            else:
                att.append(a)
        t["attendance"] = att

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_users_uninvited", actor.get("id"), {
            "training_id": training_id,
            "removed": max(0, before - len(invited)),
            "attendance_removed": removed_att,
        })
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok"})


# ============================================================
# ADMIN: materiales (adjuntos)
# ============================================================
@router.post("/admin/trainings/{training_id}/materials")
async def admin_upload_material(training_id: str, request: Request, file: UploadFile = File(...)):
    actor = require_admin(request)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        meta = _save_attachment(file, actor.get("id"))
        t.setdefault("materials", [])
        t["materials"].insert(0, meta)

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_material_added", actor.get("id"), {"training_id": training_id, "attachment_id": meta["id"]})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok", "attachment": meta})


@router.post("/admin/trainings/{training_id}/materials/delete")
async def admin_delete_material(training_id: str, request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    attachment_id = (data.get("attachment_id") or "").strip()
    if not attachment_id:
        raise HTTPException(status_code=400, detail="attachment_id requerido")

    deleted = None

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        kept = []
        for a in (t.get("materials") or []):
            if a.get("id") == attachment_id:
                deleted = a
            else:
                kept.append(a)
        if not deleted:
            raise HTTPException(status_code=404, detail="Adjunto no existe")

        t["materials"] = kept
        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_material_deleted", actor.get("id"), {"training_id": training_id, "attachment_id": attachment_id})
        _write_json_file_nolock(DB_FILE, db)

    if deleted and deleted.get("filename"):
        _delete_attachment_file_silent(deleted.get("filename"))

    return JSONResponse({"status": "ok"})


# ============================================================
# ADMIN: reporte (texto + adjuntos)
# ============================================================
@router.post("/admin/trainings/{training_id}/report/text")
async def admin_set_report_text(training_id: str, request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    text = (data.get("text") or "").strip()
    if len(text) > 20000:
        raise HTTPException(status_code=400, detail="Reporte demasiado largo")

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        rep = t.get("report") or {"text": "", "attachments": [], "created_at": 0.0, "created_by": ""}
        rep["text"] = text
        rep["created_at"] = _now_ts()
        rep["created_by"] = actor.get("id")
        if not isinstance(rep.get("attachments"), list):
            rep["attachments"] = []
        t["report"] = rep

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_report_text_set", actor.get("id"), {"training_id": training_id})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok"})


@router.post("/admin/trainings/{training_id}/report/attachments")
async def admin_upload_report_attachment(training_id: str, request: Request, file: UploadFile = File(...)):
    actor = require_admin(request)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        meta = _save_attachment(file, actor.get("id"))

        rep = t.get("report") or {"text": "", "attachments": [], "created_at": 0.0, "created_by": ""}
        if not isinstance(rep.get("attachments"), list):
            rep["attachments"] = []
        rep["attachments"].insert(0, meta)
        rep["created_at"] = _now_ts()
        rep["created_by"] = actor.get("id")
        t["report"] = rep

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_report_attachment_added", actor.get("id"), {"training_id": training_id, "attachment_id": meta["id"]})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok", "attachment": meta})


@router.post("/admin/trainings/{training_id}/report/attachments/delete")
async def admin_delete_report_attachment(training_id: str, request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    attachment_id = (data.get("attachment_id") or "").strip()
    if not attachment_id:
        raise HTTPException(status_code=400, detail="attachment_id requerido")

    deleted = None

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        rep = t.get("report") or {"text": "", "attachments": [], "created_at": 0.0, "created_by": ""}
        kept = []
        for a in (rep.get("attachments") or []):
            if a.get("id") == attachment_id:
                deleted = a
            else:
                kept.append(a)
        if not deleted:
            raise HTTPException(status_code=404, detail="Adjunto no existe")

        rep["attachments"] = kept
        t["report"] = rep

        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_report_attachment_deleted", actor.get("id"), {"training_id": training_id, "attachment_id": attachment_id})
        _write_json_file_nolock(DB_FILE, db)

    if deleted and deleted.get("filename"):
        _delete_attachment_file_silent(deleted.get("filename"))

    return JSONResponse({"status": "ok"})


# ============================================================
# ADMIN: código asistencia (rotar/activar)
# ============================================================
@router.post("/admin/trainings/{training_id}/attendance_code/rotate")
async def admin_rotate_attendance_code(training_id: str, request: Request, data: dict = Body(default={})):
    actor = require_admin(request)
    length = int((data or {}).get("length", 6) or 6)

    plain_code = _make_attendance_code(length=length)
    salt_hex, hash_hex = _hash_code(plain_code)

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        t["attendance_code_salt"] = salt_hex
        t["attendance_code_hash"] = hash_hex
        t["attendance_code_enabled"] = True
        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_attendance_code_rotated", actor.get("id"), {"training_id": training_id})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok", "attendance_code": plain_code})


@router.post("/admin/trainings/{training_id}/attendance_code/enabled")
async def admin_set_attendance_code_enabled(training_id: str, request: Request, data: dict = Body(...)):
    actor = require_admin(request)
    enabled = bool(data.get("enabled", True))

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)

        t = _find_training(db, training_id)
        if not t:
            raise HTTPException(status_code=404, detail="Capacitación no existe")
        _ensure_training_defaults(t)

        t["attendance_code_enabled"] = enabled
        t["updated_at"] = _now_ts()
        t["updated_by"] = actor.get("id")

        _audit(db, "training_attendance_code_enabled_set", actor.get("id"), {"training_id": training_id, "enabled": enabled})
        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({"status": "ok"})


# ============================================================
# ADMIN: reportes de asistencia (JSON)
# ============================================================
@router.get("/admin/trainings/{training_id}/attendance")
async def admin_get_attendance(training_id: str, request: Request):
    _ = require_admin(request)
    db = load_db()

    t = _find_training(db, training_id)
    if not t:
        raise HTTPException(status_code=404, detail="Capacitación no existe")
    _ensure_training_defaults(t)

    by_id = {u.get("id"): u for u in (db.get("users") or [])}

    invited_ids = [str(x) for x in (t.get("invited_user_ids") or [])]
    invited = []
    for uid in invited_ids:
        u = by_id.get(uid)
        invited.append({
            "user_id": uid,
            "display_name": (u.get("display_name") if u else ""),
            "username": (u.get("username") if u else ""),
            "role": (u.get("role") if u else ""),
            "position": (u.get("position") if u else ""),
            "site_name": (u.get("site_name") if u else ""),
        })

    att = list(t.get("attendance") or [])
    for a in att:
        u = by_id.get(a.get("user_id"))
        a["display_name"] = (u.get("display_name") if u else "")
        a["username"] = (u.get("username") if u else "")
        a["site_name"] = (u.get("site_name") if u else "")

    return JSONResponse({
        "training": {
            "id": t.get("id"),
            "title": t.get("title"),
            "status": t.get("status"),
            "start_ts": t.get("start_ts"),
            "end_ts": t.get("end_ts"),
        },
        "invited_count": len(invited_ids),
        "attendance_count": len({a.get("user_id") for a in att if a.get("user_id")}),
        "invited": invited,
        "attendance": att,
    })


# ============================================================
# ADMIN: sync + users
# ============================================================
@router.post("/admin/sync_users")
async def admin_sync_users(request: Request):
    _ = require_admin(request)
    sync = sync_users_if_stale(force=True)
    return JSONResponse({"sync": sync})


@router.get("/admin/users")
async def admin_users(request: Request):
    _ = require_admin(request)
    db = load_db()
    users = db.get("users") or []

    safe = []
    for u in users:
        safe.append({
            "id": u.get("id"),
            "username": u.get("username"),
            "display_name": u.get("display_name"),
            "role": u.get("role"),
            "role_locked": bool(u.get("role_locked", False)),
            "is_active": u.get("is_active", True),
            "dni": u.get("dni"),
            "gender": u.get("gender"),
            "position": u.get("position"),
            "site_name": u.get("site_name"),
            "external_id": u.get("external_id"),
            "created_at": u.get("created_at"),
            "created_by": u.get("created_by"),
        })
    return JSONResponse({"users": safe})


@router.post("/admin/users/set_role")
async def admin_set_user_role(request: Request, data: dict = Body(...)):
    actor = require_admin(request)

    user_id = (data.get("user_id") or "").strip()
    username = (data.get("username") or "").strip()
    new_role = _normalize_role(data.get("role") or "")
    lock_role = bool(data.get("lock_role", True))

    if new_role not in ("ADMIN", "MANAGER", "EMPLEADO"):
        raise HTTPException(status_code=400, detail="role inválido (ADMIN/MANAGER/EMPLEADO)")

    if not user_id and not username:
        raise HTTPException(status_code=400, detail="user_id o username requerido")

    with FileLock(str(LOCK_FILE)):
        raw = _read_json_file_nolock(DB_FILE, {})
        db = _ensure_db_schema(raw)
        _bootstrap_admin_if_needed(db)

        u = _find_user(db, user_id) if user_id else _find_user_by_username(db, username)
        if not u:
            raise HTTPException(status_code=404, detail="Usuario no existe")

        old_role = _normalize_role(u.get("role") or "EMPLEADO")
        was_admin = _is_admin(u)

        if was_admin and new_role not in ("ADMIN", "MANAGER"):
            if _count_admins(db) <= 1:
                raise HTTPException(status_code=400, detail="No puedes degradar al último ADMIN/MANAGER activo")

        u["role"] = new_role
        u["position"] = u.get("position") or new_role
        u["role_locked"] = lock_role

        if new_role in ("ADMIN", "MANAGER"):
            u["is_active"] = True

        sessions = db.get("sessions") or {}
        to_del = [sid for sid, s in sessions.items() if s.get("user_id") == u.get("id")]
        for sid in to_del:
            sessions.pop(sid, None)
        db["sessions"] = sessions

        _audit(db, "admin_user_role_changed", actor.get("id", "unknown"), {
            "target_user_id": u.get("id"),
            "target_username": u.get("username"),
            "old_role": old_role,
            "new_role": new_role,
            "role_locked": lock_role,
            "sessions_invalidated": len(to_del),
        })

        _write_json_file_nolock(DB_FILE, db)

    return JSONResponse({
        "status": "ok",
        "user": {
            "id": u.get("id"),
            "username": u.get("username"),
            "display_name": u.get("display_name"),
            "role": u.get("role"),
            "role_locked": u.get("role_locked", False),
            "is_active": u.get("is_active", True),
        }
    })


# ============================================================
# (Opcional) Página admin manager (HTML)
# ============================================================
@router.get("/admin/manager", response_class=HTMLResponse)
async def admin_manager_page(request: Request):
    sync_users_if_stale(force=False)

    user = _get_current_user(request)
    if not user:
        return RedirectResponse(url="/capacitaciones/login", status_code=302)
    if not _is_admin(user):
        raise HTTPException(status_code=403, detail="Solo admin")

    db = load_db()
    trainings = db.get("trainings") or []
    trainings = list(trainings)
    trainings.sort(key=lambda t: float(t.get("start_ts", 0) or 0))

    users = [u for u in (db.get("users") or []) if u.get("is_active", True) and not _is_admin(u)]
    users.sort(key=lambda u: (str(u.get("site_name") or ""), str(u.get("display_name") or ""), str(u.get("username") or "")))

    return templates.TemplateResponse("admin_manager.html", {
        "request": request,
        "user": user,
        "trainings": trainings,
        "users": users,
    })
