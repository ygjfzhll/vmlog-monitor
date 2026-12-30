from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import hashlib
import json
import queue
import secrets
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pymysql
from pymysql.cursors import DictCursor

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.yaml"
WEB_PATH = ROOT / "web" / "index.html"

STORM_WINDOW_SEC = 10
STORM_LIMIT = 30
STORM_PAUSE_SEC = 600
MSG_LIMIT = 8000
ALERT_HISTORY = 100



def strip_comment(line):
    quote = None
    kept = []
    for char in line:
        if char in ('"', "'") and quote in (None, char):
            quote = None if quote else char
        if char == '#' and quote is None:
            break
        kept.append(char)
    return ''.join(kept).rstrip()


def load_config():
    cfg = {"victorialogs": {}, "feishu": {}, "mysql": {}, "server": {}}
    section = None
    text = CONFIG_PATH.read_text(encoding="utf-8-sig")
    for raw in text.splitlines():
        line = strip_comment(raw)
        if not line.strip():
            continue
        if not line.startswith(" ") and line.endswith(":"):
            section = line[:-1].strip()
            cfg.setdefault(section, {})
            continue
        if section and ":" in line:
            key, value = line.strip().split(":", 1)
            cfg[section][key.strip()] = value.strip().strip('"').strip("'")
    cfg["server"].setdefault("host", "127.0.0.1")
    cfg["server"].setdefault("port", "8787")
    return cfg


def logsql_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'





def log_time_epoch(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        moment = datetime.fromisoformat(normalized)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=ZoneInfo("UTC"))
        return moment.timestamp()
    except ValueError:
        return None


def format_log_time(value):
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        moment = datetime.fromisoformat(normalized)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=ZoneInfo("UTC"))
        return moment.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return text


def mask_text(value):
    value = re.sub(r"(?<!\d)1[3-9]\d{9}(?!\d)", "***", value)
    value = re.sub(r"(?i)(token|password|passwd|secret|authorization)(\s*[:=]\s*)(\S+)", r"\1\2***", value)
    return value



def hash_password(password):
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return f"{salt}${digest}"


def verify_password(password, stored):
    salt, digest = stored.split("$", 1)
    check = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()
    return secrets.compare_digest(check, digest)


def should_watch(rule):
    return bool(rule.get("enabled")) and not rule.get("paused")



def namespace_list(value):
    if isinstance(value, list):
        items = value
    else:
        items = re.split(r"[\n,，]+", str(value or ""))
    result = []
    for item in items:
        name = str(item).strip()
        if name and name not in result:
            result.append(name)
    return result


def container_groups(rule):
    grouped = {name: [] for name in namespace_list(rule.get("namespace"))}
    plain = []
    for item in rule.get("containers") or []:
        text = str(item).strip()
        if not text:
            continue
        if "/" in text:
            namespace, container = text.split("/", 1)
            namespace = namespace.strip()
            container = container.strip()
            if namespace and container:
                grouped.setdefault(namespace, []).append(container)
        else:
            plain.append(text)
    for namespace in list(grouped):
        for container in plain:
            if container not in grouped[namespace]:
                grouped[namespace].append(container)
    return grouped


def keyword_clause(keyword):
    if re.fullmatch(r"[A-Za-z0-9_]+", keyword or ""):
        forms = [f"[{keyword}]", f" {keyword} ", f"{keyword}:", f"={keyword}", f"{keyword}]"]
        return "(" + " OR ".join("i(%s)" % logsql_quote(item) for item in forms) + ")"
    return "i(%s)" % logsql_quote(keyword)


def keyword_in_message(message, keyword):
    folded = str(message or "").lower()
    needle = str(keyword or "").lower()
    if not needle or needle not in folded:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_]+", keyword or ""):
        return True
    for match in re.finditer(re.escape(needle), folded):
        start, end = match.span()
        before = folded[start - 1] if start else ""
        after = folded[end] if end < len(folded) else ""
        if before.isalnum() or before == "_" or after.isalnum() or after == "_":
            continue
        if before == '"' and after == '"':
            continue
        return True
    return False


def brief_log(message, limit=160):
    line = " ".join(str(message or "").split())
    if len(line) <= limit:
        return line
    return line[:limit] + "…"


def scope_key(rule, entry):
    if rule.get("deploy_mode") == "host":
        return str((entry or {}).get("host") or "未识别主机")[:80]
    return str((entry or {}).get("namespace") or "未识别命名空间")[:80]


def scope_floor(known, default_cursor, now, backfill_sec=0):
    base = known if known else (default_cursor or now + 5)
    if backfill_sec:
        return min(base, now - backfill_sec)
    return base


def shard_rules(rule, size=8):
    names = namespace_list(rule.get("namespace"))
    if rule.get("deploy_mode") != "host" or len(names) <= size:
        return [rule]
    shards = []
    for start in range(0, len(names), size):
        chosen = names[start:start + size]
        part = dict(rule)
        part["namespace"] = chosen
        chosen_set = set(chosen)
        containers = []
        for item in rule.get("containers") or []:
            text = str(item)
            if "/" in text:
                host, _container = text.split("/", 1)
                if host.strip() in chosen_set:
                    containers.append(item)
            else:
                containers.append(item)
        part["containers"] = containers
        part["shard"] = "%s-%s" % (start + 1, start + len(chosen))
        shards.append(part)
    return shards


def combine_worker_state(raw):
    if not raw:
        return {"state": "stopped", "last_error": "", "matched": 0, "container_hits": {}, "last_match": None}
    group = raw if isinstance(raw, list) else [raw]
    states = [item.public_state() for item in group]
    if any(item["state"] == "reconnecting" for item in states):
        state = "reconnecting"
    elif any(item["state"] == "running" for item in states):
        state = "running"
    else:
        state = states[0]["state"]
    errors = []
    for item in states:
        if item.get("last_error") and item["last_error"] not in errors:
            errors.append(item["last_error"])
    hits = {}
    for item in states:
        for name, count in (item.get("container_hits") or {}).items():
            hits[name] = hits.get(name, 0) + count
    last_values = [item.get("last_match") or 0 for item in states]
    last_match = max(last_values) if last_values else 0
    return {
        "state": state,
        "last_error": "；".join(errors)[:240],
        "matched": sum(item.get("matched") or 0 for item in states),
        "container_hits": hits,
        "last_match": last_match or None,
    }


def should_alert_quiet(last_sent, now, interval=1800):
    return not last_sent or now - last_sent >= interval


def monitoring_state(exc, source_alive):
    text = str(exc)[:240]
    query_failed = text.startswith("查询失败") or isinstance(exc, urllib.error.HTTPError)
    if query_failed or not source_alive:
        return "reconnecting", text or "日志查询失败"
    return "running", ""


def extract_duration(message, field):
    field = str(field or "durationMs").strip()
    text = str(message or "")
    if not field or not text:
        return None
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and field in obj:
            value = obj[field]
            if isinstance(value, bool):
                return None
            if isinstance(value, (int, float)):
                return int(value)
            if isinstance(value, str) and value.strip().isdigit():
                return int(value.strip())
    except (ValueError, TypeError):
        pass
    match = re.search(re.escape(field) + r"\"?\s*[=:]\s*\"?(\d+)", text)
    return int(match.group(1)) if match else None


def sql_should_write(duration, condition, threshold):
    if condition == "threshold":
        return duration is not None and duration >= int(threshold or 0)
    if condition == "exists":
        return duration is not None
    return True


def sql_snippet(message, keywords):
    text = str(message or "")
    try:
        obj = json.loads(text)
        if isinstance(obj, dict) and isinstance(obj.get("msg"), str):
            text = obj["msg"]
    except (ValueError, TypeError):
        pass
    folded = text.lower()
    for keyword in keywords or []:
        needle = str(keyword).lower()
        pos = folded.find(needle)
        if pos >= 0:
            return text[pos + len(needle):][:2000].strip()
    return text[:2000]


def build_query(rule):
    field = "host" if rule.get("deploy_mode") == "host" else "namespace"
    groups = container_groups(rule)
    parts = []
    for namespace, containers in groups.items():
        if containers:
            pattern = "|".join(re.escape(item) for item in containers)
            parts.append("{%s=%s,container_name=~%s}" % (field, logsql_quote(namespace), logsql_quote(pattern)))
        else:
            parts.append("{%s=%s}" % (field, logsql_quote(namespace)))
    selector = " OR ".join(parts) if parts else "*"
    words = " OR ".join(keyword_clause(item) for item in rule["keywords"])
    excludes = rule.get("exclude_keywords") or []
    if excludes:
        words = "(" + words + ") AND NOT (" + " OR ".join(keyword_clause(item) for item in excludes) + ")"
    if rule.get("sql_collect") and rule.get("sql_keywords"):
        sql_words = " OR ".join(keyword_clause(item) for item in rule["sql_keywords"])
        words = "(" + words + ") OR (" + sql_words + ")"
    return selector + " (" + words + ") | fields _time,_stream_id,_msg,kubernetes.pod_name,container_name,namespace,host"


DEFAULT_SYSTEM_TITLE = "九州文化日志实时告警系统"


class Store:
    def __init__(self, mysql_cfg):
        self.cfg = mysql_cfg
        self._ensure_schema()

    def connect(self):
        return pymysql.connect(
            host=self.cfg.get("host", "127.0.0.1"),
            port=int(self.cfg.get("port", "3306")),
            user=self.cfg["user"],
            password=self.cfg.get("password", ""),
            database=self.cfg["database"],
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=True,
        )

    def _ensure_schema(self):
        database = self.cfg["database"]
        bootstrap = pymysql.connect(
            host=self.cfg.get("host", "127.0.0.1"),
            port=int(self.cfg.get("port", "3306")),
            user=self.cfg["user"],
            password=self.cfg.get("password", ""),
            charset="utf8mb4",
            autocommit=True,
        )
        try:
            with bootstrap.cursor() as cursor:
                cursor.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{database}` DEFAULT CHARACTER SET utf8mb4"
                )
        finally:
            bootstrap.close()
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rules (
                        id VARCHAR(32) PRIMARY KEY,
                        name VARCHAR(80) NOT NULL,
                        namespace_name VARCHAR(80) NOT NULL,
                        containers TEXT NOT NULL,
                        keywords TEXT NOT NULL,
                        cooldown_sec INT NOT NULL,
                        enabled TINYINT NOT NULL,
                        webhook VARCHAR(300) NOT NULL DEFAULT '',
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
                    )
                    """
                )
                self._ensure_column(cursor, "rules", "webhook", "VARCHAR(300) NOT NULL DEFAULT ''")
                self._ensure_column(cursor, "rules", "matched_count", "BIGINT NOT NULL DEFAULT 0")
                self._ensure_column(cursor, "rules", "paused", "TINYINT NOT NULL DEFAULT 0")
                self._ensure_column(cursor, "rules", "source_id", "VARCHAR(32) NOT NULL DEFAULT ''")
                self._ensure_column(cursor, "rules", "webhook_id", "VARCHAR(32) NOT NULL DEFAULT ''")
                self._ensure_column(cursor, "rules", "exclude_keywords", "TEXT NULL")
                self._ensure_column(cursor, "rules", "tail_cursor_ms", "BIGINT NOT NULL DEFAULT 0")
                self._ensure_column(cursor, "rules", "deploy_mode", "VARCHAR(20) NOT NULL DEFAULT 'kubernetes'")
                self._ensure_column(cursor, "rules", "sql_collect", "TINYINT NOT NULL DEFAULT 0")
                self._ensure_column(cursor, "rules", "sql_keywords", "TEXT NULL")
                self._ensure_column(cursor, "rules", "sql_duration_field", "VARCHAR(40) NOT NULL DEFAULT 'durationMs'")
                self._ensure_column(cursor, "rules", "sql_condition", "VARCHAR(20) NOT NULL DEFAULT 'all'")
                self._ensure_column(cursor, "rules", "sql_threshold_ms", "INT NOT NULL DEFAULT 0")
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS tail_cursors (
                        rule_id VARCHAR(32) NOT NULL,
                        scope_key VARCHAR(80) NOT NULL,
                        cursor_ms BIGINT NOT NULL DEFAULT 0,
                        PRIMARY KEY (rule_id, scope_key)
                    )
                    """
                )
                self._ensure_column(cursor, "alerts", "retry_count", "INT NOT NULL DEFAULT 0")
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS settings (
                        name VARCHAR(40) PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                cursor.execute("ALTER TABLE rules MODIFY namespace_name TEXT NOT NULL")
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS webhooks (
                        id VARCHAR(32) PRIMARY KEY,
                        name VARCHAR(80) NOT NULL,
                        hook_url VARCHAR(300) NOT NULL
                    )
                    """
                )
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS log_sources (
                        id VARCHAR(32) PRIMARY KEY,
                        name VARCHAR(80) NOT NULL,
                        base_url VARCHAR(300) NOT NULL,
                        account_id VARCHAR(20) NOT NULL DEFAULT '1',
                        project_id VARCHAR(20) NOT NULL DEFAULT '1'
                    )
                    """
                )
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id BIGINT PRIMARY KEY AUTO_INCREMENT,
                        created_at DATETIME NOT NULL,
                        project VARCHAR(80) NOT NULL,
                        keyword_text VARCHAR(80) NOT NULL,
                        namespace_name VARCHAR(80) NULL,
                        container_name VARCHAR(80) NULL,
                        pod_name VARCHAR(160) NULL,
                        log_time VARCHAR(40) NULL,
                        message TEXT NULL,
                        delivered TINYINT NOT NULL,
                        error_text VARCHAR(300) NULL,
                        body TEXT NULL,
                        rule_id VARCHAR(32) NOT NULL DEFAULT '',
                        INDEX idx_alerts_created (created_at),
                        INDEX idx_alerts_project_created (project, created_at),
                        INDEX idx_alerts_rule (rule_id, id)
                    )
                    """
                )
                self._ensure_column(cursor, "alerts", "rule_id", "VARCHAR(32) NOT NULL DEFAULT ''")
                self._ensure_index(cursor, "alerts", "idx_alerts_project_created", "project, created_at")
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS container_hits (
                        rule_id VARCHAR(32) NOT NULL,
                        container_name VARCHAR(120) NOT NULL,
                        hit_count BIGINT NOT NULL DEFAULT 0,
                        PRIMARY KEY (rule_id, container_name)
                    )
                    """
                )

                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id VARCHAR(32) PRIMARY KEY,
                        username VARCHAR(40) NOT NULL UNIQUE,
                        display_name VARCHAR(40) NOT NULL,
                        password_hash VARCHAR(200) NOT NULL,
                        is_admin TINYINT NOT NULL DEFAULT 0,
                        enabled TINYINT NOT NULL DEFAULT 1,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS project_members (
                        user_id VARCHAR(32) NOT NULL,
                        rule_id VARCHAR(32) NOT NULL,
                        PRIMARY KEY (user_id, rule_id)
                    )
                    """
                )
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id BIGINT PRIMARY KEY AUTO_INCREMENT,
                        created_at DATETIME NOT NULL,
                        user_name VARCHAR(40) NOT NULL,
                        action_name VARCHAR(40) NOT NULL,
                        rule_id VARCHAR(32) NOT NULL DEFAULT '',
                        detail VARCHAR(300) NOT NULL DEFAULT ''
                    )
                    """
                )
                cursor.execute(
                    """
                    UPDATE alerts a
                    JOIN rules r ON a.project = r.name
                    SET a.rule_id = r.id
                    WHERE a.rule_id = ''
                    """
                )


    @staticmethod
    def _ensure_column(cursor, table, column, definition):
        cursor.execute(f"SHOW COLUMNS FROM {table} LIKE %s", (column,))
        if cursor.fetchone() is None:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    @staticmethod
    def _ensure_index(cursor, table, name, columns):
        cursor.execute(f"SHOW INDEX FROM {table} WHERE Key_name=%s", (name,))
        if cursor.fetchone() is None:
            cursor.execute(f"ALTER TABLE {table} ADD INDEX {name} ({columns})")




    def ensure_default_source(self, url, account_id, project_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT id FROM log_sources LIMIT 1")
                row = cursor.fetchone()
                if row:
                    source_id = row["id"]
                else:
                    source_id = "default"
                    cursor.execute(
                        "INSERT INTO log_sources (id, name, base_url, account_id, project_id) VALUES (%s, %s, %s, %s, %s)",
                        (source_id, "默认日志源", url or "http://127.0.0.1:9428", account_id or "1", project_id or "1"),
                    )
                cursor.execute("UPDATE rules SET source_id=%s WHERE source_id=''", (source_id,))
        return source_id

    def list_sources(self):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT id, name, base_url, account_id, project_id FROM log_sources ORDER BY name, id")
                return list(cursor.fetchall())

    def save_source(self, source):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO log_sources (id, name, base_url, account_id, project_id)
                    VALUES (%s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE name=VALUES(name), base_url=VALUES(base_url),
                        account_id=VALUES(account_id), project_id=VALUES(project_id)
                    """,
                    (source["id"], source["name"], source["url"], source["account_id"], source["project_id"]),
                )

    def delete_source(self, source_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total FROM rules WHERE source_id=%s", (source_id,))
                if cursor.fetchone()["total"]:
                    raise ValueError("还有项目在使用这个日志源")
                cursor.execute("SELECT COUNT(*) AS total FROM log_sources")
                if cursor.fetchone()["total"] <= 1:
                    raise ValueError("至少保留一个日志源")
                cursor.execute("DELETE FROM log_sources WHERE id=%s", (source_id,))


    def list_webhooks(self):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT id, name, hook_url FROM webhooks ORDER BY name, id")
                return list(cursor.fetchall())

    def save_webhook(self, item):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO webhooks (id, name, hook_url) VALUES (%s, %s, %s)
                    ON DUPLICATE KEY UPDATE name=VALUES(name), hook_url=VALUES(hook_url)
                    """,
                    (item["id"], item["name"], item["url"]),
                )
                cursor.execute("UPDATE rules SET webhook=%s WHERE webhook_id=%s", (item["url"], item["id"]))

    def delete_webhook(self, webhook_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total FROM rules WHERE webhook_id=%s", (webhook_id,))
                if cursor.fetchone()["total"]:
                    raise ValueError("还有项目在使用这个 Webhook")
                cursor.execute("DELETE FROM webhooks WHERE id=%s", (webhook_id,))

    def get_setting(self, name, default=""):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT value FROM settings WHERE name=%s", (name,))
                row = cursor.fetchone()
        return row["value"] if row and row["value"] else default

    def set_setting(self, name, value):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO settings (name, value) VALUES (%s, %s)
                    ON DUPLICATE KEY UPDATE value=VALUES(value)
                    """,
                    (name, value),
                )

    def ensure_admin(self, username, password):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total FROM users")
                if cursor.fetchone()["total"]:
                    return None
        generated = False
        if not password:
            password = secrets.token_urlsafe(9)
            generated = True
        self.create_user(username or "admin", "管理员", password, True, [])
        return password if generated else None

    def create_user(self, username, display_name, password, is_admin, rule_ids):
        user_id = str(int(time.time() * 1000))
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO users (id, username, display_name, password_hash, is_admin, enabled)
                    VALUES (%s, %s, %s, %s, %s, 1)
                    """,
                    (user_id, username, display_name, hash_password(password), 1 if is_admin else 0),
                )
        self.set_membership(user_id, rule_ids)
        return user_id

    def update_user(self, user_id, display_name, is_admin, enabled, rule_ids):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    UPDATE users SET display_name=%s, is_admin=%s, enabled=%s WHERE id=%s
                    """,
                    (display_name, 1 if is_admin else 0, 1 if enabled else 0, user_id),
                )
        self.set_membership(user_id, rule_ids)

    def set_password(self, user_id, password):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("UPDATE users SET password_hash=%s WHERE id=%s", (hash_password(password), user_id))

    def set_membership(self, user_id, rule_ids):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM project_members WHERE user_id=%s", (user_id,))
                for rule_id in rule_ids:
                    cursor.execute(
                        "INSERT IGNORE INTO project_members (user_id, rule_id) VALUES (%s, %s)",
                        (user_id, rule_id),
                    )


    def set_rule_members(self, rule_id, user_ids):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM project_members WHERE rule_id=%s", (rule_id,))
                for user_id in user_ids:
                    cursor.execute(
                        "INSERT IGNORE INTO project_members (user_id, rule_id) VALUES (%s, %s)",
                        (user_id, rule_id),
                    )


    def delete_user(self, user_id):
        users = self.list_users()
        target = next((user for user in users if user["id"] == user_id), None)
        if not target:
            raise ValueError("用户不存在")
        if target["is_admin"] and sum(1 for user in users if user["is_admin"]) <= 1:
            raise ValueError("至少保留一个管理员")
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM project_members WHERE user_id=%s", (user_id,))
                cursor.execute("DELETE FROM users WHERE id=%s", (user_id,))

    def list_users(self):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT id, username, display_name, is_admin, enabled FROM users ORDER BY created_at, id"
                )
                users = cursor.fetchall()
                cursor.execute("SELECT user_id, rule_id FROM project_members")
                grouped = {}
                for row in cursor.fetchall():
                    grouped.setdefault(row["user_id"], []).append(row["rule_id"])
        result = []
        for user in users:
            result.append({
                "id": user["id"],
                "username": user["username"],
                "display_name": user["display_name"],
                "is_admin": bool(user["is_admin"]),
                "enabled": bool(user["enabled"]),
                "rule_ids": grouped.get(user["id"], []),
            })
        return result

    def authenticate(self, username, password):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT id, username, display_name, password_hash, is_admin, enabled FROM users WHERE username=%s",
                    (username,),
                )
                user = cursor.fetchone()
        if not user or not user["enabled"] or not verify_password(password, user["password_hash"]):
            return None
        return {
            "id": user["id"],
            "username": user["username"],
            "display_name": user["display_name"],
            "is_admin": bool(user["is_admin"]),
        }

    def member_rule_ids(self, user_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT rule_id FROM project_members WHERE user_id=%s", (user_id,))
                return {row["rule_id"] for row in cursor.fetchall()}

    def audit(self, user_name, action, rule_id="", detail=""):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO audit_logs (created_at, user_name, action_name, rule_id, detail)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (time.strftime("%Y-%m-%d %H:%M:%S"), user_name, action, rule_id or "", detail[:300]),
                )


    def list_rules(self):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT id, name, namespace_name, containers, keywords, exclude_keywords, cooldown_sec, enabled, webhook, matched_count, paused, source_id, webhook_id, tail_cursor_ms, deploy_mode, sql_collect, sql_keywords, sql_duration_field, sql_condition, sql_threshold_ms
                    FROM rules ORDER BY updated_at DESC, id DESC
                    """
                )
                rules = [self._rule_from_row(row) for row in cursor.fetchall()]
        hits = self.container_hit_map()
        sources = {item["id"]: item for item in self.list_sources()}
        hooks = {item["id"]: item for item in self.list_webhooks()}
        for rule in rules:
            rule["container_hits"] = hits.get(rule["id"], {})
            source = sources.get(rule.get("source_id")) or {}
            rule["source_name"] = source.get("name") or ""
            rule["source_url"] = source.get("base_url") or ""
            rule["account_id"] = source.get("account_id") or "1"
            rule["project_id"] = source.get("project_id") or "1"
            hook = hooks.get(rule.get("webhook_id"))
            if hook:
                rule["webhook"] = hook.get("hook_url") or rule.get("webhook") or ""
                rule["webhook_name"] = hook.get("name") or ""
        return rules

    def save_rule(self, rule):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO rules (id, name, namespace_name, containers, keywords, exclude_keywords, cooldown_sec, enabled, webhook, webhook_id, paused, source_id, deploy_mode, sql_collect, sql_keywords, sql_duration_field, sql_condition, sql_threshold_ms)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        name=VALUES(name), namespace_name=VALUES(namespace_name),
                        containers=VALUES(containers), keywords=VALUES(keywords),
                        exclude_keywords=VALUES(exclude_keywords),
                        cooldown_sec=VALUES(cooldown_sec), enabled=VALUES(enabled),
                        webhook=VALUES(webhook),
                        webhook_id=VALUES(webhook_id),
                        paused=VALUES(paused),
                        source_id=VALUES(source_id),
                        deploy_mode=VALUES(deploy_mode),
                        sql_collect=VALUES(sql_collect),
                        sql_keywords=VALUES(sql_keywords),
                        sql_duration_field=VALUES(sql_duration_field),
                        sql_condition=VALUES(sql_condition),
                        sql_threshold_ms=VALUES(sql_threshold_ms)
                    """,
                    (
                        rule["id"], rule["name"], json.dumps(namespace_list(rule.get("namespace")), ensure_ascii=False),
                        json.dumps(rule["containers"], ensure_ascii=False),
                        json.dumps(rule["keywords"], ensure_ascii=False),
                        json.dumps(rule.get("exclude_keywords") or [], ensure_ascii=False),
                        rule["cooldown_sec"], 1 if rule["enabled"] else 0,
                        rule.get("webhook", ""),
                        rule.get("webhook_id") or "",
                        1 if rule.get("paused") else 0,
                        rule.get("source_id") or "",
                        rule.get("deploy_mode") or "kubernetes",
                        1 if rule.get("sql_collect") else 0,
                        json.dumps(rule.get("sql_keywords") or ["sql="], ensure_ascii=False),
                        rule.get("sql_duration_field") or "durationMs",
                        rule.get("sql_condition") or "all",
                        int(rule.get("sql_threshold_ms") or 0),
                    ),
                )

    def delete_rule(self, rule_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("DELETE FROM rules WHERE id=%s", (rule_id,))
                cursor.execute("DELETE FROM project_members WHERE rule_id=%s", (rule_id,))

    def insert_alert(self, alert):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO alerts (
                        created_at, project, keyword_text, namespace_name, container_name,
                        pod_name, log_time, message, delivered, error_text, body, rule_id
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        alert["created_at"], alert["project"], alert["keyword"],
                        alert.get("namespace"), alert.get("container"), alert.get("pod"),
                        alert.get("log_time"), alert.get("message"),
                        1 if alert["delivered"] else 0, alert.get("error") or None, alert["text"],
                        alert.get("rule_id") or "",
                    ),
                )
                return cursor.lastrowid

    def postgres_config(self):
        cfg = getattr(self, "pg_cfg", None) or {}
        if not cfg.get("host") or not cfg.get("user") or not cfg.get("database"):
            return None
        return cfg

    def pg_connect(self):
        import psycopg
        cfg = self.postgres_config()
        return psycopg.connect(
            host=cfg["host"],
            port=int(cfg.get("port") or 5432),
            user=cfg["user"],
            password=cfg.get("password") or "",
            dbname=cfg["database"],
            connect_timeout=5,
        )

    def ensure_postgres_alerts(self):
        if not self.postgres_config():
            return
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        id BIGSERIAL PRIMARY KEY,
                        created_at TIMESTAMP NOT NULL,
                        project VARCHAR(80) NOT NULL,
                        keyword_text VARCHAR(80) NOT NULL,
                        namespace_name VARCHAR(80),
                        container_name VARCHAR(80),
                        pod_name VARCHAR(160),
                        log_time VARCHAR(40),
                        message TEXT,
                        delivered SMALLINT NOT NULL,
                        error_text VARCHAR(300),
                        body TEXT,
                        rule_id VARCHAR(32) NOT NULL DEFAULT ''
                    )
                    """
                )
                comments = {
                    "id": "告警编号",
                    "created_at": "告警写入时间",
                    "project": "项目名称",
                    "keyword_text": "命中的关键字",
                    "namespace_name": "命名空间或主机名",
                    "container_name": "容器名称",
                    "pod_name": "Pod 或实例名称",
                    "log_time": "日志原始时间",
                    "message": "完整日志",
                    "delivered": "飞书是否发送成功，1 成功，0 失败",
                    "error_text": "飞书发送失败原因",
                    "body": "发给飞书的摘要",
                    "rule_id": "项目编号",
                }
                for column, comment in comments.items():
                    literal = "'" + comment.replace("'", "''") + "'"
                    cursor.execute("COMMENT ON COLUMN alerts.%s IS %s" % (column, literal))
                cursor.execute("COMMENT ON TABLE alerts IS '关键字命中后的告警记录'")
            conn.commit()

    def copy_alert_to_postgres(self, alert_id, alert):
        if not alert_id or not self.postgres_config():
            return
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO alerts (
                        created_at, project, keyword_text, namespace_name, container_name,
                        pod_name, log_time, message, delivered, error_text, body, rule_id
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        alert["created_at"], alert["project"], alert["keyword"],
                        alert.get("namespace"), alert.get("container"), alert.get("pod"),
                        alert.get("log_time"), alert.get("message"),
                        1 if alert["delivered"] else 0, alert.get("error") or None, alert["text"],
                        alert.get("rule_id") or "",
                    ),
                )
            conn.commit()

    def update_alert_postgres(self, alert_id, delivered, error):
        if not alert_id or not self.postgres_config():
            return
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "UPDATE alerts SET delivered=%s, error_text=%s WHERE id=%s",
                    (1 if delivered else 0, error, int(alert_id)),
                )
            conn.commit()

    def pending_retries(self):
        since = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT a.id, a.body, a.retry_count, r.webhook
                    FROM alerts a
                    JOIN rules r ON a.rule_id=r.id
                    WHERE a.delivered=0 AND a.retry_count<3 AND a.created_at>=%s AND r.webhook<>''
                    ORDER BY a.id LIMIT 20
                    """,
                    (since,),
                )
                return list(cursor.fetchall())

    def mark_delivered(self, alert_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("UPDATE alerts SET delivered=1, error_text=NULL WHERE id=%s", (alert_id,))
        try:
            self.update_alert_postgres(alert_id, True, None)
        except Exception as exc:
            print("同步 PostgreSQL 发送状态失败:", exc, flush=True)

    def bump_retry(self, alert_id, error):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "UPDATE alerts SET retry_count=retry_count+1, error_text=%s WHERE id=%s",
                    ((error or "")[:240], alert_id),
                )
        try:
            self.update_alert_postgres(alert_id, False, (error or "")[:240])
        except Exception as exc:
            print("同步 PostgreSQL 失败状态失败:", exc, flush=True)

    def ensure_sql_logs(self):
        if not self.postgres_config():
            return
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sql_logs (
                        id BIGSERIAL,
                        log_time TIMESTAMPTZ NOT NULL,
                        project_id VARCHAR(32) NOT NULL,
                        project VARCHAR(80) NOT NULL,
                        namespace VARCHAR(80) NOT NULL,
                        service VARCHAR(120) NOT NULL,
                        pod VARCHAR(160),
                        duration_ms INTEGER,
                        keyword_text VARCHAR(80),
                        sql_text TEXT,
                        message TEXT NOT NULL,
                        trace_id VARCHAR(64),
                        user_id VARCHAR(32),
                        ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                        PRIMARY KEY (id, log_time)
                    ) PARTITION BY RANGE (log_time)
                    """
                )
                cursor.execute("ALTER TABLE sql_logs ADD COLUMN IF NOT EXISTS keyword_text VARCHAR(80)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_sql_logs_scope ON sql_logs (namespace, service, log_time)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_sql_logs_slow ON sql_logs (log_time, duration_ms)")
                comments = {
                    "log_time": "日志时间",
                    "project_id": "项目编号",
                    "project": "项目名称",
                    "namespace": "命名空间",
                    "service": "服务名（容器名）",
                    "pod": "Pod 名称",
                    "duration_ms": "耗时毫秒，取不到为空",
                    "keyword_text": "命中的采集关键字",
                    "sql_text": "命中关键字之后的语句片段",
                    "message": "原始日志",
                    "trace_id": "链路编号",
                    "user_id": "用户编号",
                    "ingested_at": "入库时间",
                }
                for column, comment in comments.items():
                    literal = "'" + comment.replace("'", "''") + "'"
                    cursor.execute("COMMENT ON COLUMN sql_logs.%s IS %s" % (column, literal))
            conn.commit()

    def insert_sql_rows(self, rows):
        if not rows or not self.postgres_config():
            return
        days = sorted({row["log_time"].astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y%m%d") for row in rows})
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                for day in days:
                    start = datetime.strptime(day, "%Y%m%d").replace(tzinfo=ZoneInfo("Asia/Shanghai"))
                    end = start + timedelta(days=1)
                    cursor.execute(
                        "CREATE TABLE IF NOT EXISTS sql_logs_%s PARTITION OF sql_logs FOR VALUES FROM ('%s') TO ('%s')"
                        % (day, start.isoformat(), end.isoformat())
                    )
                cursor.executemany(
                    """
                    INSERT INTO sql_logs (log_time, project_id, project, namespace, service, pod,
                                          duration_ms, keyword_text, sql_text, message, trace_id, user_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    [
                        (
                            row["log_time"], row["project_id"], row["project"], row["namespace"],
                            row["service"], row["pod"], row["duration_ms"], row.get("keyword_text") or "", row["sql_text"],
                            row["message"], row["trace_id"], row["user_id"],
                        )
                        for row in rows
                    ],
                )
            conn.commit()

    def drop_sql_partitions(self, days):
        if not self.postgres_config():
            return
        cutoff = (datetime.now(ZoneInfo("Asia/Shanghai")) - timedelta(days=max(1, int(days)))).strftime("%Y%m%d")
        with self.pg_connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    SELECT c.relname FROM pg_inherits i
                    JOIN pg_class c ON c.oid = i.inhrelid
                    JOIN pg_class parent ON parent.oid = i.inhparent
                    WHERE parent.relname = 'sql_logs'
                    """
                )
                names = [row[0] for row in cursor.fetchall()]
                for name in names:
                    suffix = name.replace("sql_logs_", "")
                    if len(suffix) == 8 and suffix.isdigit() and suffix < cutoff:
                        cursor.execute("DROP TABLE IF EXISTS " + name)
            conn.commit()

    def save_tail_cursor(self, rule_id, cursor_ms):
        self.save_scope_cursor(rule_id, "*", cursor_ms)

    def load_scope_cursors(self, rule_id):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT scope_key, cursor_ms FROM tail_cursors WHERE rule_id=%s",
                    (rule_id,),
                )
                return {row["scope_key"]: int(row["cursor_ms"] or 0) / 1000 for row in cursor.fetchall()}

    def save_scope_cursor(self, rule_id, scope_key, cursor_ms):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO tail_cursors (rule_id, scope_key, cursor_ms)
                    VALUES (%s, %s, %s)
                    ON DUPLICATE KEY UPDATE cursor_ms=GREATEST(cursor_ms, VALUES(cursor_ms))
                    """,
                    (rule_id, (scope_key or "*")[:80], int(cursor_ms)),
                )

    def add_matches(self, rule_id, count, by_container=None):
        if count <= 0 and not by_container:
            return
        with self.connect() as conn:
            with conn.cursor() as cursor:
                if count > 0:
                    cursor.execute("UPDATE rules SET matched_count = matched_count + %s WHERE id=%s", (count, rule_id))
                for name, hits in (by_container or {}).items():
                    if hits <= 0:
                        continue
                    cursor.execute(
                        """
                        INSERT INTO container_hits (rule_id, container_name, hit_count)
                        VALUES (%s, %s, %s)
                        ON DUPLICATE KEY UPDATE hit_count = hit_count + VALUES(hit_count)
                        """,
                        (rule_id, name[:120], hits),
                    )

    def container_hit_map(self):
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT rule_id, container_name, hit_count FROM container_hits")
                grouped = {}
                for row in cursor.fetchall():
                    grouped.setdefault(row["rule_id"], {})[row["container_name"]] = int(row["hit_count"])
                return grouped


    def home_summary(self, rule_ids, range_key="1h", start_at=None, end_at=None):
        spans = {"1h": timedelta(hours=1), "6h": timedelta(hours=6), "24h": timedelta(hours=24), "7d": timedelta(days=7)}
        if start_at and end_at:
            start, end = start_at, end_at
            range_key = "custom"
        elif range_key not in spans:
            range_key = "1h"
            start = (datetime.now() - spans[range_key]).strftime("%Y-%m-%d %H:%M:%S")
            end = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        else:
            start = (datetime.now() - spans[range_key]).strftime("%Y-%m-%d %H:%M:%S")
            end = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if not rule_ids:
            return {"watching": 0, "paused": 0, "alerts_today": 0, "delivered": 0, "failed": 0, "sources": 0, "attention": [], "alerts": [], "scopes": [], "range": range_key}
        marks = ",".join(["%s"] * len(rule_ids))
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    f"SELECT delivered, COUNT(*) AS total FROM alerts WHERE created_at>=%s AND created_at<=%s AND rule_id IN ({marks}) GROUP BY delivered",
                    [start, end, *rule_ids],
                )
                delivered = failed = 0
                for row in cursor.fetchall():
                    if row["delivered"]:
                        delivered = int(row["total"])
                    else:
                        failed = int(row["total"])
                cursor.execute(
                    f"""
                    SELECT project, keyword_text, created_at, error_text
                    FROM alerts WHERE created_at>=%s AND created_at<=%s AND rule_id IN ({marks}) AND delivered=0
                    ORDER BY id DESC LIMIT 8
                    """,
                    [start, end, *rule_ids],
                )
                failed_rows = cursor.fetchall()
                cursor.execute(
                    f"""
                    SELECT project, COUNT(*) AS total
                    FROM alerts WHERE created_at>=%s AND created_at<=%s AND rule_id IN ({marks})
                    GROUP BY project ORDER BY total DESC LIMIT 20
                    """,
                    [start, end, *rule_ids],
                )
                hot = cursor.fetchall()
                cursor.execute(
                    f"""
                    SELECT rule_id, project, namespace_name, container_name, COUNT(*) AS total
                    FROM alerts WHERE created_at>=%s AND created_at<=%s AND rule_id IN ({marks})
                    GROUP BY rule_id, project, namespace_name, container_name
                    ORDER BY total DESC LIMIT 30
                    """,
                    [start, end, *rule_ids],
                )
                scope_rows = cursor.fetchall()
                cursor.execute(
                    f"""
                    SELECT project, keyword_text, created_at, message, delivered
                    FROM alerts WHERE created_at>=%s AND created_at<=%s AND rule_id IN ({marks})
                    ORDER BY id DESC LIMIT 50
                    """,
                    [start, end, *rule_ids],
                )
                recent = cursor.fetchall()
        attention = []
        for row in failed_rows:
            created = row["created_at"]
            attention.append({
                "project": row["project"],
                "detail": "飞书发送失败" + (("：" + row["error_text"]) if row["error_text"] else ""),
                "time": created.strftime("%H:%M") if hasattr(created, "strftime") else str(created),
            })
        for row in hot:
            total = int(row["total"])
            if total > 0:
                attention.append({"project": row["project"], "detail": f"这段时间已告警 {total} 次", "time": ""})
        alerts = []
        for row in recent:
            created = row["created_at"]
            alerts.append({
                "project": row["project"],
                "keyword": row["keyword_text"],
                "time": created.strftime("%Y-%m-%d %H:%M:%S") if hasattr(created, "strftime") else str(created),
                "message": (row["message"] or "")[:180],
                "delivered": bool(row["delivered"]),
            })
        return {
            "delivered": delivered,
            "failed": failed,
            "alerts_today": delivered + failed,
            "attention": attention[:8],
            "alerts": alerts,
            "scopes": [
                {
                    "rule_id": row.get("rule_id") or "",
                    "project": row["project"],
                    "host": row["namespace_name"] or "",
                    "container": row["container_name"] or "",
                    "total": int(row["total"]),
                }
                for row in scope_rows
            ],
            "range": range_key,
        }

    def list_alerts(self, rule_id="", container="", keyword="", limit=200, hours=None, rule_ids=None, start_at=None, end_at=None):
        ids = [rule_id] if rule_id else [item for item in (rule_ids or []) if item]
        if not ids:
            return []
        marks = ",".join(["%s"] * len(ids))
        sql = f"""
            SELECT id, created_at, project, keyword_text, namespace_name, container_name,
                   pod_name, log_time, message, delivered, error_text, body, rule_id
            FROM alerts WHERE rule_id IN ({marks})
        """
        params = list(ids)
        if start_at and end_at:
            sql += " AND created_at>=%s AND created_at<=%s"
            params.extend([start_at, end_at])
        elif hours:
            sql += " AND created_at>=%s"
            params.append((datetime.now() - timedelta(hours=float(hours))).strftime("%Y-%m-%d %H:%M:%S"))
        if container:
            if "/" in container:
                namespace, name = container.split("/", 1)
                sql += " AND container_name=%s AND (namespace_name=%s OR namespace_name='' OR namespace_name IS NULL)"
                params.extend([name, namespace])
            else:
                sql += " AND container_name=%s"
                params.append(container)
        if keyword:
            sql += " AND keyword_text=%s"
            params.append(keyword)
        sql += " ORDER BY id DESC LIMIT %s"
        params.append(min(max(int(limit), 1), 500))
        with self.connect() as conn:
            with conn.cursor() as cursor:
                cursor.execute(sql, params)
                rows = []
                for row in cursor.fetchall():
                    created = row["created_at"]
                    rows.append({
                        "id": row["id"],
                        "time": created.strftime("%Y-%m-%d %H:%M:%S") if hasattr(created, "strftime") else str(created),
                        "project": row["project"],
                        "keyword": row["keyword_text"],
                        "namespace": row["namespace_name"] or "",
                        "container": row["container_name"] or "",
                        "pod": row["pod_name"] or "",
                        "log_time": row["log_time"] or "",
                        "message": row["message"] or "",
                        "delivered": bool(row["delivered"]),
                        "error": row["error_text"] or "",
                        "text": row["body"] or "",
                        "rule_id": row.get("rule_id") or "",
                    })
                return rows

    @staticmethod
    def _rule_from_row(row):
        return {
            "id": row["id"],
            "name": row["name"],
            "namespace": namespace_list(json.loads(row["namespace_name"]) if str(row["namespace_name"]).lstrip().startswith("[") else row["namespace_name"]),
            "containers": json.loads(row["containers"] or "[]"),
            "keywords": json.loads(row["keywords"] or "[]"),
            "exclude_keywords": json.loads(row.get("exclude_keywords") or "[]"),
            "cooldown_sec": int(row["cooldown_sec"]),
            "tail_cursor": int(row.get("tail_cursor_ms") or 0) / 1000,
            "enabled": bool(row["enabled"]),
            "paused": bool(row.get("paused")),
            "webhook": row.get("webhook") or "",
            "matched": int(row.get("matched_count") or 0),
            "source_id": row.get("source_id") or "",
            "webhook_id": row.get("webhook_id") or "",
            "deploy_mode": row.get("deploy_mode") or "kubernetes",
            "sql_collect": bool(row.get("sql_collect")),
            "sql_keywords": json.loads(row.get("sql_keywords") or '["sql="]'),
            "sql_duration_field": row.get("sql_duration_field") or "durationMs",
            "sql_condition": row.get("sql_condition") or "all",
            "sql_threshold_ms": int(row.get("sql_threshold_ms") or 0),
        }


class SqlCollector:
    def __init__(self, monitor):
        self.monitor = monitor
        try:
            cap = max(500, int(monitor.store.get_setting("sql_queue_cap", "5000")))
        except Exception:
            cap = 5000
        self.queue = queue.Queue(maxsize=cap)
        self.counts = {}
        self.dropped = 0
        self.last_error = ""
        self.last_cleanup = 0

    def submit(self, row):
        try:
            self.queue.put_nowait(row)
        except queue.Full:
            self.dropped += 1

    def today_count(self, rule_id):
        day = time.strftime("%Y-%m-%d")
        item = self.counts.get(rule_id)
        if not item or item[0] != day:
            return 0
        return item[1]

    def _bump(self, rule_id, count):
        day = time.strftime("%Y-%m-%d")
        item = self.counts.get(rule_id)
        if not item or item[0] != day:
            self.counts[rule_id] = [day, 0]
        self.counts[rule_id][1] += count

    def run(self):
        while True:
            batch = []
            try:
                batch.append(self.queue.get(timeout=1))
            except queue.Empty:
                pass
            while len(batch) < 200:
                try:
                    batch.append(self.queue.get_nowait())
                except queue.Empty:
                    break
            if batch:
                try:
                    self.monitor.store.insert_sql_rows(batch)
                    self.last_error = ""
                    per_rule = {}
                    for row in batch:
                        per_rule[row["project_id"]] = per_rule.get(row["project_id"], 0) + 1
                    for rule_id, count in per_rule.items():
                        self._bump(rule_id, count)
                except Exception as exc:
                    self.last_error = str(exc)[:240]
            if time.time() - self.last_cleanup > 3600:
                self.last_cleanup = time.time()
                try:
                    days = int(self.monitor.store.get_setting("sql_retention_days", "7"))
                except Exception:
                    days = 7
                try:
                    self.monitor.store.drop_sql_partitions(days)
                except Exception as exc:
                    self.last_error = str(exc)[:240]


class Monitor:
    def __init__(self, config):
        self.config = config
        self.store = Store(config["mysql"])
        self.store.pg_cfg = config.get("postgresql") or {}
        try:
            self.store.ensure_postgres_alerts()
        except Exception as exc:
            print("PostgreSQL 告警表未就绪:", exc, flush=True)
        self.sql_collector = SqlCollector(self)
        try:
            self.store.ensure_sql_logs()
        except Exception as exc:
            print("PostgreSQL SQL 明细表未就绪:", exc, flush=True)
        self.lock = threading.Lock()
        self.rules = self.store.list_rules()
        self.workers = {}
        self.sessions = {}
        self.started_at = time.time()


    def login(self, username, password):
        user = self.store.authenticate(username, password)
        if not user:
            raise ValueError("账号或密码不正确")
        token = secrets.token_urlsafe(32)
        self.sessions[token] = {**user, "expires": time.time() + 7 * 86400}
        return token, user

    def logout(self, token):
        self.sessions.pop(token, None)

    def session_user(self, token):
        item = self.sessions.get(token or "")
        if not item or item["expires"] < time.time():
            self.sessions.pop(token or "", None)
            return None
        return {key: item[key] for key in ("id", "username", "display_name", "is_admin")}

    def allowed_rule_ids(self, user):
        if user["is_admin"]:
            with self.lock:
                return {rule["id"] for rule in self.rules}
        return self.store.member_rule_ids(user["id"])

    def can_access(self, user, rule_id):
        return rule_id in self.allowed_rule_ids(user)


    def list_containers(self, source_id, namespace, deploy_mode="kubernetes"):
        field = "host" if deploy_mode == "host" else "namespace"
        namespaces = namespace_list(namespace)
        source = next((item for item in self.store.list_sources() if item["id"] == source_id), None)
        if not source:
            raise ValueError("请先选择日志源")
        if not namespaces:
            if field != "host":
                raise ValueError("请先填写命名空间")
            return self._query_source(source, "_time:6h * | stats by (host) count() as hits | sort by (hits) desc | limit 200", "host", "")
        found = []
        seen = set()
        for namespace in namespaces:
            query = "_time:6h {%s=%s} | stats by (container_name) count() as hits | sort by (hits) desc" % (field, logsql_quote(namespace))
            url = source["base_url"].rstrip("/") + "/select/logsql/query"
            data = urllib.parse.urlencode({"query": query}).encode()
            request = urllib.request.Request(
                url,
                data=data,
                headers={
                    "AccountID": str(source["account_id"]),
                    "ProjectID": str(source["project_id"]),
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    raw = response.read().decode("utf-8", errors="replace")
            except Exception as exc:
                raise RuntimeError("日志源查询失败") from exc
            for line in raw.splitlines():
                if not line.strip():
                    continue
                item = json.loads(line)
                name = str(item.get("container_name") or "").strip()
                key = (namespace, name)
                if name and key not in seen:
                    seen.add(key)
                    found.append({"namespace": namespace, "name": name})
        return found

    def _query_source(self, source, query, group_key, group_name):
        url = source["base_url"].rstrip("/") + "/select/logsql/query"
        data = urllib.parse.urlencode({"query": query}).encode()
        request = urllib.request.Request(
            url,
            data=data,
            headers={
                "AccountID": str(source["account_id"]),
                "ProjectID": str(source["project_id"]),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read().decode("utf-8", errors="replace")
        except Exception as exc:
            raise RuntimeError("日志源查询失败") from exc
        found = []
        seen = set()
        for line in raw.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if group_name == "":
                name = str(item.get(group_key) or "").strip()
                if name and name not in seen:
                    seen.add(name)
                    found.append({"namespace": name, "name": ""})
            else:
                name = str(item.get("container_name") or "").strip()
                key = (group_name, name)
                if name and key not in seen:
                    seen.add(key)
                    found.append({"namespace": group_name, "name": name})
        return found

    def start(self):
        for rule in list(self.rules):
            if should_watch(rule):
                self._start_worker(rule)
        threading.Thread(target=self._retry_failed_alerts, name="feishu-retry", daemon=True).start()
        threading.Thread(target=self.sql_collector.run, name="sql-collector", daemon=True).start()

    def _retry_failed_alerts(self):
        while True:
            time.sleep(60)
            try:
                rows = self.store.pending_retries()
            except Exception:
                continue
            for row in rows:
                try:
                    self.send_feishu(row["body"], row["webhook"])
                    self.store.mark_delivered(row["id"])
                except Exception as exc:
                    try:
                        self.store.bump_retry(row["id"], str(exc))
                    except Exception:
                        pass


    def home(self, user, range_key="1h", start_at=None, end_at=None):
        allowed = self.allowed_rule_ids(user)
        with self.lock:
            rules = [rule for rule in self.rules if rule["id"] in allowed]
        summary = self.store.home_summary([rule["id"] for rule in rules], range_key, start_at, end_at)
        summary["watching"] = sum(1 for rule in rules if should_watch(rule))
        summary["paused"] = sum(1 for rule in rules if rule.get("paused"))
        summary["sources"] = len({rule.get("source_id") for rule in rules if rule.get("source_id")})
        for rule in rules:
            if rule.get("paused"):
                summary["attention"].append({"project": rule["name"], "detail": "监控已暂停", "time": ""})
        summary["attention"] = summary["attention"][:8]
        summary["system_title"] = self.store.get_setting("system_title", DEFAULT_SYSTEM_TITLE)
        return summary

    def snapshot(self, user):
        allowed = self.allowed_rule_ids(user)
        with self.lock:
            workers = {key: combine_worker_state(value) for key, value in self.workers.items()}
            rules = []
            for rule in self.rules:
                if rule["id"] not in allowed:
                    continue
                item = dict(rule)
                if item.get("source_id") and not item.get("source_name"):
                    self._attach_source(item)
                item["runtime"] = workers.get(rule["id"]) or combine_worker_state(None)
                item["sql_state"] = {
                    "enabled": bool(rule.get("sql_collect")),
                    "today": self.sql_collector.today_count(rule["id"]),
                    "error": self.sql_collector.last_error if rule.get("sql_collect") else "",
                }
                rules.append(item)
        return {
            "rules": rules,
            "victorialogs": self.config["victorialogs"].get("url", ""),
            "started_at": self.started_at,
        }

    def set_paused(self, rule_id, paused, user=None):
        with self.lock:
            current = next((rule for rule in self.rules if rule["id"] == rule_id), None)
        if not current:
            raise ValueError("项目不存在")
        current = dict(current)
        current["paused"] = bool(paused)
        self.store.save_rule(current)
        with self.lock:
            for index, rule in enumerate(self.rules):
                if rule["id"] == rule_id:
                    self.rules[index] = current
                    break
        self._restart_worker(current)
        if user:
            self.store.audit(user["display_name"], "继续监控" if not current["paused"] else "暂停监控", rule_id, current["name"])
        return current

    def _attach_source(self, rule):
        source = next((item for item in self.store.list_sources() if item["id"] == rule.get("source_id")), None)
        if not source:
            return rule
        rule["source_name"] = source.get("name") or ""
        rule["source_url"] = source.get("base_url") or ""
        rule["account_id"] = source.get("account_id") or "1"
        rule["project_id"] = source.get("project_id") or "1"
        return rule

    def upsert(self, payload, rule_id=None, user=None):
        rule = self._normalize(payload, rule_id)
        if rule.get("paused") is None or not rule.get("source_id"):
            with self.lock:
                current = next((item for item in self.rules if item["id"] == rule["id"]), None)
            if rule.get("paused") is None:
                rule["paused"] = bool(current.get("paused")) if current else False
            if not rule.get("source_id"):
                rule["source_id"] = (current or {}).get("source_id") or ""
            if "webhook_id" not in payload and current:
                rule["webhook_id"] = current.get("webhook_id") or ""
            if rule.get("webhook_id"):
                hook = next((item for item in self.store.list_webhooks() if item["id"] == rule["webhook_id"]), None)
                if hook:
                    rule["webhook"] = hook["hook_url"]
        self.store.save_rule(rule)
        self._attach_source(rule)
        try:
            backfill = int(payload.get("backfill_sec") or 0)
        except (TypeError, ValueError):
            backfill = 0
        rule["backfill_sec"] = backfill if backfill in (300, 900) else 0
        if user:
            self.store.audit(user["display_name"], "保存项目", rule["id"], rule["name"])
        with self.lock:
            replaced = False
            for index, current in enumerate(self.rules):
                if current["id"] == rule["id"]:
                    self.rules[index] = rule
                    replaced = True
                    break
            if not replaced:
                self.rules.insert(0, rule)
        self._restart_worker(rule)
        return rule

    def delete(self, rule_id, user=None):
        with self.lock:
            current = next((rule for rule in self.rules if rule["id"] == rule_id), None)
        self._stop_worker(rule_id)
        self.store.delete_rule(rule_id)
        with self.lock:
            self.rules = [rule for rule in self.rules if rule["id"] != rule_id]
        if user and current:
            self.store.audit(user["display_name"], "删除项目", rule_id, current["name"])

    def send_feishu(self, text, webhook=None):
        webhook = (webhook or "").strip() or self.config.get("feishu", {}).get("webhook", "")
        if not webhook:
            raise RuntimeError("未配置飞书 webhook")
        body = json.dumps({"msg_type": "text", "content": {"text": text}}, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(webhook, data=body, headers={"Content-Type": "application/json"}, method="POST")
        last_error = None
        raw = ""
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    raw = response.read().decode("utf-8", errors="replace")
                last_error = None
                break
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")
                last_error = RuntimeError("飞书返回 %s: %s" % (exc.code, detail[:300]))
            except Exception as exc:
                last_error = exc
            if attempt < 2:
                time.sleep(1)
        if last_error:
            raise last_error
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {}
        code = parsed.get("code", parsed.get("StatusCode"))
        if code not in (0, None):
            if code == 19024 or "Key Words Not Found" in raw:
                raise RuntimeError("飞书机器人开启了关键词校验，消息里没有它要求的关键词")
            raise RuntimeError(f"飞书发送失败: {raw[:300]}")
        return parsed

    def record(self, alert):
        alert["created_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        alert_id = self.store.insert_alert(alert)
        try:
            self.store.copy_alert_to_postgres(alert_id, alert)
        except Exception as exc:
            print("写入 PostgreSQL 失败:", exc, flush=True)

    def _normalize(self, payload, rule_id):
        name = str(payload.get("name", "")).strip()
        namespaces = self._split(payload.get("namespace", ""))[:50]
        containers = self._split(payload.get("containers", ""))
        keywords = self._split(payload.get("keywords", ""))
        excludes = self._split(payload.get("exclude_keywords", ""))
        mode = str(payload.get("deploy_mode") or "kubernetes").strip()
        if mode not in ("kubernetes", "host"):
            mode = "kubernetes"
        if not name or not keywords or not namespaces:
            raise ValueError("请填写项目名、%s和至少一个关键字" % ("主机名" if mode == "host" else "命名空间"))
        try:
            cooldown = int(payload.get("cooldown_sec", 300))
        except (TypeError, ValueError):
            cooldown = 300
        sql_keywords = self._split(payload.get("sql_keywords", "")) or ["sql="]
        sql_condition = str(payload.get("sql_condition") or "all").strip()
        if sql_condition not in ("all", "threshold", "exists"):
            sql_condition = "all"
        try:
            sql_threshold = int(payload.get("sql_threshold_ms", 0))
        except (TypeError, ValueError):
            sql_threshold = 0
        return {
            "id": rule_id or str(int(time.time() * 1000)),
            "name": name[:40],
            "namespace": namespaces,
            "containers": containers[:500],
            "keywords": keywords[:30],
            "exclude_keywords": excludes[:30],
            "cooldown_sec": min(max(cooldown, 30), 86400),
            "enabled": bool(payload.get("enabled", True)),
            "paused": bool(payload["paused"]) if "paused" in payload else None,
            "webhook": str(payload.get("webhook", "")).strip()[:300],
            "source_id": str(payload.get("source_id", "")).strip()[:32],
            "webhook_id": str(payload.get("webhook_id", "")).strip()[:32],
            "deploy_mode": mode,
            "sql_collect": bool(payload.get("sql_collect")),
            "sql_keywords": sql_keywords[:10],
            "sql_duration_field": (str(payload.get("sql_duration_field") or "durationMs").strip() or "durationMs")[:40],
            "sql_condition": sql_condition,
            "sql_threshold_ms": min(max(sql_threshold, 0), 86400000),
        }

    @staticmethod
    def _split(value):
        text = "\n".join(str(item) for item in value) if isinstance(value, list) else str(value or "")
        result = []
        for piece in re.split(r"[\n,，]+", text):
            item = piece.strip()
            if item and item not in result:
                result.append(item[:80])
        return result

    def _restart_worker(self, rule):
        self._stop_worker(rule["id"])
        if should_watch(rule):
            self._start_worker(rule)

    def _start_worker(self, rule):
        group = [TailWorker(self, part) for part in shard_rules(rule)]
        with self.lock:
            self.workers[rule["id"]] = group
        for worker in group:
            worker.start()

    def _stop_worker(self, rule_id):
        with self.lock:
            group = self.workers.pop(rule_id, None)
        if not group:
            return
        if not isinstance(group, list):
            group = [group]
        for worker in group:
            worker.stop()
            worker.flush_matches()


class TailWorker(threading.Thread):
    def __init__(self, monitor, rule):
        super().__init__(daemon=True, name=f"tail-{rule['id']}")
        self.monitor = monitor
        self.rule = rule
        self.stop_event = threading.Event()
        self.state_lock = threading.Lock()
        self.state = "starting"
        self.last_error = ""
        self.matched_base = int(rule.get("matched") or 0)
        self.pending_matches = 0
        self.container_base = dict(rule.get("container_hits") or {})
        self.pending_by = {}
        self.matched = self.matched_base
        self.last_match = None
        self.last_flush = time.time()
        self.buckets = {}
        self.quiet_sent = {}
        self.last_quiet_check = 0
        self.started_at = time.time()
        self.seen = []
        self.reconnect = False
        self.last_wall = time.time()
        self.default_cursor = float(rule.get("tail_cursor") or 0)
        self.scope_cursors = {}
        self.pending_scopes = {}
        self.cursor_dirty = False
        self.last_cursor_flush = 0
        self.backfill_sec = int(rule.get("backfill_sec") or 0)
        self.backfill_offset = "%ss" % self.backfill_sec if self.backfill_sec else ""
        self.silence_until = 0
        loader = getattr(monitor.store, "load_scope_cursors", None)
        if loader:
            try:
                self.scope_cursors = loader(rule["id"])
            except Exception:
                self.scope_cursors = {}

    def public_state(self):
        with self.state_lock:
            return {
                "state": self.state,
                "last_error": self.last_error,
                "matched": self.matched,
                "container_hits": self._combined_hits(),
                "last_match": self.last_match,
            }

    def stop(self):
        self.stop_event.set()

    def run(self):
        delay = 2
        while not self.stop_event.is_set():
            try:
                self._tail()
                self._arm_reconnect_fill()
                delay = 2
            except Exception as exc:
                if self.stop_event.is_set():
                    break
                state, text = monitoring_state(exc, self._source_alive())
                if state == "reconnecting":
                    self.reconnect = True
                    self._set(state="reconnecting", last_error=text)
                    self.stop_event.wait(delay)
                    delay = min(delay * 2, 30)
                    continue
                self.reconnect = False
                self._arm_reconnect_fill()
                self._set(state="running", last_error="")
                self.stop_event.wait(1)
                delay = 2
        self.flush_matches()
        self._flush_cursor(force=True)
        self._set(state="stopped")

    def _set(self, **updates):
        with self.state_lock:
            for key, value in updates.items():
                setattr(self, key, value)

    def _combined_hits(self):
        merged = dict(self.container_base)
        for name, hits in self.pending_by.items():
            merged[name] = merged.get(name, 0) + hits
        return merged

    def flush_matches(self):
        count = self.pending_matches
        by_container = dict(self.pending_by)
        if count <= 0 and not by_container:
            return
        self.pending_matches = 0
        self.pending_by = {}
        self.last_flush = time.time()
        try:
            self.monitor.store.add_matches(self.rule["id"], count, by_container)
            self.matched_base += count
            for name, hits in by_container.items():
                self.container_base[name] = self.container_base.get(name, 0) + hits
        except Exception as exc:
            self.pending_matches += count
            for name, hits in by_container.items():
                self.pending_by[name] = self.pending_by.get(name, 0) + hits
            self._set(last_error=str(exc)[:240])

    def _note_match(self, container):
        name = container or "未识别容器"
        self.pending_matches += 1
        self.pending_by[name] = self.pending_by.get(name, 0) + 1
        self._set(matched=self.matched_base + self.pending_matches, last_match=time.time())
        if self.pending_matches >= 30 or time.time() - self.last_flush >= 5:
            self.flush_matches()

    def _tail(self):
        logs = {
            "url": self.rule.get("source_url") or self.monitor.config["victorialogs"].get("url", ""),
            "account_id": self.rule.get("account_id") or self.monitor.config["victorialogs"].get("account_id", "1"),
            "project_id": self.rule.get("project_id") or self.monitor.config["victorialogs"].get("project_id", "1"),
        }
        url = logs["url"].rstrip("/") + "/select/logsql/tail"
        payload = {
            "query": build_query(self.rule),
            "refresh_interval": "1s",
            "offset": "2s",
        }
        if self.backfill_offset:
            payload["start_offset"] = self.backfill_offset
            self.backfill_offset = ""
        form = urllib.parse.urlencode(payload).encode()
        request = urllib.request.Request(
            url,
            data=form,
            headers={
                "AccountID": logs.get("account_id", "1"),
                "ProjectID": logs.get("project_id", "1"),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        try:
            response = urllib.request.urlopen(request, timeout=15)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError("查询失败 %s: %s" % (exc.code, detail[:180])) from exc
        with response:
            self._set(state="running", last_error="")
            while not self.stop_event.is_set():
                try:
                    line = response.readline()
                except socket.timeout:
                    continue
                if not line:
                    return
                self.last_wall = time.time()
                self._handle_line(line)

    def _arm_reconnect_fill(self):
        if not self.backfill_offset:
            self.backfill_offset = "120s"

    def _maybe_quiet(self):
        if self.rule.get("deploy_mode") != "host":
            return
        now = time.time()
        if now - self.started_at < 900 or now - self.last_quiet_check < 300:
            return
        self.last_quiet_check = now
        for host in namespace_list(self.rule.get("namespace")):
            try:
                count = self._recent_count(host)
            except Exception:
                continue
            if count:
                continue
            if not should_alert_quiet(self.quiet_sent.get(host), now):
                continue
            self.quiet_sent[host] = now
            when = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            text = (
                "【日志告警】\n"
                "项目名称：%s\n"
                "命中关键字：无日志\n"
                "位置：%s\n"
                "时间：%s\n"
                "日志：这台主机最近 15 分钟没有任何日志。"
            ) % (self.rule["name"], host, when)
            self._emit(text, "无日志", "这台主机最近 15 分钟没有任何日志。", "", "", when, 1, host)

    def _recent_count(self, host):
        logs = {
            "url": self.rule.get("source_url") or self.monitor.config["victorialogs"].get("url", ""),
            "account_id": self.rule.get("account_id") or self.monitor.config["victorialogs"].get("account_id", "1"),
            "project_id": self.rule.get("project_id") or self.monitor.config["victorialogs"].get("project_id", "1"),
        }
        query = "_time:15m {host=%s} | stats count() as rows" % logsql_quote(host)
        url = logs["url"].rstrip("/") + "/select/logsql/query"
        request = urllib.request.Request(
            url,
            data=urllib.parse.urlencode({"query": query}).encode(),
            headers={
                "AccountID": logs.get("account_id", "1"),
                "ProjectID": logs.get("project_id", "1"),
                "Content-Type": "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            raw = response.read().decode("utf-8", errors="replace")
        if not raw.strip():
            raise RuntimeError("日志条数没有返回")
        for line in raw.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if "rows" not in item:
                continue
            return int(item["rows"])
        raise RuntimeError("日志条数没有返回")

    def _source_alive(self):
        logs = {
            "url": self.rule.get("source_url") or self.monitor.config["victorialogs"].get("url", ""),
            "account_id": self.rule.get("account_id") or self.monitor.config["victorialogs"].get("account_id", "1"),
            "project_id": self.rule.get("project_id") or self.monitor.config["victorialogs"].get("project_id", "1"),
        }
        url = logs["url"].rstrip("/") + "/health"
        request = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return 200 <= getattr(response, "status", 200) < 300
        except Exception:
            return False

    def _handle_line(self, line):
        try:
            entry = json.loads(line.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            return
        message = mask_text(str(entry.get("_msg", ""))[:MSG_LIMIT])
        if self.rule.get("sql_collect"):
            try:
                self._capture_sql(entry, message)
            except Exception:
                pass
        keyword = self._matched_keyword(message)
        if not keyword:
            return
        pod = str(entry.get("kubernetes.pod_name", ""))
        container = str(entry.get("container_name", ""))
        scope = scope_key(self.rule, entry)
        log_epoch = log_time_epoch(entry.get("_time"))
        floor = scope_floor(self.scope_cursors.get(scope), self.default_cursor, time.time(), self.backfill_sec)
        if log_epoch is None or log_epoch <= floor:
            if log_epoch is not None:
                self._advance_scope(scope, log_epoch)
            return
        self._advance_scope(scope, log_epoch)
        when = format_log_time(entry.get("_time", ""))
        seen_key = (when, keyword, pod, message[:80])
        if seen_key in self.seen:
            return
        self.seen.append(seen_key)
        del self.seen[:-1000]
        self._note_match(container)
        now = time.time()
        bucket = self.buckets.setdefault(keyword + "\n" + scope, {"count": 0, "last_sent": 0})
        bucket["count"] += 1
        if bucket["last_sent"] and now - bucket["last_sent"] < self.rule["cooldown_sec"]:
            return
        count = bucket["count"]
        bucket["count"] = 0
        bucket["last_sent"] = now
        ns_text = "、".join(namespace_list(self.rule.get("namespace")))
        if self.rule.get("deploy_mode") == "host":
            log_namespace = str(entry.get("host") or ns_text)
            place = f"{log_namespace} / {container or '未识别容器'}"
        else:
            log_namespace = str(entry.get("namespace") or ns_text)
            place = f"{log_namespace} / {container or '未识别容器'} / {pod or '未识别实例'}"
        if count == 1:
            text = (
                "【日志告警】\n"
                f"项目名称：{self.rule['name']}\n"
                f"命中关键字：{keyword}\n"
                f"位置：{place}\n"
                f"时间：{when}\n"
                f"日志：{brief_log(message)}"
            )
        else:
            text = (
                "【日志汇总】\n"
                f"项目名称：{self.rule['name']}\n"
                f"命中关键字：{keyword}\n"
                f"约 {self.rule['cooldown_sec']} 秒内共 {count} 次，已合并成一条。\n"
                f"位置：{place}\n"
                f"时间：{when}\n"
                f"日志：{brief_log(message)}"
            )
        self._emit(text, keyword, message, container, pod, when, count, log_namespace)

    def _advance_scope(self, scope, log_epoch):
        current = self.scope_cursors.get(scope, 0)
        if log_epoch <= current:
            return
        self.scope_cursors[scope] = log_epoch
        self.pending_scopes[scope] = log_epoch
        self.cursor_dirty = True
        self._flush_cursor()

    def _flush_cursor(self, force=False):
        if not self.cursor_dirty or not self.pending_scopes:
            return
        if not force and time.time() - self.last_cursor_flush < 2:
            return
        pending = dict(self.pending_scopes)
        self.pending_scopes = {}
        self.cursor_dirty = False
        self.last_cursor_flush = time.time()
        saver = getattr(self.monitor.store, "save_scope_cursor", None)
        if not saver:
            return
        try:
            for scope, epoch in pending.items():
                saver(self.rule["id"], scope, int(epoch * 1000))
        except Exception as exc:
            self.pending_scopes.update(pending)
            self.cursor_dirty = True
            self._set(last_error=str(exc)[:240])

    def _capture_sql(self, entry, message):
        keywords = self.rule.get("sql_keywords") or ["sql="]
        matched = next((item for item in keywords if keyword_in_message(message, item)), "")
        if not matched:
            return
        log_epoch = log_time_epoch(entry.get("_time"))
        scope = scope_key(self.rule, entry)
        floor = scope_floor(self.scope_cursors.get(scope), self.default_cursor, time.time(), self.backfill_sec)
        if log_epoch is None or log_epoch <= floor:
            return
        duration = extract_duration(message, self.rule.get("sql_duration_field") or "durationMs")
        if not sql_should_write(duration, self.rule.get("sql_condition") or "all", self.rule.get("sql_threshold_ms") or 0):
            return
        trace_id = ""
        user_id = ""
        try:
            obj = json.loads(message)
            if isinstance(obj, dict):
                trace_id = str(obj.get("traceId") or "")[:64]
                user_id = str(obj.get("userId") or "")[:32]
        except (ValueError, TypeError):
            pass
        namespaces = namespace_list(self.rule.get("namespace"))
        self.monitor.sql_collector.submit({
            "log_time": datetime.fromtimestamp(log_epoch, ZoneInfo("UTC")),
            "project_id": self.rule["id"],
            "project": self.rule["name"],
            "namespace": str(entry.get("namespace") or (namespaces[0] if namespaces else ""))[:80],
            "service": str(entry.get("container_name") or "")[:120],
            "pod": str(entry.get("kubernetes.pod_name") or "")[:160],
            "duration_ms": duration,
            "keyword_text": matched[:80],
            "sql_text": sql_snippet(message, keywords),
            "message": message,
            "trace_id": trace_id,
            "user_id": user_id,
        })

    def _matched_keywords(self, message):
        for keyword in self.rule.get("exclude_keywords") or []:
            if keyword_in_message(message, keyword):
                return []
        return [keyword for keyword in self.rule["keywords"] if keyword_in_message(message, keyword)]

    def _matched_keyword(self, message):
        found = self._matched_keywords(message)
        return found[0] if found else ""

    def _emit(self, text, keyword, message, container, pod, when, count=1, log_namespace=""):
        delivered = True
        error = ""
        try:
            self.monitor.send_feishu(text, self.rule.get("webhook"))
        except Exception as exc:
            delivered = False
            error = str(exc)[:240]
            self._set(last_error=error)
        self.monitor.record({
            "project": self.rule["name"],
            "rule_id": self.rule["id"],
            "keyword": keyword,
            "namespace": (log_namespace or "")[:80],
            "container": container,
            "pod": pod,
            "log_time": when,
            "message": message,
            "delivered": delivered,
            "error": error,
            "text": text,
        })


class Handler(BaseHTTPRequestHandler):
    monitor = None

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200, "text/html; charset=utf-8", WEB_PATH.read_bytes())
            return
        user = self._require_user()
        if not user:
            return
        if path == "/api/me":
            self._send_json(user)
            return
        if path == "/api/status":
            self._send_json(self.monitor.snapshot(user))
            return
        if path == "/api/home":
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            range_key = (query.get("range") or ["1h"])[0]
            start_at = (query.get("start") or [""])[0].replace("T", " ")
            end_at = (query.get("end") or [""])[0].replace("T", " ")
            if start_at and len(start_at) == 16:
                start_at += ":00"
            if end_at and len(end_at) == 16:
                end_at += ":00"
            if range_key == "custom" and start_at and end_at and start_at > end_at:
                self._send_json({"error": "开始时间不能晚于结束时间"}, 400)
                return
            self._send_json(self.monitor.home(user, range_key, start_at or None, end_at or None))
            return
        if path == "/api/containers":
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                names = self.monitor.list_containers((query.get("source_id") or [""])[0], (query.get("namespace") or [""])[0], (query.get("deploy") or ["kubernetes"])[0])
                self._send_json(names)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            except Exception as exc:
                self._send_json({"error": str(exc)}, 502)
            return
        if path == "/api/alerts":
            query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            rule_id = (query.get("rule_id") or [""])[0]
            container = (query.get("container") or [""])[0]
            keyword = (query.get("keyword") or [""])[0]
            start_at = (query.get("start") or [""])[0].replace("T", " ")
            end_at = (query.get("end") or [""])[0].replace("T", " ")
            if len(start_at) == 16:
                start_at += ":00"
            if len(end_at) == 16:
                end_at += ":00"
            range_key = (query.get("range") or ["1h"])[0]
            hours = (query.get("hours") or [""])[0]
            bounds = {}
            if start_at and end_at:
                bounds["start_at"] = start_at
                bounds["end_at"] = end_at
            elif hours:
                try:
                    bounds["hours"] = float(hours)
                except ValueError:
                    bounds["hours"] = None
            else:
                spans = {"1h": timedelta(hours=1), "6h": timedelta(hours=6), "24h": timedelta(hours=24), "7d": timedelta(days=7)}
                if range_key not in spans:
                    range_key = "1h"
                bounds["start_at"] = (datetime.now() - spans[range_key]).strftime("%Y-%m-%d %H:%M:%S")
                bounds["end_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if rule_id:
                if not self.monitor.can_access(user, rule_id):
                    self._send_json({"error": "没有这个项目的权限"}, 403)
                    return
                rows = self.monitor.store.list_alerts(rule_id=rule_id, container=container, keyword=keyword, limit=500, **bounds)
            else:
                rows = self.monitor.store.list_alerts(
                    rule_ids=sorted(self.monitor.allowed_rule_ids(user)),
                    container=container,
                    keyword=keyword,
                    limit=500,
                    **bounds,
                )
            self._send_json(rows)
            return
        if path == "/api/sources":
            if not user["is_admin"]:
                self._send_json({"error": "只有管理员可以管理日志源"}, 403)
                return
            self._send_json(self.monitor.store.list_sources())
            return
        if path == "/api/webhooks":
            self._send_json(self.monitor.store.list_webhooks())
            return
        if path == "/api/settings":
            self._send_json({
                "system_title": self.monitor.store.get_setting("system_title", DEFAULT_SYSTEM_TITLE),
                "sql_retention_days": self.monitor.store.get_setting("sql_retention_days", "7"),
                "sql_queue_cap": self.monitor.store.get_setting("sql_queue_cap", "5000"),
            })
            return
        if path == "/api/users":
            if not user["is_admin"]:
                self._send_json({"error": "只有管理员可以管理人员"}, 403)
                return
            self._send_json({"users": self.monitor.store.list_users(), "rules": self.monitor.snapshot(user)["rules"]})
            return
        self._send(404, "text/plain; charset=utf-8", b"not found")

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            if path == "/api/login":
                payload = self._read_json()
                token, user = self.monitor.login(str(payload.get("username", "")).strip(), str(payload.get("password", "")))
                self._send_json(user, extra_headers=[("Set-Cookie", f"vmlog_session={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=604800")])
                return
            user = self._require_user()
            if not user:
                return
            if path == "/api/logout":
                self.monitor.logout(self._session_token())
                self._send_json({"ok": True}, extra_headers=[("Set-Cookie", "vmlog_session=; HttpOnly; Path=/; Max-Age=0")])
                return
            if path == "/api/me/password":
                payload = self._read_json()
                old_password = str(payload.get("old_password", ""))
                new_password = str(payload.get("new_password", ""))
                if not self.monitor.store.authenticate(user["username"], old_password):
                    raise ValueError("原密码不正确")
                if len(new_password) < 6:
                    raise ValueError("新密码至少 6 位")
                self.monitor.store.set_password(user["id"], new_password)
                self.monitor.store.audit(user["display_name"], "修改自己的密码", "", user["username"])
                self._send_json({"ok": True})
                return
            if path == "/api/rules":
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以新建项目")
                self._send_json(self.monitor.upsert(self._read_json(), user=user))
                return
            if path.startswith("/api/rules/") and path.endswith("/members"):
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以授权")
                rule_id = path[len("/api/rules/"):-len("/members")]
                self._require_rule(user, rule_id)
                payload = self._read_json()
                user_ids = payload.get("user_ids") or []
                self.monitor.store.set_rule_members(rule_id, user_ids)
                self.monitor.store.audit(user["display_name"], "项目授权", rule_id, ",".join(user_ids))
                self._send_json({"ok": True})
                return
            if path.startswith("/api/rules/") and path.endswith("/pause"):
                rule_id = path[len("/api/rules/"):-len("/pause")]
                self._require_rule(user, rule_id)
                paused = bool(self._read_json().get("paused"))
                self._send_json(self.monitor.set_paused(rule_id, paused, user))
                return
            if path == "/api/test":
                payload = self._read_json()
                words = payload.get("keywords") or []
                if isinstance(words, str):
                    words = [item.strip() for item in words.replace("，", ",").split(",") if item.strip()]
                keyword_line = "、".join(str(item) for item in words) or "测试"
                self.monitor.send_feishu(
                    "【日志告警】\n这是一条测试消息。\n命中关键字：" + keyword_line + "\n日志：页面和飞书群已经连通。",
                    payload.get("webhook"),
                )
                self._send_json({"ok": True})
                return
            if path == "/api/webhooks":
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理告警")
                item = self._webhook_from(self._read_json())
                self.monitor.store.save_webhook(item)
                self.monitor.rules = self.monitor.store.list_rules()
                self._restart_rules_for_webhook(item["id"])
                self.monitor.store.audit(user["display_name"], "保存Webhook", "", item["name"])
                self._send_json(item)
                return
            if path == "/api/sources":
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理日志源")
                payload = self._read_json()
                source = self._source_from(payload)
                self.monitor.store.save_source(source)
                self.monitor.rules = self.monitor.store.list_rules()
                self.monitor.store.audit(user["display_name"], "保存日志源", "", source["name"])
                self._send_json(source)
                return
            if path == "/api/settings":
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以修改系统配置")
                payload = self._read_json()
                title = str(payload.get("system_title", "")).strip()
                if not title:
                    raise ValueError("系统标题不能为空")
                self.monitor.store.set_setting("system_title", title[:40])
                if "sql_retention_days" in payload:
                    try:
                        days = int(payload.get("sql_retention_days") or 7)
                    except (TypeError, ValueError):
                        days = 7
                    self.monitor.store.set_setting("sql_retention_days", str(min(max(days, 1), 90)))
                if "sql_queue_cap" in payload:
                    try:
                        cap = int(payload.get("sql_queue_cap") or 5000)
                    except (TypeError, ValueError):
                        cap = 5000
                    self.monitor.store.set_setting("sql_queue_cap", str(min(max(cap, 500), 100000)))
                self.monitor.store.audit(user["display_name"], "修改系统配置", "", title[:40])
                self._send_json({
                    "system_title": title[:40],
                    "sql_retention_days": self.monitor.store.get_setting("sql_retention_days", "7"),
                    "sql_queue_cap": self.monitor.store.get_setting("sql_queue_cap", "5000"),
                })
                return
            if path == "/api/users":
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理人员")
                payload = self._read_json()
                username = str(payload.get("username", "")).strip()
                password = str(payload.get("password", ""))
                if not username or not password:
                    raise ValueError("登录名和密码都要填写")
                user_id = self.monitor.store.create_user(
                    username,
                    str(payload.get("display_name", "")).strip() or username,
                    password,
                    bool(payload.get("is_admin")),
                    payload.get("rule_ids") or [],
                )
                self.monitor.store.audit(user["display_name"], "新建账号", "", username)
                self._send_json({"id": user_id})
                return
            if path.startswith("/api/users/") and path.endswith("/password"):
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以修改密码")
                user_id = path[len("/api/users/"):-len("/password")]
                password = str(self._read_json().get("password", ""))
                if len(password) < 6:
                    raise ValueError("密码至少 6 位")
                self.monitor.store.set_password(user_id, password)
                self.monitor.store.audit(user["display_name"], "重置密码", "", user_id)
                self._send_json({"ok": True})
                return
            self._send(404, "text/plain; charset=utf-8", b"not found")
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 502)

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path
        user = self._require_user()
        if not user:
            return
        try:
            if path.startswith("/api/webhooks/"):
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理告警")
                item = self._webhook_from(self._read_json(), path[len("/api/webhooks/"):])
                self.monitor.store.save_webhook(item)
                self.monitor.rules = self.monitor.store.list_rules()
                self._restart_rules_for_webhook(item["id"])
                self._send_json(item)
                return
            if path.startswith("/api/sources/"):
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理日志源")
                source = self._source_from(self._read_json(), path[len("/api/sources/"):])
                self.monitor.store.save_source(source)
                self.monitor.rules = self.monitor.store.list_rules()
                for rule in list(self.monitor.rules):
                    if rule.get("source_id") == source["id"] and should_watch(rule):
                        self.monitor._restart_worker(rule)
                self._send_json(source)
                return
            if path.startswith("/api/users/"):
                if not user["is_admin"]:
                    raise ValueError("只有管理员可以管理人员")
                user_id = path[len("/api/users/"):]
                payload = self._read_json()
                self.monitor.store.update_user(
                    user_id,
                    str(payload.get("display_name", "")).strip() or "未命名",
                    bool(payload.get("is_admin")),
                    bool(payload.get("enabled", True)),
                    payload.get("rule_ids") or [],
                )
                self.monitor.store.audit(user["display_name"], "修改账号", "", user_id)
                self._send_json({"ok": True})
                return
            prefix = "/api/rules/"
            if not path.startswith(prefix):
                self._send(404, "text/plain; charset=utf-8", b"not found")
                return
            rule_id = path[len(prefix):]
            self._require_rule(user, rule_id)
            self._send_json(self.monitor.upsert(self._read_json(), rule_id, user))
        except ValueError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 502)

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        user = self._require_user()
        if not user:
            return
        if path.startswith("/api/webhooks/"):
            if not user["is_admin"]:
                self._send_json({"error": "只有管理员可以管理告警"}, 403)
                return
            try:
                self.monitor.store.delete_webhook(path[len("/api/webhooks/"):])
                self._send_json({"ok": True})
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return
        if path.startswith("/api/sources/"):
            if not user["is_admin"]:
                self._send_json({"error": "只有管理员可以管理日志源"}, 403)
                return
            try:
                self.monitor.store.delete_source(path[len("/api/sources/"):])
                self._send_json({"ok": True})
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return
        if path.startswith("/api/users/"):
            if not user["is_admin"]:
                self._send_json({"error": "只有管理员可以删除用户"}, 403)
                return
            user_id = path[len("/api/users/"):]
            if user_id == user["id"]:
                self._send_json({"error": "不能删除当前登录账号"}, 400)
                return
            try:
                self.monitor.store.delete_user(user_id)
                self.monitor.store.audit(user["display_name"], "删除用户", "", user_id)
                self._send_json({"ok": True})
            except ValueError as exc:
                self._send_json({"error": str(exc)}, 400)
            return
        prefix = "/api/rules/"
        if not path.startswith(prefix):
            self._send(404, "text/plain; charset=utf-8", b"not found")
            return
        if not user["is_admin"]:
            self._send_json({"error": "只有管理员可以删除项目"}, 403)
            return
        self.monitor.delete(path[len(prefix):], user)
        self._send_json({"ok": True})



    def _webhook_from(self, payload, webhook_id=None):
        name = str(payload.get("name", "")).strip()
        url = str(payload.get("url", "")).strip()
        if not name or not url.startswith("http"):
            raise ValueError("名称和 Webhook 地址都要填写")
        return {"id": webhook_id or str(int(time.time() * 1000)), "name": name[:80], "url": url[:300]}

    def _restart_rules_for_webhook(self, webhook_id):
        for rule in list(self.monitor.rules):
            if rule.get("webhook_id") == webhook_id and should_watch(rule):
                self.monitor._restart_worker(rule)

    def _source_from(self, payload, source_id=None):
        name = str(payload.get("name", "")).strip()
        url = str(payload.get("url", "")).strip().rstrip("/")
        if not name or not url:
            raise ValueError("名称和地址都要填写")
        return {
            "id": source_id or str(int(time.time() * 1000)),
            "name": name[:80],
            "url": url[:300],
            "account_id": str(payload.get("account_id", "1")).strip() or "1",
            "project_id": str(payload.get("project_id", "1")).strip() or "1",
        }

    def _require_rule(self, user, rule_id):
        if not self.monitor.can_access(user, rule_id):
            raise ValueError("没有这个项目的权限")

    def _session_token(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            part = part.strip()
            if part.startswith("vmlog_session="):
                return part.split("=", 1)[1]
        return ""

    def _require_user(self):
        user = self.monitor.session_user(self._session_token())
        if not user:
            self._send_json({"error": "请先登录"}, 401)
            return None
        return user

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def _send_json(self, payload, status=200, extra_headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in extra_headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


def main():
    config = load_config()
    if not config["mysql"].get("user"):
        raise SystemExit("请先在 config.yaml 里填写 MySQL 账号")
    monitor = Monitor(config)
    auth = config.get("auth", {})
    logs = config.get("victorialogs", {})
    monitor.store.ensure_default_source(logs.get("url", ""), logs.get("account_id", "1"), logs.get("project_id", "1"))
    monitor.rules = monitor.store.list_rules()
    generated = monitor.store.ensure_admin(auth.get("admin_user") or "admin", auth.get("admin_password") or "")
    if generated:
        print(f"初始管理员：{auth.get('admin_user') or 'admin'}", flush=True)
        print(f"初始密码：{generated}", flush=True)
        print("请登录后尽快修改密码。", flush=True)
    monitor.start()
    Handler.monitor = monitor
    host = config["server"].get("host", "127.0.0.1")
    port = int(config["server"].get("port", "8787"))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"日志监控已启动: http://{host}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
