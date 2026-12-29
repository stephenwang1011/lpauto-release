"""跨云主从镜像协同引擎（海外主采集写库 + 国内本地 SQLite 毫秒级镜像与控制透传）。

核心隔离与安全契约：
1. 默认零影响：未配置 `UPSTREAM_URL` / `MIRROR_PUSH_URL` 时，`role == "standalone"`，不启动任何后台线程、不改变任何原有单机/NAS 行为；
2. 零 405 隔离：配置 `UPSTREAM_URL`（或别名 `UPSTREAM_COLLECTOR_URL`）的节点自动进入 `mirror` 模式，永久关闭本地零跑轮询，
   所有高频读请求 100% 走本地 SQLite 毫秒级直回，所有凭据/预检/唤醒控制透传至上游采集节点；
3. 零丢点水位协议：主节点按主键游标实时增量推送（Push），镜像节点维护严格连续水位游标（Watermark）与启动/定时增量补拉（Delta Pull），
   且闲置无新数据时通过内存 `data_revision` 短路，实现 0 Neon SQL 查询（保留 Neon 5 分钟自动休眠省额度）；
4. 双向写收敛：App 在镜像端触发的删行程、改分时电价、改爱车档案、补中文地名与能耗回填，本地 SQLite 立即生效并经持久化 Outbox 异步可靠同步至上游主库。
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

import requests

from db import TrackerDatabase
from leap_client import LeapApiError, LeapSession, now_ms

logger = logging.getLogger("leapauto-tracker-mirror")

MIRROR_HOP_HEADER = "X-Tracker-Mirror-Hop"
PEER_COMPAT_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 LeapAuto-Tracker/6.4"
)

META_MIRROR_UPSTREAM_FP = "mirror_upstream_fp"
META_MIRROR_PULL_CURSORS = "mirror_pull_cursors_json"
META_MIRROR_PENDING_OUTBOX = "mirror_pending_outbox_json"
META_MIRROR_CACHED_RUNTIME = "mirror_cached_runtime_json"
META_MIRROR_INITIAL_SEED_DONE = "mirror_initial_seed_done"

_HF_SPACE_BROWSER_RE = re.compile(
    r"^https?://(?:www\.)?huggingface\.co/spaces/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:[/?#].*)?$",
    re.IGNORECASE,
)
_TRAILING_KNOWN_SUFFIX_RE = re.compile(r"/(?:health|api/status)$", re.IGNORECASE)

_PRIVATE_PEER_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


class MirrorLoopError(RuntimeError):
    """检测到镜像节点间循环转发（X-Tracker-Mirror-Hop >= 1）时抛出。"""


class UpstreamProxyError(RuntimeError):
    """镜像节点转发控制/写请求至上游主采集节点失败时抛出，保留上游 HTTP 状态码与可读错误。"""

    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = int(status_code)


def _is_private_or_local_peer_host(hostname: str) -> bool:
    host = (hostname or "").strip().lower()
    if not host:
        return False
    if host in {"localhost", "testserver", "testclient"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(host.split("%")[0])
        return any(ip_obj in net for net in _PRIVATE_PEER_NETS)
    except ValueError:
        pass
    return host.endswith((".local", ".lan", ".home.arpa", ".ts.net"))


def normalize_peer_url(raw: Optional[str], allow_insecure_http: Optional[bool] = None) -> str:
    """规范化并校验跨云节点地址：
    - 自动剥离引号、末尾斜杠、`?studio_token=...` 查询串及误带的 `/health` 或 `/api/status`；
    - 若误填 Hugging Face 网页地址 `https://huggingface.co/spaces/<owner>/<space>`，自动转换为直连容器域名 `https://<owner>-<space>.hf.space`；
    - 公网节点强制要求 HTTPS，仅本机/局域网/Tailscale 内网允许 `http://`（防止 API_SECRET 与坐标公网明文传输）。
    """
    cleaned = (raw or "").strip().strip("\"'").strip()
    if not cleaned:
        return ""

    hf_match = _HF_SPACE_BROWSER_RE.match(cleaned)
    if hf_match:
        owner_slug = re.sub(r"[^a-z0-9-]+", "-", hf_match.group(1).lower()).strip("-")
        space_slug = re.sub(r"[^a-z0-9-]+", "-", hf_match.group(2).lower()).strip("-")
        if owner_slug and space_slug:
            return f"https://{owner_slug}-{space_slug}.hf.space"

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise ValueError("跨云节点地址必须以 https:// 开头（内网节点可使用 http://）")
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise ValueError("跨云节点地址不得内嵌账号密码")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("跨云节点地址缺少有效主机名")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("跨云节点地址端口号无效") from exc

    if scheme == "http":
        env_allow = (
            allow_insecure_http
            if allow_insecure_http is not None
            else (os.getenv("ALLOW_INSECURE_PEER_HTTP", "").strip() == "1")
        )
        if not (env_allow or _is_private_or_local_peer_host(hostname)):
            raise ValueError("公网跨云节点地址必须使用 HTTPS 加密传输")

    host_expr = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host_expr}:{port}" if port else host_expr
    clean_path = _TRAILING_KNOWN_SUFFIX_RE.sub("", (parsed.path or "").rstrip("/")).rstrip("/")
    return f"{scheme}://{netloc}{clean_path}"


def empty_mirror_cursors() -> Dict[str, int]:
    return {
        "trips_updated_ms": 0,
        "trips_tie_id": 0,
        "last_point_id": 0,
        "deleted_since_ms": 0,
        "deleted_tie_start_ms": 0,
        "drains_since_ms": 0,
        "drains_tie_id": 0,
        "health_since_ms": 0,
        "health_tie_id": 0,
        "aux_since_ms": 0,
    }


def normalize_mirror_cursors(raw: Any) -> Dict[str, int]:
    base = empty_mirror_cursors()
    if not isinstance(raw, dict):
        return base
    for k in list(base.keys()):
        try:
            val = int(raw.get(k) or 0)
        except (TypeError, ValueError):
            val = 0
        base[k] = max(0, val)
    return base


@dataclass(frozen=True)
class MirrorRoleConfig:
    role: str = "standalone"  # "standalone" | "collector" | "mirror"
    upstream_url: str = ""
    upstream_secret: str = ""
    push_urls: Tuple[str, ...] = ()
    push_secret: str = ""
    pull_interval_sec: int = 180
    idle_heartbeat_sec: int = 180

    @property
    def is_mirror(self) -> bool:
        return self.role == "mirror" and bool(self.upstream_url)

    @property
    def has_push_targets(self) -> bool:
        return self.role == "collector" and len(self.push_urls) > 0

    @classmethod
    def from_env(cls, default_api_secret: str) -> "MirrorRoleConfig":
        raw_upstream = (
            os.getenv("UPSTREAM_URL", "").strip()
            or os.getenv("UPSTREAM_COLLECTOR_URL", "").strip()
        )
        raw_push = (
            os.getenv("MIRROR_PUSH_URL", "").strip()
            or os.getenv("DOWNSTREAM_MIRROR_URL", "").strip()
        )
        upstream_secret = (os.getenv("UPSTREAM_API_SECRET", "").strip() or default_api_secret.strip())
        push_secret = (os.getenv("MIRROR_API_SECRET", "").strip() or default_api_secret.strip())

        try:
            pull_sec = int(os.getenv("MIRROR_PULL_INTERVAL_SEC", "180").strip() or "180")
        except ValueError:
            pull_sec = 180
        pull_sec = max(30, min(pull_sec, 1800))

        try:
            hb_sec = int(os.getenv("MIRROR_IDLE_HEARTBEAT_SEC", "180").strip() or "180")
        except ValueError:
            hb_sec = 180
        hb_sec = max(60, min(hb_sec, 1800))

        if raw_upstream:
            norm_up = normalize_peer_url(raw_upstream)
            if norm_up:
                return cls(
                    role="mirror",
                    upstream_url=norm_up,
                    upstream_secret=upstream_secret,
                    push_urls=(),
                    push_secret="",
                    pull_interval_sec=pull_sec,
                    idle_heartbeat_sec=hb_sec,
                )

        if raw_push:
            parsed_targets: List[str] = []
            seen: set[str] = set()
            for part in raw_push.split(","):
                item = part.strip()
                if not item:
                    continue
                norm_p = normalize_peer_url(item)
                if norm_p and norm_p.lower() not in seen:
                    seen.add(norm_p.lower())
                    parsed_targets.append(norm_p)
            if parsed_targets:
                return cls(
                    role="collector",
                    upstream_url="",
                    upstream_secret="",
                    push_urls=tuple(parsed_targets),
                    push_secret=push_secret,
                    pull_interval_sec=pull_sec,
                    idle_heartbeat_sec=hb_sec,
                )

        return cls(role="standalone")


def _build_peer_headers(api_secret: str) -> Dict[str, str]:
    return {
        "X-Tracker-Secret": api_secret.strip(),
        MIRROR_HOP_HEADER: "1",
        "User-Agent": PEER_COMPAT_USER_AGENT,
        "Accept": "application/json",
    }


def _request_peer_json(
    http_session: requests.Session,
    base_url: str,
    api_secret: str,
    method: str,
    path: str,
    params: Optional[Dict[str, Any]] = None,
    json_body: Optional[Dict[str, Any]] = None,
    timeout: float = 18.0,
) -> Dict[str, Any]:
    """向受信任跨云节点发送带防环头与同源重定向保护的 JSON 请求。"""
    url = base_url.rstrip("/") + path
    headers = _build_peer_headers(api_secret)
    origin_host = (urlsplit(url).hostname or "").lower()

    try:
        resp = http_session.request(
            method=method.upper(),
            url=url,
            params=params,
            json=json_body,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        # 仅允许同主机名升级 HTTPS 的安全重定向，杜绝跨域重定向泄露 X-Tracker-Secret
        if resp.status_code in (301, 302, 307, 308):
            loc = (resp.headers.get("Location") or "").strip()
            if loc:
                loc_split = urlsplit(loc)
                if loc_split.scheme.lower() == "https" and (loc_split.hostname or "").lower() == origin_host:
                    resp = http_session.request(
                        method=method.upper(),
                        url=loc,
                        params=params,
                        json=json_body,
                        headers=headers,
                        timeout=timeout,
                        allow_redirects=False,
                    )
    except requests.RequestException as exc:
        raise UpstreamProxyError(f"连接上游采集节点超时或网络不可达 ({type(exc).__name__})", status_code=502) from exc

    raw_text = (resp.text or "").strip()
    parsed: Optional[Dict[str, Any]] = None
    if raw_text:
        try:
            obj = resp.json()
            if isinstance(obj, dict):
                parsed = obj
        except Exception:
            parsed = None

    if resp.status_code >= 400:
        detail = ""
        if isinstance(parsed, dict):
            detail = str(parsed.get("detail") or parsed.get("error") or parsed.get("Message") or "").strip()
        if not detail:
            detail = f"上游节点返回异常 (HTTP {resp.status_code})"
        raise UpstreamProxyError(detail, status_code=resp.status_code)

    if parsed is None:
        if not raw_text:
            return {}
        raise UpstreamProxyError("上游节点返回了非 JSON 响应，可能正在冷启动唤醒中", status_code=502)
    return parsed


class CollectorPushDispatcher:
    """主采集节点增量推送器（仅在配置了 MIRROR_PUSH_URL 时激活）：
    - 数据库发生任何写入（新轨迹点、建单、结单、充电、掉电、地名/能耗回填）时毫秒级合并唤醒并增量推送至国内镜像；
    - 车辆锁车静置无新数据时 0 Neon 数据库查询，仅每 3 分钟推送一次内存实时车况快照保活镜像。
    """

    def __init__(
        self,
        db: TrackerDatabase,
        config: MirrorRoleConfig,
        runtime_snapshot_fn: Callable[[], Dict[str, Any]],
        http_session: Optional[requests.Session] = None,
    ) -> None:
        self.db = db
        self.config = config
        self._runtime_snapshot_fn = runtime_snapshot_fn
        self._http = http_session or requests.Session()
        self._owns_http = http_session is None
        self._lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._heartbeat_requested = False

        self._targets: Dict[str, Dict[str, Any]] = {
            url: {
                "initialized": False,
                "cursors": empty_mirror_cursors(),
                "last_pushed_revision": 0,
                "last_pushed_session_ms": 0,
                "last_push_ms": 0,
                "consecutive_failures": 0,
                "last_error": "",
            }
            for url in config.push_urls
        }

    def start(self) -> None:
        if not self.config.has_push_targets:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.set()
        self._thread = threading.Thread(target=self._loop, name="leap-mirror-push", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        if self._owns_http:
            try:
                self._http.close()
            except Exception:
                pass

    def notify_data_mutated(self, _domain: str = "data", _revision: int = 0) -> None:
        if not self.config.has_push_targets:
            return
        self._wake_event.set()

    def notify_poll_completed(self, _result: Optional[Dict[str, Any]] = None) -> None:
        if not self.config.has_push_targets:
            return
        cur_ms = now_ms()
        hb_gap_ms = self.config.idle_heartbeat_sec * 1000
        need_hb = False
        cur_rev = self.db.data_revision
        with self._lock:
            for st in self._targets.values():
                if (not st["initialized"]) or st["last_pushed_revision"] < cur_rev:
                    need_hb = True
                    break
                if cur_ms - int(st["last_push_ms"] or 0) >= hb_gap_ms:
                    need_hb = True
                    break
            if need_hb:
                self._heartbeat_requested = True
        if need_hb:
            self._wake_event.set()

    def status_snapshot(self) -> Dict[str, Any]:
        if not self.config.has_push_targets:
            return {"enabled": False, "role": "standalone"}
        with self._lock:
            targets_summary = [
                {
                    "initialized": bool(st["initialized"]),
                    "last_push_ms": int(st["last_push_ms"] or 0),
                    "consecutive_failures": int(st["consecutive_failures"] or 0),
                    "last_error": str(st["last_error"] or ""),
                }
                for st in self._targets.values()
            ]
        return {
            "enabled": True,
            "role": "collector",
            "target_count": len(targets_summary),
            "targets": targets_summary,
        }

    def push_once_all(self) -> Dict[str, Any]:
        """执行一轮面向所有下游镜像的握手/增量推送（可供单测直接同步调用）。"""
        results: Dict[str, Any] = {}
        for url in self.config.push_urls:
            results[url] = self._push_to_target(url)
        with self._lock:
            self._heartbeat_requested = False
        return results

    def _build_session_sync_envelope(self, last_sent_session_ms: int) -> Tuple[Optional[Dict[str, Any]], int]:
        sess_dict, sess_upd_ms = self.db.get_session_with_meta()
        if sess_dict and sess_upd_ms > last_sent_session_ms:
            return {"session": sess_dict, "updated_at_ms": sess_upd_ms}, sess_upd_ms
        return None, last_sent_session_ms

    def _push_to_target(self, target_url: str) -> Dict[str, Any]:
        with self._lock:
            st = dict(self._targets[target_url])
            base_cursors = dict(st["cursors"])

        cur_rev = self.db.data_revision
        runtime_snap = self._runtime_snapshot_fn()
        sess_env, sess_ms = self._build_session_sync_envelope(int(st["last_pushed_session_ms"] or 0))

        try:
            # 1. 容器首次启动先发零数据库查询的握手包，直接拾取镜像端持久化水位，避免重启全表重扫 Neon
            if not st["initialized"]:
                hs_resp = _request_peer_json(
                    self._http,
                    target_url,
                    self.config.push_secret,
                    "POST",
                    "/api/mirror/push",
                    json_body={
                        "handshake_only": True,
                        "data_revision": cur_rev,
                        "runtime": runtime_snap,
                        "session_sync": sess_env,
                    },
                    timeout=12.0,
                )
                remote_cursors = normalize_mirror_cursors(hs_resp.get("mirror_cursors"))
                remote_rev = int(hs_resp.get("known_revision") or 0)
                base_cursors = remote_cursors
                with self._lock:
                    t_mut = self._targets[target_url]
                    t_mut["initialized"] = True
                    t_mut["cursors"] = dict(remote_cursors)
                    t_mut["last_pushed_session_ms"] = sess_ms
                    t_mut["last_push_ms"] = now_ms()
                    t_mut["consecutive_failures"] = 0
                    t_mut["last_error"] = ""
                    if remote_rev == cur_rev and any(v > 0 for v in remote_cursors.values()):
                        t_mut["last_pushed_revision"] = cur_rev
                        return {"ok": True, "mode": "handshake_up_to_date"}

            # 2. 若无任何新数据库写入，仅发送纯内存车况心跳（0 Neon SQL 查询）
            with self._lock:
                already_rev = int(self._targets[target_url]["last_pushed_revision"] or 0)
                base_cursors = dict(self._targets[target_url]["cursors"])

            if already_rev >= cur_rev:
                _request_peer_json(
                    self._http,
                    target_url,
                    self.config.push_secret,
                    "POST",
                    "/api/mirror/push",
                    json_body={
                        "handshake_only": False,
                        "up_to_date": True,
                        "data_revision": cur_rev,
                        "runtime": runtime_snap,
                        "session_sync": sess_env,
                    },
                    timeout=12.0,
                )
                with self._lock:
                    t_mut = self._targets[target_url]
                    t_mut["last_pushed_session_ms"] = sess_ms
                    t_mut["last_push_ms"] = now_ms()
                    t_mut["consecutive_failures"] = 0
                    t_mut["last_error"] = ""
                return {"ok": True, "mode": "heartbeat_only"}

            # 3. 导出并分批推送增量变更集直至追平最新水位
            batches_sent = 0
            exported_rev = cur_rev
            while batches_sent < 40 and not self._stop_event.is_set():
                delta = self.db.export_mirror_delta(cursors=base_cursors, max_trips=80, max_points=1500)
                exported_rev = int(delta.get("data_revision") or cur_rev)
                push_resp = _request_peer_json(
                    self._http,
                    target_url,
                    self.config.push_secret,
                    "POST",
                    "/api/mirror/push",
                    json_body={
                        "handshake_only": False,
                        "data_revision": exported_rev,
                        "base_cursors": base_cursors,
                        "delta": delta,
                        "runtime": self._runtime_snapshot_fn(),
                        "session_sync": sess_env if batches_sent == 0 else None,
                    },
                    timeout=20.0,
                )
                next_cursors = normalize_mirror_cursors(
                    push_resp.get("mirror_cursors") or delta.get("next_cursors")
                )
                base_cursors = next_cursors
                batches_sent += 1
                with self._lock:
                    t_mut = self._targets[target_url]
                    t_mut["cursors"] = dict(next_cursors)
                    t_mut["last_pushed_session_ms"] = sess_ms
                    t_mut["last_push_ms"] = now_ms()
                    t_mut["consecutive_failures"] = 0
                    t_mut["last_error"] = ""
                if not delta.get("has_more"):
                    with self._lock:
                        self._targets[target_url]["last_pushed_revision"] = exported_rev
                    break

            return {"ok": True, "mode": "delta_pushed", "batches": batches_sent}
        except Exception as exc:
            err_msg = str(exc)[:180]
            with self._lock:
                t_mut = self._targets[target_url]
                t_mut["consecutive_failures"] = int(t_mut["consecutive_failures"] or 0) + 1
                t_mut["last_error"] = err_msg
            return {"ok": False, "error": err_msg}

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=30.0)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break
            cur_rev = self.db.data_revision
            cur_ms = now_ms()
            hb_gap_ms = self.config.idle_heartbeat_sec * 1000
            should_run = False
            with self._lock:
                if self._heartbeat_requested:
                    should_run = True
                else:
                    for st in self._targets.values():
                        if (not st["initialized"]) or int(st["last_pushed_revision"] or 0) < cur_rev:
                            should_run = True
                            break
                        if int(st["consecutive_failures"] or 0) > 0 and (cur_ms - int(st["last_push_ms"] or 0)) >= 15_000:
                            should_run = True
                            break
                        if (cur_ms - int(st["last_push_ms"] or 0)) >= hb_gap_ms:
                            should_run = True
                            break
            if should_run:
                self.push_once_all()


class MirrorSyncManager:
    """国内只读加速镜像与控制透传协调器（仅在配置了 UPSTREAM_URL 时激活）。"""

    MAX_OUTBOX_ITEMS = 200

    def __init__(
        self,
        db: TrackerDatabase,
        config: MirrorRoleConfig,
        http_session: Optional[requests.Session] = None,
    ) -> None:
        self.db = db
        self.config = config
        self._http = http_session or requests.Session()
        self._owns_http = http_session is None
        self._lock = threading.RLock()
        self._sync_io_lock = threading.Lock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._initial_sync_done = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self._known_revision: int = 0
        self._last_sync_ms: int = 0
        self._upstream_ok: bool = True
        self._last_sync_error: str = ""
        self._cached_session_summary: Dict[str, Any] = LeapSession().masked_summary()
        self._cached_poller_snapshot: Dict[str, Any] = {
            "running": True,
            "paused": False,
            "last_poll_ms": 0,
            "next_interval_sec": 90,
            "boost_active": False,
            "boost_remaining_sec": 0,
            "last_boost_reason": "",
            "consecutive_errors": 0,
            "consecutive_waf_blocks": 0,
            "waf_circuit_open": False,
            "last_error": "",
            "last_result": {},
            "config": {},
        }
        self._cached_live_vehicle: Optional[Dict[str, Any]] = None
        self._init_persistent_state()

    def _upstream_fingerprint(self) -> str:
        return hashlib.sha256(self.config.upstream_url.lower().encode("utf-8")).hexdigest()[:16]

    def _init_persistent_state(self) -> None:
        if not self.config.is_mirror:
            return
        fp = self._upstream_fingerprint()
        stored_fp = self.db.get_meta(META_MIRROR_UPSTREAM_FP, "")
        if stored_fp != fp:
            self.db.set_meta(META_MIRROR_UPSTREAM_FP, fp)
            self.db.set_meta(META_MIRROR_PULL_CURSORS, json.dumps(empty_mirror_cursors(), separators=(",", ":")))
            self.db.set_meta(META_MIRROR_INITIAL_SEED_DONE, "0")

        raw_rt = self.db.get_meta(META_MIRROR_CACHED_RUNTIME, "")
        if raw_rt:
            try:
                parsed_rt = json.loads(raw_rt)
                if isinstance(parsed_rt, dict):
                    if isinstance(parsed_rt.get("session"), dict):
                        self._cached_session_summary = dict(parsed_rt["session"])
                    if isinstance(parsed_rt.get("poller"), dict):
                        self._cached_poller_snapshot = {**self._cached_poller_snapshot, **parsed_rt["poller"]}
            except Exception:
                pass

        local_sess = self.db.load_session()
        if local_sess and local_sess.selected_vin and not self._cached_session_summary.get("logged_in"):
            self._cached_session_summary = local_sess.masked_summary()

        if self.db.get_meta(META_MIRROR_INITIAL_SEED_DONE, "0") != "1":
            try:
                stats = self.db.get_stats()
                if int(stats.get("trip_count") or 0) == 0 and local_sess is None:
                    self.db.set_meta(META_MIRROR_INITIAL_SEED_DONE, "1")
            except Exception:
                pass

    def get_pull_cursors(self) -> Dict[str, int]:
        raw = self.db.get_meta(META_MIRROR_PULL_CURSORS, "")
        if not raw:
            return empty_mirror_cursors()
        try:
            return normalize_mirror_cursors(json.loads(raw))
        except Exception:
            return empty_mirror_cursors()

    def _save_pull_cursors(self, cursors: Dict[str, int]) -> None:
        clean = normalize_mirror_cursors(cursors)
        self.db.set_meta(META_MIRROR_PULL_CURSORS, json.dumps(clean, separators=(",", ":")))

    def _load_outbox(self) -> List[Dict[str, Any]]:
        raw = self.db.get_meta(META_MIRROR_PENDING_OUTBOX, "")
        if not raw:
            return []
        try:
            arr = json.loads(raw)
            return [x for x in arr if isinstance(x, dict)] if isinstance(arr, list) else []
        except Exception:
            return []

    def _save_outbox(self, items: List[Dict[str, Any]]) -> None:
        trimmed = items[-self.MAX_OUTBOX_ITEMS :] if items else []
        self.db.set_meta(
            META_MIRROR_PENDING_OUTBOX,
            json.dumps(trimmed, ensure_ascii=False, separators=(",", ":")) if trimmed else "",
        )

    def enqueue_upstream_mutation(self, op: str, payload: Dict[str, Any]) -> None:
        """将用户在镜像侧执行的低频数据修改写入持久化 Outbox 并立即唤醒后台协程同步至上游主库。"""
        if not self.config.is_mirror:
            return
        with self._lock:
            box = self._load_outbox()
            box.append({"op": op, "payload": payload, "ts_ms": now_ms()})
            self._save_outbox(box)
        self._wake_event.set()

    def flush_outbox(self) -> int:
        """按序将镜像端累积的用户写操作重放至上游主库；任一请求因网络抖动失败时保留剩余队列待下次重试。"""
        if not self.config.is_mirror:
            return 0
        with self._lock:
            pending = self._load_outbox()
        if not pending:
            return 0

        flushed = 0
        remaining: List[Dict[str, Any]] = []
        failed = False
        for idx, item in enumerate(pending):
            if failed:
                remaining.append(item)
                continue
            op = str(item.get("op") or "")
            body = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            try:
                if op == "delete_trip":
                    tid = int(body.get("trip_id") or 0)
                    if tid > 0:
                        _request_peer_json(
                            self._http,
                            self.config.upstream_url,
                            self.config.upstream_secret,
                            "POST",
                            f"/api/trips/{tid}/delete",
                            json_body={},
                            timeout=15.0,
                        )
                elif op == "sync_charge_ledger":
                    _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/charge-ledger/sync",
                        json_body=body,
                        timeout=18.0,
                    )
                elif op == "sync_vehicle_profile":
                    _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/vehicle-profile/sync",
                        json_body=body,
                        timeout=15.0,
                    )
                elif op == "update_trip_locations":
                    _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/trips/locations",
                        json_body=body,
                        timeout=15.0,
                    )
                elif op == "update_trip_ec":
                    _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/trips/update-ec",
                        json_body=body,
                        timeout=15.0,
                    )
                elif op == "import_trips_archive":
                    _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/backup/import-trips",
                        json_body=body,
                        timeout=25.0,
                    )
                flushed += 1
            except UpstreamProxyError as exc:
                if 400 <= exc.status_code < 500 and exc.status_code not in (401, 403, 408, 429):
                    # 参数级 4xx 不阻塞后续队列
                    flushed += 1
                else:
                    failed = True
                    remaining.append(item)
            except Exception:
                failed = True
                remaining.append(item)

        with self._lock:
            current_box = self._load_outbox()
            newly_appended = current_box[len(pending) :] if len(current_box) >= len(pending) else []
            self._save_outbox(remaining + newly_appended)
        return flushed

    def _update_runtime_cache(self, runtime: Optional[Dict[str, Any]]) -> None:
        if not isinstance(runtime, dict):
            return
        persist_needed = False
        with self._lock:
            sess = runtime.get("session")
            if isinstance(sess, dict):
                if sess != self._cached_session_summary:
                    persist_needed = True
                self._cached_session_summary = dict(sess)
            poller = runtime.get("poller")
            if isinstance(poller, dict):
                prev_paused = self._cached_poller_snapshot.get("paused")
                self._cached_poller_snapshot = dict(poller)
                if poller.get("paused") != prev_paused:
                    persist_needed = True
            if "live_vehicle" in runtime:
                lv = runtime.get("live_vehicle")
                self._cached_live_vehicle = dict(lv) if isinstance(lv, dict) else None
            self._last_sync_ms = now_ms()
            self._upstream_ok = True
            self._last_sync_error = ""

        if persist_needed:
            try:
                self.db.set_meta(
                    META_MIRROR_CACHED_RUNTIME,
                    json.dumps(
                        {
                            "session": self._cached_session_summary,
                            "poller": {
                                "running": bool(self._cached_poller_snapshot.get("running", True)),
                                "paused": bool(self._cached_poller_snapshot.get("paused", False)),
                                "last_poll_ms": int(self._cached_poller_snapshot.get("last_poll_ms") or 0),
                                "next_interval_sec": int(self._cached_poller_snapshot.get("next_interval_sec") or 90),
                            },
                        },
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                )
            except Exception:
                pass

    def receive_upstream_push(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """处理上游主采集节点主动推送的增量包或实时车况心跳。"""
        if not isinstance(payload, dict):
            raise ValueError("push payload 必须为对象")
        if self.db.get_meta(META_MIRROR_INITIAL_SEED_DONE, "0") != "1":
            self._wake_event.set()
            raise UpstreamProxyError("镜像节点正在合并本地历史存量数据，请稍后重试推送", status_code=503)

        sess_sync = payload.get("session_sync")
        if isinstance(sess_sync, dict) and isinstance(sess_sync.get("session"), dict):
            try:
                self.db.sync_session_if_newer(
                    sess_sync["session"],
                    int(sess_sync.get("updated_at_ms") or 0),
                )
            except Exception:
                pass

        self._update_runtime_cache(payload.get("runtime") if isinstance(payload.get("runtime"), dict) else None)
        incoming_rev = int(payload.get("data_revision") or 0)

        if payload.get("handshake_only") is True or payload.get("up_to_date") is True:
            with self._lock:
                cur_cursors = self.get_pull_cursors()
                if payload.get("up_to_date") is True and incoming_rev > 0 and self._known_revision == incoming_rev:
                    self._known_revision = incoming_rev
                return {
                    "ok": True,
                    "applied": {},
                    "mirror_cursors": cur_cursors,
                    "known_revision": self._known_revision,
                }

        delta = payload.get("delta")
        applied_stats: Dict[str, int] = {}
        need_gap_pull = False

        with self._sync_io_lock:
            local_cursors = self.get_pull_cursors()
            if isinstance(delta, dict):
                applied_stats = self.db.apply_mirror_delta(delta)
                base_raw = payload.get("base_cursors")
                next_raw = delta.get("next_cursors")
                if isinstance(base_raw, dict) and isinstance(next_raw, dict):
                    norm_base = normalize_mirror_cursors(base_raw)
                    norm_next = normalize_mirror_cursors(next_raw)
                    if norm_base == local_cursors:
                        self._save_pull_cursors(norm_next)
                        local_cursors = norm_next
                        if not delta.get("has_more") and incoming_rev > 0:
                            with self._lock:
                                self._known_revision = incoming_rev
                    else:
                        # 推送批次与本地水位存在断层：数据已幂等落库，立即唤醒后台补拉弥合断层游标
                        need_gap_pull = True
                else:
                    need_gap_pull = True

        if need_gap_pull:
            self._wake_event.set()

        with self._lock:
            known_rev = self._known_revision
        return {
            "ok": True,
            "applied": applied_stats,
            "mirror_cursors": local_cursors,
            "known_revision": known_rev,
        }

    def _seed_local_history_to_upstream_once(self) -> None:
        """首次切换为镜像模式时，若本地 SQLite 存有此前独立采集的历史行程/账本/更新凭据，一次性幂等合并回上游主库，确保切换 0 丢单。"""
        if not self.config.is_mirror:
            return
        if self.db.get_meta(META_MIRROR_INITIAL_SEED_DONE, "0") == "1":
            return

        self.db.settle_or_prune_orphan_local_active_trips()

        # 1. 若本地存有更新的零跑会话凭据，LWW 安全同步至上游
        local_sess_dict, local_sess_ms = self.db.get_session_with_meta()
        if local_sess_dict and local_sess_ms > 0:
            _request_peer_json(
                self._http,
                self.config.upstream_url,
                self.config.upstream_secret,
                "POST",
                "/api/mirror/sync-session",
                json_body={"session": local_sess_dict, "updated_at_ms": local_sess_ms},
                timeout=15.0,
            )

        # 2. 导出本地已完结行程、健康快照、爱车档案与充电账本并幂等合并至上游
        archive = self.db.export_completed_archive_for_seed(batch_trips=25)
        trip_batches: List[List[Dict[str, Any]]] = archive["trip_batches"]
        health_snaps: List[Dict[str, Any]] = archive["health_snapshots"]

        if trip_batches or health_snaps:
            batches_to_send = trip_batches if trip_batches else [[]]
            for idx, batch in enumerate(batches_to_send):
                _request_peer_json(
                    self._http,
                    self.config.upstream_url,
                    self.config.upstream_secret,
                    "POST",
                    "/api/backup/import-trips",
                    json_body={
                        "trips": batch,
                        "health_snapshots": health_snaps[:200] if idx == 0 else None,
                    },
                    timeout=25.0,
                )

        for v_vin, prof in archive["profiles_by_vin"].items():
            _request_peer_json(
                self._http,
                self.config.upstream_url,
                self.config.upstream_secret,
                "POST",
                "/api/vehicle-profile/sync",
                json_body={"vin": v_vin, "profile": prof},
                timeout=15.0,
            )

        for v_vin, ledger in archive["ledgers_by_vin"].items():
            _request_peer_json(
                self._http,
                self.config.upstream_url,
                self.config.upstream_secret,
                "POST",
                "/api/charge-ledger/sync",
                json_body={
                    "vin": v_vin,
                    "anchor": ledger.get("anchor"),
                    "cycles": ledger.get("cycles"),
                    "pricing": ledger.get("pricing"),
                },
                timeout=20.0,
            )

        self.db.set_meta(META_MIRROR_INITIAL_SEED_DONE, "1")

    def pull_delta_until_caught_up(self, max_batches: int = 40) -> Dict[str, Any]:
        """向上游主采集节点执行一次完整对账：先刷清本地 Outbox，再按水位游标增量拉取直至追平。"""
        if not self.config.is_mirror:
            return {"ok": False, "reason": "not_mirror"}

        try:
            self._seed_local_history_to_upstream_once()
            self.flush_outbox()

            batches = 0
            total_trips = 0
            total_points = 0

            with self._sync_io_lock:
                while batches < max_batches and not self._stop_event.is_set():
                    cur_cursors = self.get_pull_cursors()
                    has_cursor_progress = any(v > 0 for v in cur_cursors.values())
                    with self._lock:
                        known_rev = self._known_revision if has_cursor_progress else 0

                    resp = _request_peer_json(
                        self._http,
                        self.config.upstream_url,
                        self.config.upstream_secret,
                        "POST",
                        "/api/mirror/pull",
                        json_body={
                            "cursors": cur_cursors,
                            "known_revision": known_rev,
                            "max_trips": 100,
                            "max_points": 2000,
                        },
                        timeout=22.0,
                    )

                    sess_sync = resp.get("session_sync")
                    if isinstance(sess_sync, dict) and isinstance(sess_sync.get("session"), dict):
                        try:
                            self.db.sync_session_if_newer(
                                sess_sync["session"],
                                int(sess_sync.get("updated_at_ms") or 0),
                            )
                        except Exception:
                            pass

                    self._update_runtime_cache(resp.get("runtime") if isinstance(resp.get("runtime"), dict) else None)
                    remote_rev = int(resp.get("data_revision") or 0)

                    if resp.get("up_to_date") is True:
                        with self._lock:
                            if remote_rev > 0:
                                self._known_revision = remote_rev
                        break

                    delta = resp.get("delta")
                    if not isinstance(delta, dict):
                        break

                    applied = self.db.apply_mirror_delta(delta)
                    total_trips += int(applied.get("trips_upserted") or 0)
                    total_points += int(applied.get("points_inserted") or 0)
                    next_cursors = normalize_mirror_cursors(delta.get("next_cursors"))
                    self._save_pull_cursors(next_cursors)
                    batches += 1

                    if not delta.get("has_more"):
                        with self._lock:
                            if remote_rev > 0:
                                self._known_revision = remote_rev
                        break

            self._initial_sync_done.set()
            return {
                "ok": True,
                "batches": batches,
                "trips_upserted": total_trips,
                "points_inserted": total_points,
            }
        except Exception as exc:
            err_msg = str(exc)[:180]
            with self._lock:
                self._upstream_ok = False
                self._last_sync_error = err_msg
            self._initial_sync_done.set()
            return {"ok": False, "error": err_msg}

    def start(self) -> None:
        if not self.config.is_mirror:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.set()
        self._thread = threading.Thread(target=self._loop, name="leap-mirror-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        if self._owns_http:
            try:
                self._http.close()
            except Exception:
                pass

    def wake(self) -> None:
        if self.config.is_mirror:
            self._wake_event.set()

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            res = self.pull_delta_until_caught_up()
            wait_sec = float(self.config.pull_interval_sec) if res.get("ok") else 20.0
            self._wake_event.wait(timeout=wait_sec)
            self._wake_event.clear()

    # ------------------------------------------------------------ 本地状态合成与上游控制透传

    def status_overlay(self) -> Dict[str, Any]:
        with self._lock:
            local_sess = self.db.load_session()
            sess_summary = (
                dict(self._cached_session_summary)
                if self._cached_session_summary.get("logged_in")
                else (local_sess.masked_summary() if local_sess else dict(self._cached_session_summary))
            )
            return {
                "session": sess_summary,
                "poller": dict(self._cached_poller_snapshot),
                "live_vehicle": dict(self._cached_live_vehicle) if isinstance(self._cached_live_vehicle, dict) else None,
                "mirror": {
                    "enabled": True,
                    "role": "mirror",
                    "upstream_ok": self._upstream_ok,
                    "last_sync_ms": self._last_sync_ms,
                    "last_sync_error": self._last_sync_error,
                    "known_revision": self._known_revision,
                    "pending_outbox": len(self._load_outbox()),
                },
            }

    def live_vehicle_snapshot(self, _vin: Optional[str] = None) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._cached_live_vehicle) if isinstance(self._cached_live_vehicle, dict) else None

    def resolved_default_vin(self) -> str:
        local_sess = self.db.load_session()
        if local_sess and local_sess.selected_vin:
            return local_sess.selected_vin.strip()
        return ""

    def forward_request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        timeout: float = 20.0,
        pull_after: bool = False,
    ) -> Dict[str, Any]:
        res = _request_peer_json(
            self._http,
            self.config.upstream_url,
            self.config.upstream_secret,
            method=method,
            path=path,
            params=params,
            json_body=json_body,
            timeout=timeout,
        )
        if pull_after:
            self.pull_delta_until_caught_up(max_batches=5)
        return res

    def forward_session_import(self, raw_auth: str, phone: str = "", vin: str = "") -> Dict[str, Any]:
        try:
            res = self.forward_request(
                "POST",
                "/api/session/import",
                json_body={"raw_auth": raw_auth, "phone": phone, "vin": vin},
                timeout=25.0,
                pull_after=True,
            )
            if isinstance(res.get("session"), dict):
                self._update_runtime_cache({"session": res["session"]})
            return res
        except UpstreamProxyError as exc:
            if 400 <= exc.status_code < 500:
                raise LeapApiError(str(exc), http_status=exc.status_code) from exc
            raise

    def forward_session_clear(self) -> Dict[str, Any]:
        self.db.clear_session()
        with self._lock:
            self._cached_session_summary = LeapSession().masked_summary()
            self._cached_live_vehicle = None
        return self.forward_request("POST", "/api/session/clear", json_body={}, timeout=15.0)

    def forward_poll_once(self) -> Dict[str, Any]:
        res = self.forward_request("POST", "/api/poll/once", json_body={}, timeout=25.0, pull_after=True)
        return res

    def forward_poller_control(self, paused: bool) -> Dict[str, Any]:
        res = self.forward_request("POST", "/api/poller/control", json_body={"paused": bool(paused)}, timeout=15.0)
        with self._lock:
            self._cached_poller_snapshot = {
                **self._cached_poller_snapshot,
                "paused": bool(res.get("paused", paused)),
            }
        self.wake()
        return res

    def forward_poller_boost(self, duration_sec: int = 300, reason: str = "app_open") -> Dict[str, Any]:
        body = {"duration_sec": int(duration_sec), "reason": str(reason or "app_open")[:32]}
        try:
            res = self.forward_request("POST", "/api/poller/boost", json_body=body, timeout=4.5)
            with self._lock:
                self._cached_poller_snapshot = {
                    **self._cached_poller_snapshot,
                    "boost_active": bool(res.get("boost_active", True)),
                    "boost_remaining_sec": int(res.get("boost_remaining_sec") or duration_sec),
                }
            return res
        except Exception:
            # 若海外节点正在从休眠冷启动（>4.5s），立即向手机端返回成功并在后台异步完成唤醒，防止阻塞客户端
            def _bg_boost() -> None:
                try:
                    self.forward_request("POST", "/api/poller/boost", json_body=body, timeout=20.0)
                except Exception:
                    pass

            threading.Thread(target=_bg_boost, name="leap-mirror-bg-boost", daemon=True).start()
            return {
                "ok": True,
                "paused": bool(self._cached_poller_snapshot.get("paused", False)),
                "boost_active": True,
                "boost_remaining_sec": int(duration_sec),
                "queued_upstream": True,
            }
