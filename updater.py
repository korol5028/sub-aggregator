import base64
import json
import re
import os
import shutil
import socket
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from collections import Counter
from itertools import zip_longest
from pathlib import Path

ROOT = Path(__file__).parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "output"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")


REPORT = []


def b64decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")


def xray_links(data) -> list[str]:
    """Подписка в виде JSON-массива конфигов Xray -> обычные ссылки (имя из remarks)."""
    if isinstance(data, dict):
        data = [data]
    q = urllib.parse.quote
    links = []
    for cfg in data:
        name = q(str(cfg.get("remarks", "")))
        for ob in cfg.get("outbounds", []):
            proto = ob.get("protocol")
            st = ob.get("streamSettings", {}) or {}
            net = {"raw": "tcp"}.get(st.get("network", "tcp"), st.get("network", "tcp"))
            sec = st.get("security", "none")
            par = {}
            try:
                if proto == "vless":
                    v = ob["settings"]["vnext"][0]
                    u = v["users"][0]
                    host, port, cred = v["address"], v["port"], u["id"]
                    par["encryption"] = u.get("encryption", "none")
                    if u.get("flow"):
                        par["flow"] = u["flow"]
                elif proto == "trojan":
                    v = ob["settings"]["servers"][0]
                    host, port, cred = v["address"], v["port"], v["password"]
                elif proto == "shadowsocks":
                    v = ob["settings"]["servers"][0]
                    raw = base64.b64encode(f'{v["method"]}:{v["password"]}'.encode()).decode()
                    links.append(f'ss://{raw}@{v["address"]}:{v["port"]}#{name}')
                    continue
                elif proto == "hysteria":
                    v = ob["settings"]
                    t = st.get("tlsSettings", {})
                    auth = st.get("hysteriaSettings", {}).get("auth", "")
                    par = {"sni": t.get("serverName", ""), "alpn": ",".join(t.get("alpn", ["h3"]))}
                    for m in st.get("hysteriaSettings", {}).get("udpmask", []):
                        if m.get("type") == "salamander":
                            par["obfs"] = "salamander"
                            par["obfs-password"] = m.get("settings", {}).get("password", "")
                    qs = urllib.parse.urlencode({k: x for k, x in par.items() if x})
                    links.append(f'hysteria2://{q(auth, safe="")}@{v["address"]}:{v["port"]}?{qs}#{name}')
                    continue
                else:
                    continue
            except (KeyError, IndexError, TypeError):
                continue
            par["type"] = net
            par["security"] = sec
            if sec == "tls":
                t = st.get("tlsSettings", {})
                par.update(sni=t.get("serverName", ""), fp=t.get("fingerprint", ""),
                           alpn=",".join(a.strip() for a in t.get("alpn", [])))
            elif sec == "reality":
                r = st.get("realitySettings", {})
                par.update(sni=r.get("serverName", ""), fp=r.get("fingerprint", ""),
                           pbk=r.get("publicKey", ""), sid=r.get("shortId", ""), spx=r.get("spiderX", ""))
            if net == "ws":
                w = st.get("wsSettings", {})
                par.update(path=w.get("path", "/"), host=(w.get("headers") or {}).get("Host", ""))
            elif net == "grpc":
                par["serviceName"] = st.get("grpcSettings", {}).get("serviceName", "")
            elif net == "xhttp":
                x = st.get("xhttpSettings", {})
                par.update(path=x.get("path", "/"), host=x.get("host", ""), mode=x.get("mode", ""))
                if x.get("extra"):
                    par["extra"] = json.dumps(x["extra"], separators=(",", ":"))
            qs = urllib.parse.urlencode({k: x for k, x in par.items() if x != ""})
            links.append(f"{proto}://{q(str(cred), safe='')}@{host}:{port}?{qs}#{name}")
    return links


def fetch(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8", "ignore").strip()
    if text[:1] in "[{":  # подписка в виде JSON-конфигов Xray
        try:
            return xray_links(json.loads(text))
        except Exception:
            return []
    if "://" not in text:  # подписка в base64
        text = b64decode(text)
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]


def get_name(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            return json.loads(b64decode(link[8:])).get("ps", "")
        except Exception:
            return ""
    return urllib.parse.unquote(link.partition("#")[2])


def set_name(link: str, name: str) -> str:
    if link.startswith("vmess://"):
        data = json.loads(b64decode(link[8:]))
        data["ps"] = name
        raw = json.dumps(data, ensure_ascii=False).encode()
        return "vmess://" + base64.b64encode(raw).decode()
    return link.partition("#")[0] + "#" + urllib.parse.quote(name)


def dedupe_key(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            d = json.loads(b64decode(link[8:]))
            return f"vmess|{d.get('add')}|{d.get('port')}|{d.get('id')}"
        except Exception:
            pass
    return link.partition("#")[0]


def new_name(old: str, brand: str) -> str:
    for rule in CFG["keyword_rules"]:
        if any(re.search(p, old, re.IGNORECASE) for p in rule["patterns"]):
            return f'{rule["label"]} | {brand}'
    m = FLAG_RE.search(old)
    if m:
        flag = m.group()
        code = "".join(chr(ord(c) - 0x1F1E6 + 65) for c in flag)
        return f'{flag} {CFG["countries"].get(code, code)} | {brand}'
    return f'{CFG["fallback"]} | {brand}'


TEST_URL = "http://www.gstatic.com/generate_204"
INTERVAL = 300  # сек, как часто клиент перепроверяет задержку
AUTO_ALL = "⚡ Авто выбор"
AUTO_LTE = "📶 Авто LTE"
MANUAL = "🚀 Выбор"


def to_clash(link: str, name: str):
    """vless:// и trojan:// -> словарь прокси для Clash/Mihomo. Остальное пропускаем."""
    scheme = link.split("://", 1)[0]
    if scheme not in ("vless", "trojan"):
        return None
    u = urllib.parse.urlparse(link)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not (u.hostname and u.port and u.username):
        return None
    net = q.get("type", "tcp")
    if net not in ("tcp", "ws", "grpc"):
        return None
    p = {"name": name, "type": scheme, "server": u.hostname, "port": u.port,
         "udp": True, "network": net}
    p["uuid" if scheme == "vless" else "password"] = urllib.parse.unquote(u.username)
    sec = q.get("security", "tls" if scheme == "trojan" else "none")
    if sec in ("tls", "reality"):
        p["tls"] = True
        if q.get("sni"):
            p["servername" if scheme == "vless" else "sni"] = q["sni"]
        if q.get("fp"):
            p["client-fingerprint"] = q["fp"]
        if q.get("alpn"):
            p["alpn"] = q["alpn"].split(",")
    if sec == "reality":
        p["reality-opts"] = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
    if q.get("flow"):
        p["flow"] = q["flow"]
    if net == "ws":
        p["ws-opts"] = {"path": urllib.parse.unquote(q.get("path", "/")),
                        "headers": {"Host": q.get("host", "")}}
    elif net == "grpc":
        p["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
    return p


def write_clash(named: list) -> None:
    proxies = []
    for l, n in named:
        try:
            x = to_clash(l, n)
        except Exception:
            x = None
        if x:
            proxies.append(x)
    if not proxies:
        return
    names = [x["name"] for x in proxies]
    lte = [n for n in names if n.startswith(CFG["keyword_rules"][0]["label"])]
    auto = lambda title, items: {"name": title, "type": "url-test", "proxies": items,
                                 "url": TEST_URL, "interval": INTERVAL, "tolerance": 50}
    groups = [auto(AUTO_ALL, names)]
    if lte:
        groups.append(auto(AUTO_LTE, lte))
    groups.insert(0, {"name": MANUAL, "type": "select",
                      "proxies": [g["name"] for g in groups] + names})
    cfg = {"mixed-port": 7890, "mode": "rule", "proxies": proxies,
           "proxy-groups": groups, "rules": [f"MATCH,{MANUAL}"]}
    # JSON — валидный YAML, Clash/Mihomo его читает
    (OUT / "clash.yaml").write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Clash: {len(proxies)} прокси, LTE: {len(lte)}")


def write_json(named: list) -> None:
    items = []
    for link, name in named:
        proto = link.split("://", 1)[0]
        host = port = None
        if proto == "vmess":
            try:
                d = json.loads(b64decode(link[8:]))
                host, port = d.get("add"), int(d.get("port", 0))
            except Exception:
                pass
        else:
            u = urllib.parse.urlparse(link)
            host = u.hostname
            try:
                port = u.port
            except ValueError:  # например "443,5000-6000" у hysteria2
                port = None
        items.append({
            "name": name,
            "protocol": proto,
            "server": host,
            "port": port,
            "lte": name.startswith(CFG["keyword_rules"][0]["label"]),
            "link": set_name(link, name),
        })
    data = {"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "count": len(items), "servers": items}
    (OUT / "servers.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


AUTO_MAX = 100  # сколько серверов в авто-группе (все сразу тормозят приложение)


def to_xray(link: str, tag: str):
    """vless:// и trojan:// -> outbound для Xray. Остальное пропускаем."""
    scheme = link.split("://", 1)[0]
    if scheme not in ("vless", "trojan", "hysteria2", "hy2"):
        return None
    u = urllib.parse.urlparse(link)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not (u.hostname and u.port and u.username):
        return None
    if scheme in ("hysteria2", "hy2"):
        hs = {"version": 2, "auth": urllib.parse.unquote(u.username)}
        if q.get("obfs") == "salamander":
            hs["udpmask"] = [{"type": "salamander", "settings": {"password": q.get("obfs-password", "")}}]
        return {"tag": tag, "protocol": "hysteria",
                "settings": {"address": u.hostname, "port": u.port, "version": 2},
                "streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": hs,
                                   "tlsSettings": {"serverName": q.get("sni", u.hostname),
                                                   "alpn": q.get("alpn", "h3").split(",")}}}
    net = q.get("type", "tcp")
    if net not in ("tcp", "ws", "grpc", "xhttp"):
        return None
    secret = urllib.parse.unquote(u.username)
    if scheme == "vless":
        user = {"id": secret, "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            user["flow"] = q["flow"]
        settings = {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]}
    else:
        settings = {"servers": [{"address": u.hostname, "port": u.port, "password": secret}]}
    sec = q.get("security", "tls" if scheme == "trojan" else "none")
    ss = {"network": net, "security": sec if sec in ("tls", "reality") else "none"}
    if sec == "tls":
        ss["tlsSettings"] = {"serverName": q.get("sni", u.hostname),
                             "fingerprint": q.get("fp", "chrome")}
        if q.get("alpn"):
            ss["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif sec == "reality":
        ss["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
                                 "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                 "spiderX": urllib.parse.unquote(q.get("spx", ""))}
    if net == "ws":
        ss["wsSettings"] = {"path": urllib.parse.unquote(q.get("path", "/")),
                            "headers": {"Host": q.get("host", "")}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    elif net == "xhttp":
        xs = {"path": urllib.parse.unquote(q.get("path", "/")), "host": q.get("host", "")}
        if q.get("mode"):
            xs["mode"] = q["mode"]
        if q.get("extra"):
            try:
                xs["extra"] = json.loads(q["extra"])
            except ValueError:
                pass
        ss["xhttpSettings"] = xs
    return {"tag": tag, "protocol": scheme, "settings": settings, "streamSettings": ss}


def _auto_config(title: str, items: list) -> dict:
    """items: [(name, outbound)] -> готовый конфиг Happ/Xray: балансировщик leastPing,
    российские сайты напрямую (как в ручной подписке), DNS и fakedns."""
    obs = [dict(o, tag=f"srv-{i}") for i, (_, o) in enumerate(items)]
    direct = CFG.get("direct_domains", [])
    ru_dns = ["geosite:private", "geosite:category-ru"] + direct
    rules = [
        {"type": "field", "ip": ["94.140.14.14"], "port": "443", "balancerTag": "auto"},
        {"type": "field", "ip": ["77.88.8.8"], "port": "443", "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:telegram"], "balancerTag": "auto"},
        {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
        {"type": "field", "domain": ru_dns, "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:private", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                 "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"],
         "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
    ]
    return {
        "remarks": title,
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {"dns.adguard-dns.com": "94.140.14.14", "77.88.8.8": "77.88.8.8",
                      "domain:googleapis.cn": "googleapis.com"},
            "queryStrategy": "UseIP",
            "servers": [
                "https://dns.adguard-dns.com/dns-query",
                {"address": "https://dns.adguard-dns.com/dns-query", "domains": ["geosite:telegram"]},
                {"address": "https://77.88.8.8/dns-query", "domains": ru_dns},
            ],
        },
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 10000}],
        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}}],
        "outbounds": obs + [{"tag": "direct", "protocol": "freedom"},
                            {"tag": "block", "protocol": "blackhole"}],
        "observatory": {"subjectSelector": ["srv-"], "probeUrl": TEST_URL,
                        "probeInterval": f"{INTERVAL // 60}m", "enableConcurrency": True},
        "routing": {"domainStrategy": "AsIs",
                    "balancers": [{"tag": "auto", "selector": ["srv-"],
                                   "strategy": {"type": "leastPing"}, "fallbackTag": "srv-0"}],
                    "rules": rules},
        "policy": {"levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4, "uplinkOnly": 1}},
                   "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "stats": {},
    }


def _interleave(pairs: list) -> list:
    if CFG.get("fastest_first", True):
        return list(pairs)  # уже отсортировано по пингу
    """Чередуем источники (по бренду), чтобы в авто-группу попали серверы из всех."""
    buckets = {}
    for name, ob in pairs:
        brand = re.sub(r"\s+\d+$", "", name.rsplit(" | ", 1)[-1])
        buckets.setdefault(brand, []).append((name, ob))
    return [x for row in zip_longest(*buckets.values()) for x in row if x]


def write_xray(named: list) -> None:
    """Одна запись (мульти-прокси) на страну; в названии бренды всех источников группы."""
    pairs = []
    for link, name in named:
        try:
            ob = to_xray(link, "srv")
        except Exception:
            ob = None
        if ob:
            pairs.append((name, ob))
    if not pairs:
        return
    pairs, alive_stats = sort_alive(pairs)  # живые серверы первыми
    pairs = [p for p in pairs if p[1].get("protocol") not in CFG.get("exclude_protocols", ["hysteria"])]  # UDP/hysteria часто ломают Happ
    lte_label = CFG["keyword_rules"][0]["label"]
    order = [src["brand"] for src in CFG["sources"]]
    groups = {}
    for name, ob in pairs:
        groups.setdefault(name.rsplit(" | ", 1)[0], []).append((name, ob))

    def title(key, items):
        brands = {re.sub(r"\s+\d+$", "", n.rsplit(" | ", 1)[-1]) for n, _ in items}
        ordered = [b for b in order if b in brands] + sorted(brands - set(order))
        name = f"{key} Авто" if CFG.get("auto_in_names", False) else key
        if CFG.get("brands_in_names", False):
            name += f" | {' '.join(ordered)}"
        suffix = CFG.get("name_suffix", "")
        return f"{name} {suffix}".strip()

    base = _interleave(pairs)[:CFG.get("all_max") or None]  # общий набор серверов для всех записей
    entries = [("all", None, base)]  # (вид записи, параметр названия, свои серверы)
    keys = sorted(groups, key=lambda k: (not k.startswith(lte_label), -len(groups[k])))
    limit = CFG.get("max_entries", 20) - 1 - (1 if _names().get("author") else 0)  # минус общая группа и строка с автором
    for k in keys[:max(limit, 0)]:
        if k.startswith(lte_label):
            entries.append(("lte_auto", None, _interleave(groups[k])))
        else:
            flag, _, country = k.partition(" ")
            entries.append(("country", (flag, country), _interleave(groups[k])))
    if _names().get("author"):  # последняя запись: подпись автора (внутри тот же автовыбор)
        entries.append(("author", None, base))
    # служебная запись: Happ не показывает её как сервер, поле ниже читается как описание подписки
    info = None  # служебная запись с пустыми outbounds могла ронять Happ; выключено
    cap = CFG.get("all_max") or None
    configs = []
    for kind, arg, own in entries:
        if kind == "all":  # общий автовыбор: все серверы
            items = base[:cap]
        elif kind == "lte_auto":  # LTE-записи: сначала LTE-серверы, потом остальные
            items = (own + [x for x in base if all(x[1] is not y[1] for y in own)])[:cap]
        else:  # страны: только свои обычные серверы
            items = own[:cap]
        head = items[0]
        configs.append(_auto_config(entry_name(kind, arg, head[1]), items))
    configs.sort(key=lambda c: 2 if "Автор" in c["remarks"] else (1 if "LTE" in c["remarks"] else 0))  # LTE внизу
    all_cfg = configs[0]
    (OUT / "xray.json").write_text(json.dumps(([info] if info else []) + configs, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    sig = lambda c: frozenset(json.dumps({k: v for k, v in o.items() if k != "tag"}, sort_keys=True)
                              for o in c["outbounds"])
    same = len({sig(c) for c in configs}) == 1
    (OUT / "report.txt").write_text("\n".join(REPORT + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"серверов скачано (без дублей): {len(named)}",
        f"подошли для автовыбора: {len(pairs)}",
        f"записей в xray.json: {len(configs)}",
        f"набор серверов у всех записей одинаковый: {'да' if same else 'НЕТ'}",
    ]), encoding="utf-8")
    print(f"Xray JSON: {len(configs)} записей из {len(keys) + 1} возможных")



def write_same_auto(named: list) -> None:
    """Все записи сохраняют свои имена, но внутри у каждой один и тот же автовыбор по всем серверам."""
    pairs = []
    for link, name in named:
        try:
            ob = to_xray(link, "srv")
        except Exception:
            ob = None
        if ob:
            pairs.append((name, ob))
    if not pairs:
        return
    pairs, alive_stats = sort_alive(pairs)
    cfg = _auto_config(AUTO_ALL, _interleave(pairs)[:CFG.get("all_max") or None])
    names = [n for n, _ in _interleave([(n, None) for _, n in named])]
    # каждая запись содержит полный автовыбор, поэтому размер файла = записи x серверы:
    # число записей ограничено размером файла (same_auto_max_mb), чтобы GitHub и Happ его переварили
    size = len(json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode()) + 100
    limit = min(CFG.get("same_auto_max_entries") or len(names), int(CFG.get("same_auto_max_mb", 30) * 1e6 // size))
    names = names[:max(limit, 1)]
    data = [dict(cfg, remarks=n) for n in names]
    same = len({json.dumps(c["outbounds"], sort_keys=True) for c in data}) == 1
    (OUT / "report.txt").write_text("\n".join(REPORT + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"уникальных серверов скачано: {len(named)}",
        f"из них подошли для автовыбора: {len(pairs)}",
        alive_stats,
        f"записей в auto_same.json: {len(data)}",
        f"содержимое у всех записей одинаковое: {'да' if same else 'НЕТ'}",
    ]), encoding="utf-8")
    (OUT / "auto_same.json").write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"auto_same.json: {len(data)} записей из {len(named)}, в автовыборе {len(cfg['outbounds']) - 2} серверов")


_RU_DOMAINS = [d.split(":", 1)[1] for d in CFG.get("direct_domains", []) if d.startswith(("domain:", "full:"))]


def ru_sni(ob: dict) -> bool:
    """Сервер маскируется под российский сайт из белого списка (yandex, vk, rutube и т.д.)."""
    ss = ob.get("streamSettings", {})
    host = (ss.get("realitySettings", {}).get("serverName")
            or ss.get("tlsSettings", {}).get("serverName") or "").lower()
    if not host:
        return False
    return "white" in host or any(host == d or host.endswith("." + d) for d in _RU_DOMAINS)


class _XrayFail(Exception):
    pass


_PING_CACHE = {}
_XRAY_ERR = None  # ключ outbound -> пинг в мс (None = не ответил)


def _ob_key(ob: dict) -> str:
    return json.dumps({k: v for k, v in ob.items() if k != "tag"}, sort_keys=True)


def _find_xray():
    for cand in (CFG.get("xray_path", "xray"), str(ROOT / "xray")):
        path = shutil.which(cand) or (cand if os.path.isfile(cand) and os.access(cand, os.X_OK) else None)
        if path:
            return path
    return None


def _recv_exact(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("соединение закрыто")
        buf += chunk
    return buf


def _proxy_get_ms(port: int, url: str, timeout: float):
    """GET через SOCKS5 (локальный Xray) — то же, что «пинг через прокси (GET)» в Happ. Мс или None."""
    u = urllib.parse.urlparse(url)
    host = u.hostname
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    t0 = time.monotonic()
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if _recv_exact(s, 2) != b"\x05\x00":
            return None
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + (u.port or 80).to_bytes(2, "big"))
        head = _recv_exact(s, 4)
        if head[1] != 0:
            return None
        if head[3] == 3:
            n = _recv_exact(s, 1)[0] + 2
        else:
            n = (16 if head[3] == 4 else 4) + 2
        _recv_exact(s, n)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        status = s.recv(256).split(b" ", 2)
        if len(status) > 1 and status[1] in (b"200", b"204"):
            return max(int((time.monotonic() - t0) * 1000), 1)
    except OSError:
        pass
    finally:
        if s:
            s.close()
    return None


def _run_batch(xray: str, items: list, port0: int, url: str, timeout: float) -> dict:
    """items: [(индекс, outbound)] -> {индекс: мс или None}. _XrayFail, если Xray не запустился."""
    n = len(items)
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": f"in{i}", "listen": "127.0.0.1", "port": port0 + i, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}} for i in range(n)],
        "outbounds": [dict(ob, tag=f"out{i}") for i, (_, ob) in enumerate(items)]
                     + [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"domainStrategy": "AsIs",
                    "rules": [{"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"}
                              for i in range(n)]},
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(cfg, f)
        path = f.name
    errlog = ROOT / "xray_err.log"
    with open(errlog, "w", encoding="utf-8") as ef:
        proc = subprocess.Popen([xray, "run", "-c", path], stdout=ef, stderr=ef)
    try:
        for _ in range(80):  # ждём, пока Xray поднимет порты (до 8 с)
            if proc.poll() is not None:
                tail = errlog.read_text(encoding="utf-8", errors="ignore").strip().splitlines()
                _XRAY_ERR = (tail[-1] if tail else f"код {proc.returncode}")[:200]
                raise _XrayFail()
            try:
                socket.create_connection(("127.0.0.1", port0 + n - 1), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise _XrayFail()
        with ThreadPoolExecutor(min(n, 100)) as ex:
            ms = list(ex.map(lambda i: _proxy_get_ms(port0 + i, url, timeout), range(n)))
        return {idx: m for (idx, _), m in zip(items, ms)}
    finally:
        proc.kill()
        proc.wait()
        os.unlink(path)


def _measure(xray: str, items: list, port0: int, url: str, timeout: float, deadline: float, out: dict) -> None:
    if not items or time.time() > deadline:
        return
    try:
        out.update(_run_batch(xray, items, port0, url, timeout))
    except _XrayFail:  # один из серверов ломает конфиг — делим пополам и ищем его
        if len(items) == 1:
            out[items[0][0]] = None
        else:
            mid = len(items) // 2
            _measure(xray, items[:mid], port0, url, timeout, deadline, out)
            _measure(xray, items[mid:], port0, url, timeout, deadline, out)


def sort_alive(pairs: list):
    global _XRAY_ERR
    """Пинг каждого сервера через прокси (GET, как в Happ): рабочие по возрастанию пинга, нерабочие и
    слишком медленные убираются (drop_dead). «Белые» серверы с российским SNI не убираем: с GitHub
    они могут не отвечать, хотя у тебя работают. Первый сервер становится запасным в автовыборе."""
    if not CFG.get("check_alive", True) or not pairs:
        return pairs, "проверка пинга отключена"
    xray = _find_xray()
    if not xray:
        return pairs, "xray не найден: пинг через прокси не измерен, состав и порядок серверов не менялись"
    url = CFG.get("ping_url", "http://www.gstatic.com/generate_204")
    timeout = CFG.get("ping_timeout", 6)
    deadline = time.time() + CFG.get("proxy_check_seconds", 900)
    batch = max(CFG.get("proxy_check_batch", 150), 1)
    port0 = CFG.get("proxy_check_port", 21000)

    pending, seen = [], set()
    for i, p in enumerate(pairs[:CFG.get("proxy_check_max", 4000)]):
        k = _ob_key(p[1])
        if k not in _PING_CACHE and k not in seen:
            seen.add(k)
            pending.append((i, p[1]))
    res = {}
    # как в halyava_vpn/pinger.py: пачки маленькие (каждая — свой Xray с отдельными SOCKS-портами),
    # пачки идут параллельно, общий бюджет времени ограничивает проверку
    starts = list(range(0, len(pending), batch))
    workers = max(CFG.get("proxy_check_workers", 20), 1)
    with ThreadPoolExecutor(workers) as ex:
        futs = [ex.submit(_measure, xray, pending[a:a + batch], port0 + a, url, timeout, deadline, res)
                for a in starts]
        for f in futs:
            try:
                f.result()
            except Exception as e:  # нет xray, битый конфиг и т.п. — не роняем сборку
                global _XRAY_ERR
                _XRAY_ERR = f"{type(e).__name__}: {e}"[:200]
    for i, ob in pending:
        if i in res:
            _PING_CACHE[_ob_key(ob)] = res[i]

    max_ms = CFG.get("max_ping_ms", 3000)
    keep_ru = CFG.get("keep_ru_sni_dead", True)

    if _XRAY_ERR and not any(v is not None for v in res.values()):
        return pairs, f"xray не запустился, пинг не применён: {_XRAY_ERR}"

    def rank(p):
        k = _ob_key(p[1])
        if k not in _PING_CACHE:
            return (2, 0)  # не успели проверить
        ms = _PING_CACHE[k]
        if ms is not None and ms <= max_ms:
            return (0, ms)
        return (1, 0) if keep_ru and ru_sni(p[1]) else (3, 0)

    ranks = [rank(p) for p in pairs]
    good = sorted(r[1] for r in ranks if r[0] == 0)
    dead = sum(1 for r in ranks if r[0] == 3)
    unchecked = sum(1 for r in ranks if r[0] == 2)
    order = sorted(range(len(pairs)), key=lambda i: ranks[i])  # сортировка устойчивая
    note = "не ответившие стоят в конце"
    if CFG.get("drop_dead", True):
        if good and len(good) / (len(good) + dead) >= 0.03:
            order = [i for i in order if ranks[i][0] != 3]
            note = f"убрано не ответивших и медленнее {max_ms} мс: {dead}"
        else:
            note = "почти никто не ответил, проверка ненадёжна — ничего не убрано"
    median = good[len(good) // 2] if good else "-"
    stats = (f"пинг через прокси (GET): ответили {len(good)}, не ответили {dead}, не проверено {unchecked}; "
             f"медианный пинг {median} мс; {note}")
    return [pairs[i] for i in order], stats


DEFAULT_NAMES = {
    "all": "⚡ Автовыбор | Все",
    "lte_auto": "🇪🇺 📶 Автовыбор | LTE",
    "lte_n": "🇪🇺 🔥 LTE - вариант {n}",
    "country": "{flag} {emoji} {country} - {label}",
    "labels": {
        "tcp-reality": [
            "⭐",
            "Надёжный"
        ],
        "tcp-tls": [
            "⭐",
            "Надёжный"
        ],
        "grpc": [
            "⚡",
            "Скоростной"
        ],
        "xhttp": [
            "🔥",
            "Резервный"
        ],
        "ws": [
            "🔥",
            "Запасной"
        ],
        "hysteria": [
            "🚀",
            "UDP"
        ]
    },
    "author": "Автор подписки @vpnradarnet"
}


def _names() -> dict:
    return {**DEFAULT_NAMES, **CFG.get("names", {})}  # работает и без блока names в config.json


def kind_of(ob: dict) -> str:
    """Тип первого сервера записи: по нему подбирается подпись в названии."""
    if ob.get("protocol") == "hysteria":
        return "hysteria"
    ss = ob.get("streamSettings", {})
    net = ss.get("network", "tcp")
    if net in ("grpc", "xhttp", "ws"):
        return net
    return "tcp-reality" if ss.get("security") == "reality" else "tcp-tls"


def entry_name(kind: str, arg, head_ob: dict) -> str:
    """Название записи в стиле «⭐ Германия - Стабильный», «🚀 Балансер | LTE»."""
    N = _names()
    if kind == "country":
        flag, country = arg
        emoji, label = N["labels"].get(kind_of(head_ob), N["labels"]["tcp-reality"])
        return N["country"].format(flag=flag, emoji=emoji, country=country, label=label)
    if kind == "lte_n":
        return N["lte_n"].format(n=arg)
    if kind == "author":
        return N["author"]
    return N[kind]


def filter_named(named: list):
    """Пинг через прокси для всех серверов: нерабочие убираем, рабочие по возрастанию пинга."""
    pairs, others = [], []
    for link, name in named:
        try:
            ob = to_xray(link, "srv")
        except Exception:
            ob = None
        if ob:
            pairs.append((name, ob, link))
        else:
            others.append((link, name))  # vmess/ss и т.п. — через Xray здесь не проверяем, оставляем
    kept, stats = sort_alive(pairs)
    return [(l, n) for n, _, l in kept] + others, stats


def main() -> None:
    seen, links = set(), []
    for src in CFG["sources"]:
        url, brand = src["url"], src["brand"]
        try:
            items = fetch(url)
            print(f"OK   {len(items):5d}  {url}")
            REPORT.append(f"OK   {len(items):5d}  {url}")
        except Exception as e:
            print(f"FAIL {url}: {e}")
            REPORT.append(f"FAIL {url}: {e}")
            continue
        for link in items:
            k = dedupe_key(link)
            if k not in seen:
                seen.add(k)
                links.append((link, brand))

    if not links:  # все источники упали — не затираем старый файл
        print("Нет серверов, выход без изменений")
        return

    counter, result, named = Counter(), [], []
    for link, brand in links:
        name = new_name(get_name(link), brand)
        counter[name] += 1
        if counter[name] > 1:
            name = f"{name} {counter[name]}"
        try:
            result.append(set_name(link, name))
            named.append((link, name))
        except Exception:
            continue

    named, check_stats = filter_named(named)
    REPORT.append(check_stats)
    print(check_stats)
    result = [set_name(l, n) for l, n in named]

    OUT.mkdir(exist_ok=True)
    plain = "\n".join(result)
    (OUT / "sub.txt").write_text(plain, encoding="utf-8")
    (OUT / "sub_base64.txt").write_text(base64.b64encode(plain.encode()).decode(), encoding="utf-8")
    write_json(named)
    write_clash(named)
    write_xray(named)
    if CFG.get("same_auto_json", False):  # отдельный тяжёлый файл, по умолчанию выключен
        write_same_auto(named)
    print(f"Итого: {len(result)} серверов")


if __name__ == "__main__":
    main()
