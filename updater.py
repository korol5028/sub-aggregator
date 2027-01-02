"""Happ-подписка: 20 мульти-прокси (all auto, LTE auto, страны), как в ручном шаблоне Kopol-vpn.txt."""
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
from itertools import zip_longest
from pathlib import Path

ROOT = Path(__file__).parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "output"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
TEST_URL = "http://www.gstatic.com/generate_204"
INTERVAL = 300  # сек, как часто Happ перепроверяет задержку
AUTO_MAX = CFG.get("max_per_group", 100)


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

def dedupe_key(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            d = json.loads(b64decode(link[8:]))
            return f"vmess|{d.get('add')}|{d.get('port')}|{d.get('id')}"
        except Exception:
            pass
    return link.partition("#")[0]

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


def is_lte(name: str) -> bool:
    return any(re.search(p, name, re.IGNORECASE) for p in CFG["lte_patterns"])


_RU_DOMAINS = [d.split(":", 1)[1] for d in CFG["direct_domains"] if d.startswith(("domain:", "full:"))]


def ru_sni(ob: dict) -> bool:
    """Сервер маскируется под российский сайт из белого списка (yandex, vk, rutube и т.д.)."""
    ss = ob.get("streamSettings", {})
    host = (ss.get("realitySettings", {}).get("serverName")
            or ss.get("tlsSettings", {}).get("serverName") or "").lower()
    if not host:
        return False
    return "white" in host or any(host == d or host.endswith("." + d) for d in _RU_DOMAINS)


def country_of(name: str):
    m = FLAG_RE.search(name)
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group()) if m else None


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


def main() -> None:
    pairs, seen, report = [], set(), []  # pairs: (имя, outbound, номер источника, LTE)
    for si, url in enumerate(CFG["sources"]):
        if not url:
            continue
        try:
            links = fetch(url)
            print(f"OK   {len(links):5d}  {url}")
            report.append(f"OK   {len(links):5d}  {url}")
        except Exception as e:
            print(f"FAIL {url}: {e}")
            report.append(f"FAIL {url}: {e}")
            continue
        for link in links:
            k = dedupe_key(link)
            if k in seen:
                continue
            seen.add(k)
            try:
                ob = to_xray(link, "srv")
            except Exception:
                ob = None
            if ob:
                nm = get_name(link)
                pairs.append((nm, ob, si, is_lte(nm) or (CFG.get("lte_by_sni", False) and ru_sni(ob))))

    if not pairs:  # всё упало — не затираем старый файл
        print("Нет серверов, выход без изменений")
        return

    pairs, alive_stats = sort_alive(pairs)

    def mix(items):  # по кругу берём серверы из разных источников
        if CFG.get("fastest_first", True):
            return [(n, o) for n, o, *_ in items]  # уже отсортировано по пингу
        buckets = {}
        for n, o, si, _ in items:
            buckets.setdefault(si, []).append((n, o))
        return [x for row in zip_longest(*buckets.values()) for x in row if x]

    pick = lambda items: mix(items)[:AUTO_MAX]

    suffix = CFG.get("name_suffix", "")
    title = lambda t: f"{t} {suffix}".strip()

    pairs = [p for p in pairs if p[1].get("protocol") not in CFG.get("exclude_protocols", ["hysteria"])]  # UDP/hysteria часто ломают Happ
    base = mix(pairs)[:CFG.get("all_max") or None]  # общий набор серверов для всех записей
    entries = [("all", None, base)]  # (вид записи, параметр названия, свои серверы)
    lte = [p for p in pairs if p[3]]
    if lte:
        entries.append(("lte_auto", None, mix(lte)))
        n = CFG.get("lte_groups", 0)  # LTE делим на n отдельных мульти-прокси
        mixed = mix(lte)
        for i in range(n):
            part = mixed[i::n]
            if part:
                entries.append(("lte_n", i + 1, part))

    groups = {}
    for p in pairs:
        code = None if p[3] else country_of(p[0])
        if code:
            groups.setdefault(code, []).append(p)
    free = max(CFG.get("max_entries", 20) - len(entries) - (1 if _names().get("author") else 0), 0)
    for code, items in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:free]:
        flag = "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)
        entries.append(("country", (flag, CFG["countries"].get(code, code)), mix(items)))

    if _names().get("author"):  # последняя запись: подпись автора (внутри тот же автовыбор)
        entries.append(("author", None, base))
    # служебная запись: Happ не показывает её как сервер, поле ниже читается как описание подписки
    info = None  # служебная запись с пустыми outbounds могла ронять Happ; выключено
    cap = CFG.get("all_max") or None
    configs = []
    for idx_, (kind, arg, own) in enumerate(entries):
        n_ = len(base)
        r_ = (idx_ * max((cap or n_) // 3, 1)) % n_ if n_ else 0
        items = (base[r_:] + base[:r_])[:cap]  # у каждой записи свой сдвиг списка: автовыборы разные
        head = items[0]
        configs.append(_auto_config(entry_name(kind, arg, head[1]), items))
    configs.sort(key=lambda c: 2 if "Автор" in c["remarks"] else (1 if "LTE" in c["remarks"] else 0))  # LTE внизу
    all_cfg = configs[0]
    OUT.mkdir(exist_ok=True)
    sig = lambda c: frozenset(json.dumps({k: v for k, v in o.items() if k != "tag"}, sort_keys=True)
                              for o in c["outbounds"])
    same = len({sig(c) for c in configs}) == 1
    (OUT / "report.txt").write_text("\n".join(report + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"уникальных серверов скачано: {len(seen)}",
        f"из них в автовыборе: {len(all_cfg['outbounds']) - 2}",
        alive_stats,
        f"записей в подписке: {len(configs)}",
        f"набор серверов у всех записей одинаковый: {'да' if same else 'НЕТ'}",
    ]), encoding="utf-8")
    (OUT / "happ.json").write_text(json.dumps(([info] if info else []) + configs, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"Итого записей: {len(configs)}, в автовыборе серверов: {len(all_cfg['outbounds']) - 2}, всего: {len(pairs)}, из них LTE: {len(lte)}")


if __name__ == "__main__":
    main()
