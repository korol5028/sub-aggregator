import base64
import json
import re
import socket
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
    limit = CFG.get("max_entries", 20) - 1  # минус общая группа
    for k in keys[:max(limit, 0)]:
        if k.startswith(lte_label):
            entries.append(("lte_auto", None, _interleave(groups[k])))
        else:
            flag, _, country = k.partition(" ")
            entries.append(("country", (flag, country), _interleave(groups[k])))
    configs = []
    for kind, arg, own in entries:
        if CFG.get("same_auto", True):
            # везде один и тот же набор серверов; первым стоит свой (рабочий) сервер записи
            head = own[0] if CFG.get("own_first_server", True) else base[0]
            items = [head] + [x for x in base if x[1] is not head[1]]
        else:
            head, items = own[0], own[:AUTO_MAX]
        configs.append(_auto_config(entry_name(kind, arg, head[1]), items))
    all_cfg = configs[0]
    (OUT / "xray.json").write_text(json.dumps(configs, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    sig = lambda c: frozenset(json.dumps({k: v for k, v in o.items() if k != "tag"}, sort_keys=True)
                              for o in c["outbounds"])
    same = len({sig(c) for c in configs}) == 1
    (OUT / "report.txt").write_text("\n".join(REPORT + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"серверов скачано (без дублей): {len(named)}",
        f"подошли для автовыбора: {len(pairs)}",
        alive_stats,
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


def _endpoint(ob: dict):
    st = ob.get("settings", {})
    try:
        if ob["protocol"] == "vless":
            v = st["vnext"][0]
        elif ob["protocol"] == "trojan":
            v = st["servers"][0]
        else:
            return None  # hysteria — это UDP, по TCP не проверить
        return v["address"], int(v["port"])
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def _tcp_ok(ep) -> bool:
    try:
        with socket.create_connection(ep, timeout=3):
            return True
    except OSError:
        return False


def sort_alive(pairs: list):
    """Порядок серверов: ответившие по TCP и маскирующиеся под российский сайт, затем просто ответившие,
    затем hysteria/UDP (не проверить). Не ответившие убираются (drop_dead) или идут в самый конец.
    Первый сервер становится запасным в автовыборе, поэтому он должен быть рабочим."""
    if not CFG.get("check_alive", True) or not pairs:
        return pairs, "проверка TCP отключена"
    eps = [_endpoint(p[1]) for p in pairs]
    uniq = list({e for e in eps if e})
    with ThreadPoolExecutor(64) as ex:
        res = dict(zip(uniq, ex.map(_tcp_ok, uniq)))

    def rank(i):
        if eps[i] is None:
            return 2
        if not res[eps[i]]:
            return 3
        return 0 if ru_sni(pairs[i][1]) else 1

    ranks = [rank(i) for i in range(len(pairs))]
    alive = sum(1 for r in ranks if r < 2)
    dead = sum(1 for r in ranks if r == 3)
    order = sorted(range(len(pairs)), key=lambda i: ranks[i])  # сортировка устойчивая
    note = "мёртвые стоят в конце"
    if CFG.get("drop_dead", True):
        if alive + dead and alive / (alive + dead) >= 0.05:
            order = [i for i in order if ranks[i] != 3]
            note = f"убрано не ответивших: {dead}"
        else:
            note = "проверка не сработала (почти все не ответили), мёртвые не убраны"
    stats = f"по TCP отвечают: {alive}, не отвечают: {dead}; {note}; hysteria/UDP не проверяются"
    return [pairs[i] for i in order], stats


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
    N = CFG["names"]
    if kind == "country":
        flag, country = arg
        emoji, label = N["labels"].get(kind_of(head_ob), N["labels"]["tcp-reality"])
        return N["country"].format(flag=flag, emoji=emoji, country=country, label=label)
    if kind == "lte_n":
        return N["lte_n"].format(n=arg)
    return N[kind]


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
