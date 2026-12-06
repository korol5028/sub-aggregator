import base64
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "output"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")


def b64decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")


def fetch(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8", "ignore").strip()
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
    proxies = [x for x in (to_clash(l, n) for l, n in named) if x]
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
            host, port = u.hostname, u.port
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


def main() -> None:
    seen, links = set(), []
    for src in CFG["sources"]:
        url, brand = src["url"], src["brand"]
        try:
            items = fetch(url)
            print(f"OK   {len(items):5d}  {url}")
        except Exception as e:
            print(f"FAIL {url}: {e}")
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
    print(f"Итого: {len(result)} серверов")


if __name__ == "__main__":
    main()
