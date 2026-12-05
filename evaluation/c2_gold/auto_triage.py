"""Rule-based first pass over the C2 labelling sheet.

Writes evaluation/c2_gold/labels_auto_triage.csv. It never assigns `c2`. Its job is to
clear the obvious cases and flag the rest for a human reviewer.

Auto labels:
  not_c2   : parsing artefact, or the call site is in a known third-party SDK package
  unclear  : no call site, public IP-lookup service, or any case the rules don't settle
  c2_candidate : call site in the app's own package together with network API use.
                 Needs a human decision. Not a label.

Each row also gets needs_human (True unless the rule is strict) and the reason.
These rules are heuristics written for this sheet. Scoring the corroboration rule
against these labels would be circular, so only human-checked labels count.
"""
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = os.path.join(ROOT, "analysis", "work")
SHEET = os.path.join(ROOT, "evaluation", "c2_gold", "labelling_sheet.csv")
OUT = os.path.join(ROOT, "evaluation", "c2_gold", "labels_auto_triage.csv")

# Third-party SDK packages. A call site in one of these is usually vendor code, not the malware's controller.
SDK_PREFIXES = (
    "com/google", "com/android", "androidx", "android/support", "com/facebook", "com/umeng",
    "com/xiaomi", "com/baidu", "com/amap", "com/autonavi", "com/tencent", "com/alibaba",
    "com/aliyun", "com/bytedance", "com/unity3d", "com/mopub", "com/applovin", "com/adjust",
    "com/appsflyer", "com/crashlytics", "io/sentry", "com/flurry", "com/onesignal",
    "com/jivesoftware", "com/squareup", "okhttp3", "retrofit2", "org/apache", "com/qq", "cn/jpush",
    "com/igexin", "com/taobao", "com/sina", "com/meizu", "com/huawei", "com/vivo", "com/oppo",
    "com/whatsapp", "com/mobvista", "com/chartboost", "com/vungle", "com/inmobi", "com/ironsource",
)
IP_LOOKUP_HOSTS = ("ipinfo.io", "ip-api.com", "api.externalip.net", "api.ipify.org", "icanhazip.com")
NETWORK_TOKENS = ("HttpURLConnection", "openConnection", "OkHttp", "HttpPost", "HttpClient",
                  "Ljava/net/URL;", "Ljava/net/Socket;", "Lorg/apache/http", "WebSocket")
HOST_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$", re.IGNORECASE)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$")
GREP_LIMIT = 40


def host_of(endpoint):
    e = re.sub(r"^https?://", "", endpoint.strip())
    e = e.split("/")[0].split(":")[0]
    return e.lower()


def is_artefact(endpoint):
    e = endpoint.strip()
    if e.endswith(":") or e.endswith("Client:"):
        return True
    host = host_of(e)
    if IP_RE.match(host):
        return False
    if not HOST_RE.match(host) and not host.startswith("http"):
        return True
    return any(ord(ch) > 127 for ch in e) or " " in e


def grep_apktool(root, needle):
    hits = []
    if not os.path.isdir(root):
        return hits
    for dirpath, _d, files in os.walk(root):
        for name in files:
            if not name.endswith((".smali", ".xml", ".java", ".json")):
                continue
            full = os.path.join(dirpath, name)
            try:
                with open(full, encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                if needle in line:
                    rel = os.path.relpath(full, root).replace("\\", "/")
                    hits.append((rel, n, lines))
                    if len(hits) >= GREP_LIMIT:
                        return hits
    return hits


def package_of(rel_path):
    """smali/com/xiaomi/push/X.smali -> com/xiaomi/push"""
    parts = rel_path.split("/")
    if parts and parts[0].startswith("smali"):
        parts = parts[1:]
    return "/".join(parts[:-1])


def own_package(result):
    pkg = (result.get("metadata", {}) or {}).get("package_name") or (result.get("metadata", {}) or {}).get("package") or ""
    return pkg.replace(".", "/")


def classify(row, result):
    endpoint = row["endpoint"]
    needle = endpoint.strip()
    host = host_of(needle)

    if is_artefact(needle):
        return "not_c2", "parsing artefact (fragment, version, or non-ASCII text)", True
    if host in IP_LOOKUP_HOSTS or any(host.endswith("." + h) or host == h for h in IP_LOOKUP_HOSTS):
        return "unclear", "public IP-lookup service: used by malware and by apps", False

    hits = grep_apktool(os.path.join(WORK, row["sha256"], "apktool"), needle)
    if not hits:
        return "unclear", "no call site in apktool/ (string only)", False

    packages = {package_of(rel) for rel, _n, _l in hits}
    sdk_only = all(p.startswith(SDK_PREFIXES) for p in packages)
    if sdk_only:
        sample = sorted(packages)[0]
        return "not_c2", f"call site only in SDK package {sample}", True

    own = own_package(result)
    own_hits = [(rel, n, lines) for rel, n, lines in hits if own and package_of(rel).startswith(own)]
    other_hits = [h for h in hits if h not in own_hits]
    if own_hits:
        for rel, n, lines in own_hits:
            window = "".join(lines[max(0, n - 40):n + 40])
            if any(tok in window for tok in NETWORK_TOKENS):
                return "c2_candidate", f"app package {package_of(rel)} uses network API near {rel}:{n}", False
        return "unclear", "app package reference with no nearby network API", False
    if other_hits and not sdk_only:
        return "unclear", f"call site in non-SDK, non-app package {sorted(packages)[0]}", False
    return "unclear", "unresolved", False


def main():
    rows = list(csv.DictReader(open(SHEET, encoding="utf-8")))
    draft = {(r["sha256"], r["endpoint"]): r["label"] for r in csv.DictReader(
        open(os.path.join(ROOT, "evaluation", "c2_gold", "labels_agent_draft.csv"), encoding="utf-8"))}
    out_rows = []
    cache = {}
    for row in rows:
        sha = row["sha256"]
        if sha not in cache:
            p = os.path.join(WORK, sha, "pipeline_result.json")
            cache[sha] = json.load(open(p, encoding="utf-8")) if os.path.exists(p) else {}
        label, reason, strict = classify(row, cache[sha])
        out_rows.append({
            "sha256": sha, "endpoint": row["endpoint"], "auto_label": label,
            "auto_reason": reason, "strict_rule": strict,
            "draft_label": draft.get((sha, row["endpoint"]), ""),
            "reviewer": "auto-rules", "label": "", "notes": "",
        })
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)
    import collections
    print("auto_label:", dict(collections.Counter(r["auto_label"] for r in out_rows)))
    agree = collections.Counter((r["auto_label"], r["draft_label"]) for r in out_rows)
    print("auto vs draft:")
    for k, v in sorted(agree.items(), key=lambda kv: -kv[1]):
        print(f"  auto={k[0]:<13} draft={k[1]:<8} {v}")
    print("wrote", OUT)


if __name__ == "__main__":
    main()
