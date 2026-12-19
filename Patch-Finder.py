import os
import re
import json
import html
import winreg
import string
import shutil
import zipfile
import stat
import base64
import ctypes
import ctypes.wintypes
import threading
import webbrowser
import xml.etree.ElementTree as ET
from urllib.parse import quote_plus, urlparse
from concurrent.futures import ThreadPoolExecutor
import requests
import webview

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(APP_DIR, "config.json")
CUSTOM_GAMES_FILE = os.path.join(APP_DIR, "custom_games.json")
BACKUPS_DIR = os.path.join(APP_DIR, "backups")
os.makedirs(BACKUPS_DIR, exist_ok=True)

MAX_ZIP_FILES = 2000
MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_ZIP_SINGLE_BYTES = 512 * 1024 * 1024

LANGS = {
    "ar": {"label": "العربية", "query": "تعريب", "en_q": "arabic patch", "terms": ["تعريب", "ترجمة", "عربي", "العربية", "arabic"]},
    "en": {"label": "English", "query": "english translation patch", "en_q": "english patch", "terms": ["english"]},
    "es": {"label": "Español", "query": "traducción español", "en_q": "spanish translation", "terms": ["español", "spanish", "traducción", "traduccion", "parche"]},
    "fr": {"label": "Français", "query": "traduction français", "en_q": "french patch", "terms": ["français", "francais", "french", "traduction", "patch fr"]},
    "de": {"label": "Deutsch", "query": "deutsch patch übersetzung", "en_q": "german patch", "terms": ["deutsch", "german", "übersetzung", "ubersetzung", "sprachpatch"]},
    "ru": {"label": "Русский", "query": "русификатор", "en_q": "russian translation", "terms": ["русификатор", "перевод", "russian"]},
    "tr": {"label": "Türkçe", "query": "türkçe yama", "en_q": "turkish patch", "terms": ["türkçe", "turkce", "yama", "turkish"]},
    "ja": {"label": "日本語", "query": "日本語化 パッチ", "en_q": "japanese patch", "terms": ["日本語化", "翻訳", "japanese"]},
    "ko": {"label": "한국어", "query": "한글패치", "en_q": "korean patch", "terms": ["한글패치", "한글화", "korean"]},
    "zh-CN": {"label": "中文", "query": "汉化补丁", "en_q": "chinese patch", "terms": ["汉化", "补丁", "中文", "chinese"]},
    "it": {"label": "Italiano", "query": "traduzione italiana", "en_q": "italian patch", "terms": ["italiano", "italian", "traduzione"]},
    "pt": {"label": "Português", "query": "tradução pt-br", "en_q": "portuguese translation", "terms": ["tradução", "traducao", "pt-br", "português", "portuguese"]},
    "pl": {"label": "Polski", "query": "spolszczenie", "en_q": "polish translation", "terms": ["spolszczenie", "polish", "polski"]},
    "fa": {"label": "فارسی", "query": "فارسی ساز", "en_q": "persian patch", "terms": ["فارسی", "زیرنویس", "persian", "farsi"]},
}

VALID_THEMES = ("indigo", "cyan", "crimson", "emerald", "light")
MOD_SITES_QUERY = "(site:nexusmods.com OR site:moddb.com OR site:gamebanana.com OR site:steamcommunity.com OR site:github.com OR site:reddit.com)"

DEFAULT_CONFIG = {
    "ui_lang": "en",
    "theme": "indigo",
    "target_lang": "ar",
    "max_web_results": 15,
    "check_bing": True,
    "check_github": True,
    "serper_key": "",
    "brave_key": "",
    "timeout_sec": 12,
}

RELEASE_EXTS = (".zip", ".rar", ".7z", ".pak", ".exe")
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


_CRYPT32 = ctypes.windll.crypt32 if os.name == "nt" else None
_KERNEL32 = ctypes.windll.kernel32 if os.name == "nt" else None

if _CRYPT32 and _KERNEL32:
    _CRYPT32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _CRYPT32.CryptProtectData.restype = ctypes.wintypes.BOOL

    _CRYPT32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(ctypes.wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _CRYPT32.CryptUnprotectData.restype = ctypes.wintypes.BOOL

    _KERNEL32.LocalFree.argtypes = [ctypes.c_void_p]
    _KERNEL32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(text):
    if not text:
        return ""
    if text.startswith("dpapi:"):
        return text
    if not (_CRYPT32 and _KERNEL32):
        raise RuntimeError("Windows DPAPI is not available on this platform.")
    raw = text.encode("utf-8")
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    ok = _CRYPT32.CryptProtectData(
        ctypes.byref(blob_in),
        "PatchFinder",
        None,
        None,
        None,
        0,
        ctypes.byref(blob_out),
    )
    if not ok or not blob_out.pbData:
        err = ctypes.GetLastError()
        raise RuntimeError(f"DPAPI encryption failed (error {err}).")
    try:
        enc = ctypes.string_at(blob_out.pbData, blob_out.cbData)
        return "dpapi:" + base64.b64encode(enc).decode("ascii")
    finally:
        _KERNEL32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def _dpapi_unprotect(text):
    if not text:
        return ""
    if not text.startswith("dpapi:"):
        return text
    if not (_CRYPT32 and _KERNEL32):
        return ""
    try:
        raw = base64.b64decode(text[6:].encode("ascii"))
    except Exception:
        return ""
    buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    ok = _CRYPT32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        0,
        ctypes.byref(blob_out),
    )
    if not ok or not blob_out.pbData:
        return ""
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData).decode("utf-8")
    except Exception:
        return ""
    finally:
        _KERNEL32.LocalFree(ctypes.cast(blob_out.pbData, ctypes.c_void_p))


def load_json(path, default):
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                return json.load(f)
        except Exception:
            pass
    return default


def save_json(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


if not os.path.exists(CUSTOM_GAMES_FILE):
    save_json(CUSTOM_GAMES_FILE, [])


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    saved = load_json(CONFIG_FILE, {})
    if isinstance(saved, dict):
        cfg.update(saved)
    cfg["serper_key"] = _dpapi_unprotect(str(cfg.get("serper_key", "") or ""))
    cfg["brave_key"] = _dpapi_unprotect(str(cfg.get("brave_key", "") or ""))
    if cfg.get("theme") not in VALID_THEMES:
        cfg["theme"] = "indigo"
    if cfg.get("ui_lang") not in ("en", "es", "ar"):
        cfg["ui_lang"] = "en"
    return cfg


def save_config(new_cfg):
    cfg = load_config()
    if isinstance(new_cfg, dict):
        cfg.update(new_cfg)
    disk_cfg = dict(cfg)
    disk_cfg["serper_key"] = _dpapi_protect(str(disk_cfg.get("serper_key", "") or "").strip())
    disk_cfg["brave_key"] = _dpapi_protect(str(disk_cfg.get("brave_key", "") or "").strip())
    save_json(CONFIG_FILE, disk_cfg)
    return cfg


def make_game_id(platform, raw_id):
    clean = re.sub(r"[^a-zA-Z0-9_-]", "_", str(raw_id))
    return f"{platform}_{clean}"


def extract_domain(url):
    try:
        netloc = urlparse(url).netloc.lower()
        return netloc[4:] if netloc.startswith("www.") else netloc
    except Exception:
        return "web"


def strip_tags(text):
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _norm_text(s):
    return re.sub(r"[^a-z0-9\u0600-\u06FF]+", "", (s or "").lower())


def _match_tokens(game_name):
    return [w for w in re.findall(r"[a-z0-9]+", game_name.lower()) if len(w) >= 2]


def _is_relevant(title, desc, url, game_name, lang_code):
    info = LANGS.get(lang_code, LANGS["ar"])
    blob = f"{title} {desc} {url}".lower()
    if not any(t.lower() in blob for t in info["terms"]):
        return False
    g_tokens = _match_tokens(game_name)
    g_compact = _norm_text(game_name)
    blob_compact = _norm_text(blob)
    hits = sum(1 for t in g_tokens if t in blob)
    return (
        (g_compact and g_compact in blob_compact)
        or (len(g_tokens) == 1 and hits == 1)
        or (len(g_tokens) >= 2 and hits >= 2)
    )


def _is_zip_symlink(info):
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def _safe_join(base_dir, rel_path):
    base_real = os.path.realpath(base_dir)
    clean_rel = (rel_path or "").replace("\\", "/")
    if not clean_rel or clean_rel.startswith("/") or ":" in clean_rel.split("/")[0]:
        return None
    candidate = os.path.realpath(os.path.join(base_real, *clean_rel.split("/")))
    try:
        if os.path.commonpath([base_real, candidate]) != base_real:
            return None
    except ValueError:
        return None
    if candidate == base_real:
        return None
    return candidate


def _cleanup_empty_dirs(start_dir, stop_root):
    stop_real = os.path.realpath(stop_root)
    cur = os.path.realpath(start_dir)
    while cur != stop_real:
        try:
            if os.path.commonpath([stop_real, cur]) != stop_real:
                break
            os.rmdir(cur)
        except OSError:
            break
        cur = os.path.dirname(cur)


def _rollback_changes(game_dir, bk_root, overwritten, added):
    for rel in added:
        target = _safe_join(game_dir, rel)
        if target and os.path.isfile(target):
            try:
                os.remove(target)
                _cleanup_empty_dirs(os.path.dirname(target), game_dir)
            except Exception:
                pass
    for rel in overwritten:
        bk_file = _safe_join(bk_root, rel)
        dst = _safe_join(game_dir, rel)
        if bk_file and dst and os.path.isfile(bk_file):
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(bk_file, dst)
            except Exception:
                pass


def get_steam_root():
    checks = [
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Valve\Steam", "InstallPath"),
    ]
    for hive, subkey, val_name in checks:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                val, _ = winreg.QueryValueEx(key, val_name)
                if val and os.path.isdir(val):
                    return os.path.normpath(val)
        except Exception:
            continue
    return None


def find_steam_libraries():
    libs = {}
    root = get_steam_root()
    candidates = [os.path.join(root, "steamapps")] if root else []
    for d in string.ascii_uppercase:
        drive = f"{d}:\\"
        if os.path.exists(drive):
            candidates.append(os.path.join(drive, "SteamLibrary", "steamapps"))
            candidates.append(os.path.join(drive, "Steam", "steamapps"))
            candidates.append(os.path.join(drive, "Program Files (x86)", "Steam", "steamapps"))

    for c in candidates:
        if os.path.isdir(c):
            norm = os.path.normpath(c)
            libs[os.path.normcase(norm)] = norm
            vdf = os.path.join(norm, "libraryfolders.vdf")
            if os.path.isfile(vdf):
                try:
                    with open(vdf, "r", encoding="utf-8", errors="ignore") as f:
                        text = f.read()
                    for m in re.findall(r'"path"\s+"([^"]+)"', text):
                        p = os.path.normpath(os.path.join(m.replace("\\\\", "\\"), "steamapps"))
                        if os.path.isdir(p):
                            libs[os.path.normcase(p)] = p
                except Exception:
                    pass
    return list(libs.values())


def scan_steam():
    items = []
    for lib in find_steam_libraries():
        try:
            entries = os.listdir(lib)
        except Exception:
            continue
        for file in entries:
            if not (file.startswith("appmanifest_") and file.endswith(".acf")):
                continue
            try:
                with open(os.path.join(lib, file), "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                name_m = re.search(r'"name"\s+"([^"]+)"', content)
                dir_m = re.search(r'"installdir"\s+"([^"]+)"', content)
                appid_m = re.search(r'"appid"\s+"(\d+)"', content)
                if not (name_m and dir_m and appid_m):
                    continue
                name = name_m.group(1)
                if any(x in name.lower() for x in ("steamworks", "proton", "runtime", "redistributable")):
                    continue
                full_dir = os.path.normpath(os.path.join(lib, "common", dir_m.group(1)))
                if os.path.isdir(full_dir):
                    items.append({
                        "id": make_game_id("steam", appid_m.group(1)),
                        "platform": "Steam",
                        "name": name,
                        "path": full_dir,
                    })
            except Exception:
                continue
    return items


def scan_epic():
    items = []
    manifests_dir = r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests"
    if not os.path.isdir(manifests_dir):
        return items
    for f in os.listdir(manifests_dir):
        if not f.lower().endswith(".item"):
            continue
        try:
            data = load_json(os.path.join(manifests_dir, f), {})
            name = data.get("DisplayName") or ""
            loc = data.get("InstallLocation") or ""
            app_name = data.get("AppName") or name
            if name and loc and os.path.isdir(loc):
                items.append({
                    "id": make_game_id("epic", app_name),
                    "platform": "Epic",
                    "name": name,
                    "path": os.path.normpath(loc),
                })
        except Exception:
            continue
    return items


def scan_gog():
    items = []
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\GOG.com\Games"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\GOG.com\Games"),
    ]
    for hive, sub in roots:
        try:
            with winreg.OpenKey(hive, sub) as parent:
                idx = 0
                while True:
                    try:
                        gid = winreg.EnumKey(parent, idx)
                        idx += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(parent, gid) as gkey:
                            name, _ = winreg.QueryValueEx(gkey, "gameName")
                            path, _ = winreg.QueryValueEx(gkey, "path")
                            if name and path and os.path.isdir(path):
                                items.append({
                                    "id": make_game_id("gog", gid),
                                    "platform": "GOG",
                                    "name": name,
                                    "path": os.path.normpath(path),
                                })
                    except Exception:
                        continue
        except Exception:
            continue
    return items


def scan_custom():
    items = []
    for entry in load_json(CUSTOM_GAMES_FILE, []):
        path = entry.get("path", "")
        name = entry.get("name", "")
        gid = entry.get("id", "")
        if name and gid and os.path.isdir(path):
            items.append({
                "id": gid,
                "platform": "Manual",
                "name": name,
                "path": os.path.normpath(path),
            })
    return items


def scan_all_games():
    raw = scan_steam() + scan_epic() + scan_gog() + scan_custom()
    out = []
    seen_ids, seen_paths = set(), set()
    for g in raw:
        pkey = os.path.normcase(g["path"])
        if g["id"] in seen_ids or pkey in seen_paths:
            continue
        seen_ids.add(g["id"])
        seen_paths.add(pkey)
        bk_dir = os.path.join(BACKUPS_DIR, g["id"])
        g["has_backup"] = os.path.isdir(bk_dir) and bool(os.listdir(bk_dir))
        out.append(g)
    out.sort(key=lambda x: x["name"].lower())
    return out


def search_serper(game_name, lang_code, api_key, max_results, timeout_sec):
    info = LANGS.get(lang_code, LANGS["ar"])
    queries = [f"{game_name} {info['query']}", f"{game_name} {info['en_q']}"]
    results = []
    seen = set()
    for q in queries:
        if len(results) >= max_results:
            break
        try:
            r = requests.post(
                "https://google.serper.dev/search",
                headers={"X-API-KEY": api_key, "Content-Type": "application/json"},
                json={"q": q, "num": max_results},
                timeout=timeout_sec
            )
            r.raise_for_status()
            for it in r.json().get("organic", []):
                link = (it.get("link") or "").strip()
                title = (it.get("title") or "").strip()
                desc = (it.get("snippet") or "").strip()
                if not link or link in seen:
                    continue
                if not _is_relevant(title, desc, link, game_name, lang_code):
                    continue
                seen.add(link)
                domain = extract_domain(link)
                results.append({
                    "title": title or link,
                    "url": link,
                    "domain": domain,
                    "badge": domain,
                    "source": "google",
                    "snippet": desc,
                })
                if len(results) >= max_results:
                    break
        except Exception as e:
            if not results:
                return [], str(e)
    return results, None


def search_brave(game_name, lang_code, api_key, max_results, timeout_sec):
    info = LANGS.get(lang_code, LANGS["ar"])
    queries = [f"{game_name} {info['query']}", f"{game_name} {info['en_q']}"]
    results = []
    seen = set()
    for q in queries:
        if len(results) >= max_results:
            break
        try:
            r = requests.get(
                "https://api.search.brave.com/res/v1/web/search",
                headers={"X-Subscription-Token": api_key, "Accept": "application/json"},
                params={"q": q, "count": min(max_results, 20)},
                timeout=timeout_sec
            )
            r.raise_for_status()
            for it in r.json().get("web", {}).get("results", []):
                link = (it.get("url") or "").strip()
                title = strip_tags(it.get("title") or "")
                desc = strip_tags(it.get("description") or "")
                if not link or link in seen:
                    continue
                if not _is_relevant(title, desc, link, game_name, lang_code):
                    continue
                seen.add(link)
                domain = extract_domain(link)
                results.append({
                    "title": title or link,
                    "url": link,
                    "domain": domain,
                    "badge": domain,
                    "source": "brave",
                    "snippet": desc,
                })
                if len(results) >= max_results:
                    break
        except Exception as e:
            if not results:
                return [], str(e)
    return results, None


def search_bing_rss(game_name, lang_code, max_results, timeout_sec):
    info = LANGS.get(lang_code, LANGS["ar"])
    queries = [
        f"{game_name} {info['query']}",
        f"{game_name} {info['en_q']}",
        f"{game_name} {info['en_q']} {MOD_SITES_QUERY}",
    ]
    results = []
    seen = set()

    for query in queries:
        if len(results) >= max_results:
            break
        try:
            r = requests.get(
                "https://www.bing.com/search",
                params={"format": "rss", "q": query, "count": max_results},
                headers={"User-Agent": BROWSER_UA},
                timeout=timeout_sec
            )
            r.raise_for_status()
            root = ET.fromstring(r.content)
            for item in root.findall("./channel/item"):
                title = strip_tags(item.findtext("title") or "")
                link = (item.findtext("link") or "").strip()
                desc = strip_tags(item.findtext("description") or "")
                if not link or link in seen:
                    continue
                parsed = urlparse(link)
                if parsed.scheme not in ("http", "https") or not parsed.netloc:
                    continue
                if not _is_relevant(title, desc, link, game_name, lang_code):
                    continue
                seen.add(link)
                domain = extract_domain(link)
                results.append({
                    "title": title or link,
                    "url": link,
                    "domain": domain,
                    "badge": domain,
                    "source": "bing",
                    "snippet": desc,
                })
                if len(results) >= max_results:
                    break
        except Exception as e:
            if not results:
                return [], str(e)

    return results, None


def check_github_release(full_name, timeout_sec):
    try:
        r = requests.get(
            f"https://api.github.com/repos/{full_name}/releases/latest",
            headers={"User-Agent": "UniversalPatchFinder"},
            timeout=min(timeout_sec, 6)
        )
        if r.status_code != 200:
            return None
        data = r.json()
        assets = [a for a in data.get("assets", []) if (a.get("name") or "").lower().endswith(RELEASE_EXTS)]
        if assets:
            return {"url": data.get("html_url", ""), "file": assets[0].get("name", "")}
    except Exception:
        pass
    return None


def search_github(game_name, lang_code, timeout_sec):
    info = LANGS.get(lang_code, LANGS["ar"])
    queries = [f"{game_name} {info['query']}", f"{game_name} {info['en_q']}"]
    g_tokens = _match_tokens(game_name)
    g_compact = _norm_text(game_name)
    results = []
    seen = set()

    for q in queries:
        if len(results) >= 8:
            break
        try:
            r = requests.get(
                "https://api.github.com/search/repositories",
                params={"q": q, "per_page": 12},
                headers={"User-Agent": "UniversalPatchFinder", "Accept": "application/vnd.github+json"},
                timeout=timeout_sec
            )
            if r.status_code == 403:
                return results, "GitHub rate limit"
            r.raise_for_status()
            for it in r.json().get("items", []):
                full = it.get("full_name") or ""
                if not full or full in seen or it.get("size", 0) <= 0:
                    continue
                desc = (it.get("description") or "").strip()
                blob = f"{full} {desc}".lower()
                blob_compact = _norm_text(blob)

                has_lang = any(t.lower() in blob for t in info["terms"]) or (
                    lang_code == "ar" and re.search(r"(^|[-_/])ar($|[-_/])", full.lower())
                )
                if not has_lang:
                    continue

                hits = sum(1 for t in g_tokens if t in blob)
                has_game = (
                    (g_compact and g_compact in blob_compact)
                    or (len(g_tokens) == 1 and hits == 1)
                    or (len(g_tokens) >= 2 and hits >= 2)
                )
                if not has_game:
                    continue

                seen.add(full)
                rel = check_github_release(full, timeout_sec)
                if rel and rel.get("url"):
                    results.append({
                        "title": f"{full} — {rel['file']}",
                        "url": rel["url"],
                        "domain": "github.com",
                        "badge": "Release",
                        "source": "github",
                        "snippet": desc or "",
                    })
                else:
                    results.append({
                        "title": full,
                        "url": it.get("html_url", ""),
                        "domain": "github.com",
                        "badge": "GitHub",
                        "source": "github",
                        "snippet": desc or "",
                    })
                if len(results) >= 8:
                    break
        except Exception as e:
            if not results:
                return [], str(e)

    return results, None


def build_site_shortcuts(game_name, lang_code):
    info = LANGS.get(lang_code, LANGS["ar"])
    q_full = quote_plus(f"{game_name} {info['query']}")
    q_name = quote_plus(game_name)
    return [
        {"label": "Google", "url": f"https://www.google.com/search?q={q_full}"},
        {"label": "Nexus Mods", "url": f"https://www.nexusmods.com/search/?gsearch={q_full}&gsearchtype=mods"},
        {"label": "ModDB", "url": f"https://www.moddb.com/search?q={q_full}"},
        {"label": "GameBanana", "url": f"https://gamebanana.com/search?_sSearchString={q_name}"},
        {"label": "Steam Guides", "url": f"https://steamcommunity.com/search/guides/?text={q_full}"},
        {"label": "Reddit", "url": f"https://www.reddit.com/search/?q={q_full}"},
        {"label": "YouTube", "url": f"https://www.youtube.com/results?search_query={q_full}"},
        {"label": "GitHub", "url": f"https://github.com/search?q={q_full}&type=repositories"},
    ]


class Api:
    def __init__(self):
        self._window = None
        self._games_map = {}
        self._busy = False
        self._lock = threading.Lock()

    def get_init(self):
        cfg = load_config()
        langs = {k: v["label"] for k, v in LANGS.items()}
        return {"config": cfg, "langs": langs}

    def save_settings(self, new_cfg):
        ui_lang = new_cfg.get("ui_lang", "en")
        if ui_lang not in ("en", "es", "ar"):
            ui_lang = "en"
        theme = new_cfg.get("theme", "indigo")
        if theme not in VALID_THEMES:
            theme = "indigo"
        try:
            cfg = save_config({
                "ui_lang": ui_lang,
                "theme": theme,
                "target_lang": new_cfg.get("target_lang", "ar"),
                "max_web_results": max(3, min(30, int(new_cfg.get("max_web_results", 15) or 15))),
                "check_bing": bool(new_cfg.get("check_bing", True)),
                "check_github": bool(new_cfg.get("check_github", True)),
                "serper_key": str(new_cfg.get("serper_key", "")).strip(),
                "brave_key": str(new_cfg.get("brave_key", "")).strip(),
                "timeout_sec": max(5, min(30, int(new_cfg.get("timeout_sec", 12) or 12))),
            })
            return {"ok": True, "config": cfg}
        except Exception as e:
            return {"ok": False, "msg": str(e)}

    def clear_api_keys(self):
        try:
            save_config({"serper_key": "", "brave_key": ""})
            self.toast("API keys cleared.")
            return {"ok": True}
        except Exception as e:
            self.toast(str(e))
            return {"ok": False, "msg": str(e)}

    def load_games(self):
        threading.Thread(target=self._scan_async, daemon=True).start()
        return {"ok": True}

    def _scan_async(self):
        games = scan_all_games()
        self._games_map = {g["id"]: g for g in games}
        if self._window:
            self._window.evaluate_js(f"renderGames({json.dumps(games, ensure_ascii=False)})")

    def pick_and_add_game(self):
        if not self._window:
            return {"ok": False}
        res = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        if not res:
            return {"ok": False}
        folder = os.path.normpath(res[0])
        if not os.path.isdir(folder):
            return {"ok": False}
        name = os.path.basename(folder.rstrip("\\/")) or folder
        gid = make_game_id("manual", f"{name}_{abs(hash(folder)) % 100000}")
        items = load_json(CUSTOM_GAMES_FILE, [])
        if not any(os.path.normcase(x.get("path", "")) == os.path.normcase(folder) for x in items):
            items.append({"id": gid, "name": name, "path": folder})
            save_json(CUSTOM_GAMES_FILE, items)
        self.toast(f"Added: {name}")
        self._scan_async()
        return {"ok": True}

    def install_patch_file(self, game_id):
        game = self._games_map.get(str(game_id))
        if not game or not self._window:
            return {"ok": False, "msg": "Game not found."}
        res = self._window.create_file_dialog(
            webview.OPEN_DIALOG,
            file_types=("Patch Files (*.zip;*.pak)", "All files (*.*)")
        )
        if not res:
            return {"ok": False}
        patch_path = res[0]
        if not os.path.isfile(patch_path):
            return {"ok": False, "msg": "File not found."}

        game_dir = os.path.realpath(game["path"])
        bk_root = os.path.join(BACKUPS_DIR, game["id"])
        os.makedirs(bk_root, exist_ok=True)
        manifest_path = os.path.join(bk_root, "manifest.json")
        manifest = load_json(manifest_path, {"overwritten": [], "added": []})
        overwritten_set = set(manifest.get("overwritten", []))
        added_set = set(manifest.get("added", []))

        session_overwritten = []
        session_added = []
        count = 0

        try:
            if patch_path.lower().endswith(".zip"):
                with zipfile.ZipFile(patch_path, "r") as zf:
                    infos = zf.infolist()
                    file_infos = [m for m in infos if not m.is_dir()]
                    if len(file_infos) > MAX_ZIP_FILES:
                        return {"ok": False, "msg": f"ZIP rejected: too many files (max {MAX_ZIP_FILES})."}

                    total_size = 0
                    validated = []
                    seen_rel = set()
                    for member in file_infos:
                        if _is_zip_symlink(member):
                            return {"ok": False, "msg": "ZIP rejected: contains symbolic link."}
                        if member.file_size > MAX_ZIP_SINGLE_BYTES:
                            return {"ok": False, "msg": f"ZIP rejected: file too large ({member.filename})."}
                        total_size += member.file_size
                        if total_size > MAX_ZIP_TOTAL_BYTES:
                            return {"ok": False, "msg": "ZIP rejected: total uncompressed size exceeds 2 GB."}

                        rel_clean = member.filename.replace("\\", "/")
                        rel_key = os.path.normcase(rel_clean)
                        if rel_key in seen_rel:
                            return {"ok": False, "msg": f"ZIP rejected: duplicate path ({rel_clean})."}
                        seen_rel.add(rel_key)

                        dst = _safe_join(game_dir, rel_clean)
                        if not dst:
                            return {"ok": False, "msg": f"ZIP rejected: unsafe path ({member.filename})."}
                        validated.append((member, rel_clean, dst))

                    for member, rel_clean, dst in validated:
                        if os.path.exists(dst):
                            if rel_clean not in overwritten_set and rel_clean not in added_set:
                                bk = _safe_join(bk_root, rel_clean)
                                if not bk:
                                    raise ValueError(f"Unsafe backup path: {rel_clean}")
                                os.makedirs(os.path.dirname(bk), exist_ok=True)
                                shutil.copy2(dst, bk)
                                overwritten_set.add(rel_clean)
                                session_overwritten.append(rel_clean)
                        else:
                            if rel_clean not in overwritten_set:
                                added_set.add(rel_clean)
                                session_added.append(rel_clean)

                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        written = 0
                        with zf.open(member) as src, open(dst, "wb") as out:
                            while True:
                                chunk = src.read(1024 * 1024)
                                if not chunk:
                                    break
                                written += len(chunk)
                                if written > MAX_ZIP_SINGLE_BYTES:
                                    raise ValueError(f"File exceeded size limit during extraction: {rel_clean}")
                                out.write(chunk)
                        count += 1
            else:
                fname = os.path.basename(patch_path)
                dst = _safe_join(game_dir, fname)
                if not dst:
                    return {"ok": False, "msg": "Unsafe filename."}
                if os.path.exists(dst):
                    if fname not in overwritten_set and fname not in added_set:
                        bk = _safe_join(bk_root, fname)
                        shutil.copy2(dst, bk)
                        overwritten_set.add(fname)
                        session_overwritten.append(fname)
                else:
                    if fname not in overwritten_set:
                        added_set.add(fname)
                        session_added.append(fname)
                shutil.copy2(patch_path, dst)
                count = 1

            save_json(manifest_path, {
                "overwritten": sorted(overwritten_set),
                "added": sorted(added_set),
            })
        except Exception as e:
            _rollback_changes(game_dir, bk_root, session_overwritten, session_added)
            if not overwritten_set and not added_set and os.path.isdir(bk_root) and not os.path.exists(manifest_path):
                shutil.rmtree(bk_root, ignore_errors=True)
            return {"ok": False, "msg": f"Install failed (rolled back): {e}"}

        self._scan_async()
        return {"ok": True, "msg": f"Installed {count} file(s)."}

    def restore_backup(self, game_id):
        game = self._games_map.get(str(game_id))
        if not game:
            return {"ok": False}
        bk_root = os.path.join(BACKUPS_DIR, game["id"])
        if not os.path.isdir(bk_root):
            return {"ok": False, "msg": "No backup found."}

        game_dir = os.path.realpath(game["path"])
        manifest_path = os.path.join(bk_root, "manifest.json")
        manifest = load_json(manifest_path, None)
        restored = 0
        removed = 0

        if isinstance(manifest, dict):
            for rel in manifest.get("added", []):
                target = _safe_join(game_dir, rel)
                if target and os.path.isfile(target):
                    try:
                        os.remove(target)
                        _cleanup_empty_dirs(os.path.dirname(target), game_dir)
                        removed += 1
                    except Exception:
                        pass

            for rel in manifest.get("overwritten", []):
                src = _safe_join(bk_root, rel)
                dst = _safe_join(game_dir, rel)
                if src and dst and os.path.isfile(src):
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(src, dst)
                    restored += 1
        else:
            for root, _, files in os.walk(bk_root):
                for f in files:
                    src = os.path.join(root, f)
                    rel = os.path.relpath(src, bk_root)
                    dst = _safe_join(game_dir, rel)
                    if dst:
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        shutil.copy2(src, dst)
                        restored += 1

        shutil.rmtree(bk_root, ignore_errors=True)
        self._scan_async()
        self.toast(f"Restored {restored} file(s), removed {removed} added file(s).")
        return {"ok": True}

    def open_folder(self, game_id):
        game = self._games_map.get(str(game_id))
        if game and os.path.isdir(game["path"]):
            os.startfile(game["path"])
            return {"ok": True}
        return {"ok": False}

    def open_url(self, url):
        parsed = urlparse(str(url))
        if parsed.scheme in ("http", "https") and parsed.netloc:
            webbrowser.open(url)
            return {"ok": True}
        return {"ok": False}

    def toast(self, msg):
        if self._window:
            self._window.evaluate_js(f"showToast({json.dumps(msg, ensure_ascii=False)})")

    def search_patches(self, game_name, lang_code):
        name = (game_name or "").strip()
        if not name:
            return {"ok": False}
        with self._lock:
            if self._busy:
                return {"ok": False}
            self._busy = True
        try:
            save_config({"target_lang": lang_code})
        except Exception:
            pass
        threading.Thread(target=self._run_search, args=(name, lang_code), daemon=True).start()
        return {"ok": True}

    def _run_search(self, game_name, lang_code):
        all_results = []
        sources_status = []
        try:
            cfg = load_config()
            timeout_sec = int(cfg.get("timeout_sec", 12))
            max_web = int(cfg.get("max_web_results", 15))
            serper_key = (cfg.get("serper_key") or "").strip()
            brave_key = (cfg.get("brave_key") or "").strip()

            tasks = {}
            order = []
            with ThreadPoolExecutor(max_workers=4) as ex:
                if serper_key:
                    order.append("Google (Serper)")
                    tasks["Google (Serper)"] = ex.submit(search_serper, game_name, lang_code, serper_key, max_web, timeout_sec)
                if brave_key:
                    order.append("Brave")
                    tasks["Brave"] = ex.submit(search_brave, game_name, lang_code, brave_key, max_web, timeout_sec)
                if cfg.get("check_github", True):
                    order.append("GitHub")
                    tasks["GitHub"] = ex.submit(search_github, game_name, lang_code, timeout_sec)
                if cfg.get("check_bing", True):
                    order.append("Bing")
                    tasks["Bing"] = ex.submit(search_bing_rss, game_name, lang_code, max_web, timeout_sec)

                for name in order:
                    try:
                        res, err = tasks[name].result()
                        all_results.extend(res or [])
                        sources_status.append({"name": name, "count": len(res or []), "err": err})
                    except Exception as e:
                        sources_status.append({"name": name, "count": 0, "err": str(e)})

            seen = set()
            dedup = []
            for item in all_results:
                u = item.get("url", "")
                if u and u not in seen:
                    seen.add(u)
                    dedup.append(item)

            payload = {
                "game": game_name,
                "lang": lang_code,
                "lang_label": LANGS.get(lang_code, {}).get("label", lang_code),
                "results": dedup,
                "sources": sources_status,
                "shortcuts": build_site_shortcuts(game_name, lang_code),
            }
            if self._window:
                self._window.evaluate_js(f"renderSearchResults({json.dumps(payload, ensure_ascii=False)})")
        except Exception as e:
            payload = {
                "game": game_name,
                "lang": lang_code,
                "lang_label": LANGS.get(lang_code, {}).get("label", lang_code),
                "results": [],
                "sources": [{"name": "System", "count": 0, "err": str(e)}],
                "shortcuts": build_site_shortcuts(game_name, lang_code),
                "fatal_error": str(e),
            }
            if self._window:
                self._window.evaluate_js(f"renderSearchResults({json.dumps(payload, ensure_ascii=False)})")
        finally:
            self._busy = False
            if self._window:
                self._window.evaluate_js("setSearching(false)")


HTML = """
<!DOCTYPE html>
<html lang="en" dir="ltr" data-theme="indigo">
<head>
<meta charset="UTF-8">
<style>
  :root, [data-theme="indigo"] {
    --bg: #09090b; --surface: #111113; --surface-2: #18181b;
    --border: rgba(255, 255, 255, 0.08); --border-hover: rgba(129, 140, 248, 0.45);
    --accent: #6366f1; --accent-2: #818cf8; --accent-soft: rgba(99, 102, 241, 0.14);
    --btn-text: #ffffff; --ok: #22c55e; --ok-soft: rgba(34, 197, 94, 0.14);
    --err: #ef4444; --err-soft: rgba(239, 68, 68, 0.14); --text: #fafafa; --muted: #a1a1aa;
  }
  [data-theme="cyan"] {
    --bg: #060d12; --surface: #0c171f; --surface-2: #12222e;
    --border: rgba(148, 163, 184, 0.14); --border-hover: rgba(34, 211, 238, 0.48);
    --accent: #06b6d4; --accent-2: #22d3ee; --accent-soft: rgba(6, 182, 212, 0.16);
    --btn-text: #041c24; --text: #f1f5f9; --muted: #94a3b8;
  }
  [data-theme="crimson"] {
    --bg: #0d0809; --surface: #160e10; --surface-2: #211518;
    --border: rgba(244, 63, 94, 0.14); --border-hover: rgba(251, 113, 133, 0.5);
    --accent: #e11d48; --accent-2: #fb7185; --accent-soft: rgba(225, 29, 72, 0.16);
    --btn-text: #ffffff; --text: #fff1f2; --muted: #b39297;
  }
  [data-theme="emerald"] {
    --bg: #060e0b; --surface: #0c1a15; --surface-2: #13261f;
    --border: rgba(16, 185, 129, 0.14); --border-hover: rgba(52, 211, 153, 0.48);
    --accent: #10b981; --accent-2: #34d399; --accent-soft: rgba(16, 185, 129, 0.16);
    --btn-text: #042016; --text: #ecfdf5; --muted: #8fb3a5;
  }
  [data-theme="light"] {
    --bg: #f4f4f5; --surface: #ffffff; --surface-2: #e4e4e7;
    --border: rgba(0, 0, 0, 0.1); --border-hover: rgba(79, 70, 229, 0.45);
    --accent: #4f46e5; --accent-2: #4338ca; --accent-soft: rgba(79, 70, 229, 0.12);
    --btn-text: #ffffff; --ok: #16a34a; --ok-soft: rgba(22, 163, 74, 0.12);
    --err: #dc2626; --err-soft: rgba(220, 38, 38, 0.12); --text: #18181b; --muted: #52525b;
  }

  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
  ::-webkit-scrollbar { width: 6px; }
  ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 99px; }
  body { margin: 0; height: 100vh; display: flex; flex-direction: column; background: var(--bg); color: var(--text); overflow: hidden; transition: background 0.18s, color 0.18s; }

  .topbar { display: flex; align-items: center; gap: 14px; padding: 12px 20px; background: var(--surface); border-bottom: 1px solid var(--border); }
  .brand { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
  .logo-box { width: 34px; height: 34px; border-radius: 9px; background: var(--accent); display: flex; align-items: center; justify-content: center; color: var(--btn-text); }
  .brand-title { font-size: 14.5px; font-weight: 700; letter-spacing: -0.2px; }
  .brand-sub { font-size: 11px; color: var(--muted); }

  .search-group {
    flex: 1; display: flex; align-items: center; gap: 6px; max-width: 680px; margin: 0 auto;
    background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 4px 6px;
  }
  .search-group:focus-within { border-color: var(--accent); }
  .search-group input { flex: 1; background: transparent; border: none; color: var(--text); padding: 7px 10px; font-size: 13px; outline: none; min-width: 120px; }
  .search-group select { background: var(--surface-2); border: 1px solid var(--border); color: var(--text); border-radius: 7px; padding: 6px 8px; font-size: 12px; outline: none; cursor: pointer; }
  .btn { border: none; border-radius: 7px; padding: 7px 14px; cursor: pointer; font-size: 12.5px; font-weight: 600; transition: 0.15s; display: inline-flex; align-items: center; gap: 6px; }
  .btn-primary { background: var(--accent); color: var(--btn-text); }
  .btn-primary:hover:not(:disabled) { filter: brightness(1.08); }
  .btn-ghost { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
  .btn-ghost:hover:not(:disabled) { border-color: var(--border-hover); }
  .btn-ok { background: var(--ok-soft); color: var(--ok); border: 1px solid rgba(34,197,94,0.28); }
  .btn-err { background: var(--err-soft); color: var(--err); border: 1px solid rgba(239,68,68,0.28); }
  button:disabled { opacity: 0.5; cursor: not-allowed; }

  .tabs { display: flex; gap: 4px; padding: 8px 20px 0; background: var(--surface); border-bottom: 1px solid var(--border); }
  .tab { background: transparent; border: none; color: var(--muted); padding: 8px 14px 10px; font-size: 12.5px; font-weight: 600; cursor: pointer; border-bottom: 2px solid transparent; }
  .tab:hover { color: var(--text); }
  .tab.active { color: var(--text); border-bottom-color: var(--accent); }

  .content { flex: 1; overflow: hidden; display: flex; flex-direction: column; padding: 18px 20px; }
  .view { display: none; flex: 1; flex-direction: column; gap: 12px; min-height: 0; overflow-y: auto; }
  .view.active { display: flex; }

  .status-bar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .status-text { font-size: 12.5px; color: var(--muted); }
  .pills { display: flex; gap: 6px; flex-wrap: wrap; }
  .pill { font-size: 11px; padding: 3px 9px; border-radius: 99px; background: var(--surface-2); border: 1px solid var(--border); color: var(--muted); }
  .pill.ok { background: var(--ok-soft); color: var(--ok); border-color: rgba(34,197,94,0.25); }
  .pill.err { background: var(--err-soft); color: var(--err); border-color: rgba(239,68,68,0.25); }

  .shortcuts { display: flex; gap: 6px; flex-wrap: wrap; }
  .chip { background: var(--surface); border: 1px solid var(--border); color: var(--muted); border-radius: 8px; padding: 5px 10px; font-size: 11.5px; font-weight: 500; cursor: pointer; }
  .chip:hover { color: var(--text); border-color: var(--border-hover); background: var(--surface-2); }

  .results { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 8px; padding-inline-end: 4px; }
  .rcard { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 13px 15px; display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; }
  .rcard:hover { border-color: var(--border-hover); }
  .rmain { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 4px; }
  .rhead { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .rtitle { font-size: 13.5px; font-weight: 600; color: var(--text); }
  .rbadge { font-size: 10.5px; padding: 2px 8px; border-radius: 99px; background: var(--accent-soft); color: var(--accent-2); font-weight: 600; }
  .rbadge.verified { background: var(--ok-soft); color: var(--ok); }
  .rurl { font-size: 11px; color: var(--accent-2); direction: ltr; text-align: start; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .rsnip { font-size: 12px; color: var(--muted); line-height: 1.5; }

  .empty-state { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 8px; color: var(--muted); text-align: center; padding: 40px; border: 1px dashed var(--border); border-radius: 12px; background: var(--surface); }
  .empty-state strong { color: var(--text); font-size: 14px; }

  .grid { flex: 1; overflow-y: auto; display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 10px; align-content: start; }
  .gcard { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 13px; display: flex; flex-direction: column; gap: 8px; }
  .gcard:hover { border-color: var(--border-hover); }
  .gname { font-weight: 600; font-size: 13.5px; }
  .gpath { font-size: 10.5px; color: var(--muted); direction: ltr; text-align: start; word-break: break-all; }
  .gacts { display: flex; gap: 6px; flex-wrap: wrap; margin-top: auto; }

  .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 16px; display: flex; flex-direction: column; gap: 11px; max-width: 600px; }
  .field-input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 8px 11px; font-size: 12.5px; outline: none; width: 100%; }
  .field-input:focus { border-color: var(--accent); }
  .field-label { font-size: 12px; color: var(--muted); display: flex; flex-direction: column; gap: 5px; }
  .note { font-size: 11.5px; color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; line-height: 1.5; }
  .chk { display: flex; align-items: center; gap: 8px; font-size: 12.5px; cursor: pointer; }
  .chk input { accent-color: var(--accent); width: 15px; height: 15px; }

  .switcher { display: flex; gap: 8px; flex-wrap: wrap; }
  .opt-btn { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); border-radius: 8px; padding: 7px 14px; cursor: pointer; font-size: 12.5px; font-weight: 600; display: inline-flex; align-items: center; gap: 7px; }
  .opt-btn.active { background: var(--accent-soft); color: var(--accent-2); border-color: var(--accent); }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }

  #toast { position: fixed; bottom: 18px; right: 18px; background: var(--surface-2); border: 1px solid var(--border-hover); color: var(--text); padding: 9px 14px; border-radius: 9px; font-size: 12.5px; font-weight: 500; opacity: 0; pointer-events: none; transition: 0.2s; }
  #toast.show { opacity: 1; }
</style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <div class="logo-box">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
      </div>
      <div>
        <div class="brand-title" id="tBrand">Patch Finder</div>
        <div class="brand-sub">Google • Brave • GitHub • Bing</div>
      </div>
    </div>

    <div class="search-group">
      <input type="text" id="gameInput" placeholder="Enter any game name (e.g. Red Dead Redemption 2)..." onkeydown="if(event.key==='Enter') runSearch()">
      <select id="langSelect"></select>
      <button class="btn btn-primary" id="searchBtn" onclick="runSearch()">Search</button>
    </div>
  </header>

  <nav class="tabs">
    <button class="tab active" id="navSearch" onclick="openTab('search', this)">Results</button>
    <button class="tab" id="navLib" onclick="openTab('lib', this)">Games Library</button>
    <button class="tab" id="navCfg" onclick="openTab('cfg', this)">Settings</button>
  </nav>

  <main class="content">
    <section id="tab-search" class="view active">
      <div class="status-bar">
        <span class="status-text" id="statusText">Enter a game name above and click Search, or pick one from your library.</span>
        <div class="pills" id="sourcesPills"></div>
      </div>
      <div class="shortcuts" id="shortcutsBox"></div>
      <div class="results" id="resultsBox">
        <div class="empty-state">
          <strong id="tReady">Ready to search</strong>
          <span id="tReadySub">Add a Serper (Google) or Brave API key in Settings for best results across the whole web.</span>
        </div>
      </div>
    </section>

    <section id="tab-lib" class="view">
      <div style="display:flex; gap:8px;">
        <input type="text" class="field-input" id="libFilter" style="flex:1;" placeholder="Filter library..." oninput="drawGames()">
        <button class="btn btn-ghost" id="btnAddFolder" onclick="pywebview.api.pick_and_add_game()">+ Add Folder</button>
        <button class="btn btn-primary" id="btnRefresh" onclick="pywebview.api.load_games()">Refresh</button>
      </div>
      <div class="grid" id="gamesGrid"></div>
    </section>

    <section id="tab-cfg" class="view">
      <div class="panel">
        <strong style="font-size:13.5px;" id="tApiTitle">Web Search API Keys (Recommended)</strong>
        <div class="note" id="tApiNote">API keys are stored locally in config.json (protected with Windows DPAPI on your account). Never share your config.json file.</div>
        <label class="field-label">
          <span>Serper.dev API Key (Google Search — serper.dev)</span>
          <input type="password" class="field-input" id="serperKey" placeholder="Optional — gives exact Google results">
        </label>
        <label class="field-label">
          <span>Brave Search API Key (api.search.brave.com)</span>
          <input type="password" class="field-input" id="braveKey" placeholder="Optional — gives Brave web results">
        </label>
        <button class="btn btn-err" style="align-self:flex-start;" id="btnClearKeys" onclick="clearKeys()">Clear API Keys</button>
      </div>

      <div class="panel">
        <strong style="font-size:13.5px;" id="tThemeTitle">Theme</strong>
        <div class="switcher">
          <button class="opt-btn" id="thBtn-indigo" onclick="setTheme('indigo', true)"><span class="dot" style="background:#6366f1;"></span>Indigo</button>
          <button class="opt-btn" id="thBtn-cyan" onclick="setTheme('cyan', true)"><span class="dot" style="background:#06b6d4;"></span>Cyan</button>
          <button class="opt-btn" id="thBtn-crimson" onclick="setTheme('crimson', true)"><span class="dot" style="background:#e11d48;"></span>Crimson</button>
          <button class="opt-btn" id="thBtn-emerald" onclick="setTheme('emerald', true)"><span class="dot" style="background:#10b981;"></span>Emerald</button>
          <button class="opt-btn" id="thBtn-light" onclick="setTheme('light', true)"><span class="dot" style="background:#f4f4f5; border:1px solid #a1a1aa;"></span>Light</button>
        </div>
      </div>

      <div class="panel">
        <strong style="font-size:13.5px;" id="tUiLangTitle">Interface Language</strong>
        <div class="switcher">
          <button class="opt-btn" id="uiBtn-en" onclick="setUiLang('en', true)">English</button>
          <button class="opt-btn" id="uiBtn-es" onclick="setUiLang('es', true)">Español</button>
          <button class="opt-btn" id="uiBtn-ar" onclick="setUiLang('ar', true)">العربية</button>
        </div>
      </div>

      <div class="panel">
        <strong style="font-size:13.5px;" id="tSourcesTitle">Built-in Free Sources</strong>
        <label class="chk"><input type="checkbox" id="chkBing" checked> <span id="tChkBing">Bing RSS (Web + Mod Sites)</span></label>
        <label class="chk"><input type="checkbox" id="chkGh" checked> <span id="tChkGh">GitHub + Releases</span></label>
        <div style="display:flex; gap:10px; align-items:center;">
          <span style="font-size:12.5px; color:var(--muted);" id="tMaxWeb">Max web results:</span>
          <input type="number" class="field-input" id="maxWeb" min="3" max="30" value="15" style="width:90px;">
        </div>
        <div style="display:flex; gap:10px; align-items:center;">
          <span style="font-size:12.5px; color:var(--muted);" id="tTimeout">Timeout (seconds):</span>
          <input type="number" class="field-input" id="timeoutSec" min="5" max="30" value="12" style="width:90px;">
        </div>
        <button class="btn btn-primary" style="align-self:flex-start;" id="btnSaveCfg" onclick="saveCfg()">Save Settings</button>
      </div>
    </section>
  </main>

  <div id="toast"></div>

<script>
  let ALL_GAMES = [];
  let UI_LANG = 'en';
  let THEME = 'indigo';
  let IS_SEARCHING = false;
  let toastTimer = null;

  const I18N = {
    en: {
      dir: 'ltr', brand: 'Patch Finder', searchPh: 'Enter any game name (e.g. Red Dead Redemption 2)...',
      searchBtn: 'Search', searching: 'Searching...', tabSearch: 'Results', tabLib: 'Games Library', tabCfg: 'Settings',
      statusIdle: 'Enter a game name above and click Search, or pick one from your library.',
      ready: 'Ready to search', readySub: 'Add a Serper (Google) or Brave API key in Settings for best results across the whole web.',
      searchingFor: (q) => `Searching for "${q}"...`, searchingSub: 'Checking enabled sources now.',
      resultsFor: (q, l, n) => `Results for "${q}" (${l}): ${n} link(s)`,
      noResults: 'No matching links found', noResultsSub: 'Try the site shortcuts above or add a Serper API key in Settings.',
      searchFailed: 'Search failed', openBtn: 'Open', filterPh: 'Filter library...', addFolder: '+ Add Folder', refresh: 'Refresh',
      noGames: 'No games found', noGamesSub: 'Add a game folder manually using the button above.',
      installBtn: 'Install File', installWarn: 'Only install patches from sources you trust. Continue?', folderBtn: 'Folder', restoreBtn: 'Restore',
      apiTitle: 'Web Search API Keys (Recommended)',
      apiNote: 'API keys are stored locally in config.json (protected with Windows DPAPI on your account). Never share your config.json file.',
      clearKeys: 'Clear API Keys',
      themeTitle: 'Theme', uiLangTitle: 'Interface Language',
      sourcesTitle: 'Built-in Free Sources', chkBing: 'Bing RSS (Web + Mod Sites)', chkGh: 'GitHub + Releases',
      maxWeb: 'Max web results:', timeout: 'Timeout (seconds):', saveCfg: 'Save Settings',
      saved: 'Settings saved', enterGame: 'Enter a game name first', error: 'Error'
    },
    es: {
      dir: 'ltr', brand: 'Buscador de Parches', searchPh: 'Escribe el nombre de un juego (ej. Red Dead Redemption 2)...',
      searchBtn: 'Buscar', searching: 'Buscando...', tabSearch: 'Resultados', tabLib: 'Biblioteca', tabCfg: 'Ajustes',
      statusIdle: 'Escribe un juego arriba y pulsa Buscar, o elige uno de tu biblioteca.',
      ready: 'Listo para buscar', readySub: 'Añade una clave de Serper (Google) o Brave en Ajustes para mejores resultados.',
      searchingFor: (q) => `Buscando "${q}"...`, searchingSub: 'Consultando fuentes ahora.',
      resultsFor: (q, l, n) => `Resultados para "${q}" (${l}): ${n} enlace(s)`,
      noResults: 'No se encontraron enlaces', noResultsSub: 'Prueba los accesos rápidos arriba o añade una clave Serper en Ajustes.',
      searchFailed: 'Error en la búsqueda', openBtn: 'Abrir', filterPh: 'Filtrar biblioteca...', addFolder: '+ Añadir carpeta', refresh: 'Actualizar',
      noGames: 'No hay juegos', noGamesSub: 'Añade una carpeta manualmente con el botón de arriba.',
      installBtn: 'Instalar archivo', installWarn: 'Instala parches solo de fuentes de confianza. ¿Continuar?', folderBtn: 'Carpeta', restoreBtn: 'Restaurar',
      apiTitle: 'Claves API de búsqueda (Recomendado)',
      apiNote: 'Las claves se guardan localmente en config.json (protegidas con Windows DPAPI en tu cuenta). No compartas tu config.json.',
      clearKeys: 'Borrar claves API',
      themeTitle: 'Tema', uiLangTitle: 'Idioma de la interfaz',
      sourcesTitle: 'Fuentes gratuitas integradas', chkBing: 'Bing RSS (Web + Mods)', chkGh: 'GitHub + Releases',
      maxWeb: 'Máx. resultados web:', timeout: 'Tiempo límite (seg):', saveCfg: 'Guardar ajustes',
      saved: 'Ajustes guardados', enterGame: 'Escribe el nombre de un juego primero', error: 'Error'
    },
    ar: {
      dir: 'rtl', brand: 'باحث التعريبات', searchPh: 'اكتب اسم أي لعبة (مثال: Red Dead Redemption 2)...',
      searchBtn: 'بحث', searching: 'جاري البحث...', tabSearch: 'النتائج', tabLib: 'مكتبة الألعاب', tabCfg: 'الإعدادات',
      statusIdle: 'اكتب اسم اللعبة فوق واضغط بحث، أو اختر لعبة من المكتبة.',
      ready: 'جاهز للبحث', readySub: 'لأفضل نتائج من كل مواقع الإنترنت، أضف مفتاح Serper (Google) أو Brave في الإعدادات.',
      searchingFor: (q) => `جاري البحث عن "${q}"...`, searchingSub: 'يتم فحص المصادر الآن.',
      resultsFor: (q, l, n) => `النتائج للعبة "${q}" (${l}): ${n} رابط`,
      noResults: 'ما طلعت نتائج مطابقة', noResultsSub: 'جرّب أزرار المواقع بالأعلى أو أضف مفتاح Serper في الإعدادات.',
      searchFailed: 'فشل البحث', openBtn: 'فتح', filterPh: 'تصفية المكتبة...', addFolder: '+ إضافة مجلد', refresh: 'تحديث',
      noGames: 'لا توجد ألعاب', noGamesSub: 'أضف مجلد لعبة يدوياً من الزر بالأعلى.',
      installBtn: 'تركيب ملف', installWarn: 'لا تركب أي ملف أو تعريب إلا من مصدر تثق فيه. تبي تكمل؟', folderBtn: 'المجلد', restoreBtn: 'استعادة',
      apiTitle: 'مفاتيح البحث (موصى به لأدق النتائج)',
      apiNote: 'تُحفظ مفاتيح الـ API محلياً داخل config.json ومشفّرة عبر Windows DPAPI لحسابك فقط. لا تشارك ملف config.json مع أحد.',
      clearKeys: 'مسح المفاتيح',
      themeTitle: 'الثيم', uiLangTitle: 'لغة الواجهة',
      sourcesTitle: 'المصادر المجانية المدمجة', chkBing: 'Bing RSS (الويب + مواقع المودات)', chkGh: 'GitHub + Releases',
      maxWeb: 'أقصى عدد نتائج:', timeout: 'مهلة الاتصال (ثانية):', saveCfg: 'حفظ الإعدادات',
      saved: 'تم حفظ الإعدادات', enterGame: 'اكتب اسم اللعبة أولاً', error: 'خطأ'
    }
  };

  function tr() { return I18N[UI_LANG] || I18N.en; }

  function setTheme(theme, persist) {
    const allowed = ['indigo', 'cyan', 'crimson', 'emerald', 'light'];
    THEME = allowed.includes(theme) ? theme : 'indigo';
    document.documentElement.setAttribute('data-theme', THEME);
    allowed.forEach(t => document.getElementById('thBtn-' + t).classList.toggle('active', t === THEME));
    if (persist) saveCfg();
  }

  function setUiLang(lang, persist) {
    UI_LANG = I18N[lang] ? lang : 'en';
    const t = tr();
    document.documentElement.lang = UI_LANG;
    document.documentElement.dir = t.dir;

    document.getElementById('tBrand').textContent = t.brand;
    document.getElementById('gameInput').placeholder = t.searchPh;
    document.getElementById('searchBtn').textContent = IS_SEARCHING ? t.searching : t.searchBtn;
    document.getElementById('navSearch').textContent = t.tabSearch;
    document.getElementById('navLib').textContent = t.tabLib;
    document.getElementById('navCfg').textContent = t.tabCfg;
    document.getElementById('libFilter').placeholder = t.filterPh;
    document.getElementById('btnAddFolder').textContent = t.addFolder;
    document.getElementById('btnRefresh').textContent = t.refresh;
    document.getElementById('tApiTitle').textContent = t.apiTitle;
    document.getElementById('tApiNote').textContent = t.apiNote;
    document.getElementById('btnClearKeys').textContent = t.clearKeys;
    document.getElementById('tThemeTitle').textContent = t.themeTitle;
    document.getElementById('tUiLangTitle').textContent = t.uiLangTitle;
    document.getElementById('tSourcesTitle').textContent = t.sourcesTitle;
    document.getElementById('tChkBing').textContent = t.chkBing;
    document.getElementById('tChkGh').textContent = t.chkGh;
    document.getElementById('tMaxWeb').textContent = t.maxWeb;
    document.getElementById('tTimeout').textContent = t.timeout;
    document.getElementById('btnSaveCfg').textContent = t.saveCfg;

    const ready = document.getElementById('tReady');
    if (ready) ready.textContent = t.ready;
    const readySub = document.getElementById('tReadySub');
    if (readySub) readySub.textContent = t.readySub;
    if (!document.getElementById('resultsBox').querySelector('.rcard')) {
      document.getElementById('statusText').textContent = t.statusIdle;
    }

    ['en', 'es', 'ar'].forEach(code => document.getElementById('uiBtn-' + code).classList.toggle('active', code === UI_LANG));
    drawGames();
    if (persist) saveCfg();
  }

  function openTab(id, btn) {
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    document.getElementById('tab-' + id).classList.add('active');
    if (btn) btn.classList.add('active');
  }

  function showToast(msg) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove('show'), 2600);
  }

  function setSearching(flag) {
    IS_SEARCHING = !!flag;
    const btn = document.getElementById('searchBtn');
    btn.disabled = IS_SEARCHING;
    btn.textContent = IS_SEARCHING ? tr().searching : tr().searchBtn;
  }

  async function runSearch(customName) {
    const input = document.getElementById('gameInput');
    if (customName) input.value = customName;
    const name = input.value.trim();
    if (!name) { showToast(tr().enterGame); return; }
    openTab('search', document.getElementById('navSearch'));
    setSearching(true);
    document.getElementById('statusText').textContent = tr().searchingFor(name);
    document.getElementById('sourcesPills').textContent = '';
    document.getElementById('resultsBox').innerHTML = `<div class="empty-state"><strong>${tr().searching}</strong><span>${tr().searchingSub}</span></div>`;
    await pywebview.api.search_patches(name, document.getElementById('langSelect').value);
  }

  function renderSearchResults(data) {
    const t = tr();
    const list = data.results || [];
    document.getElementById('statusText').textContent = data.fatal_error
      ? `${t.searchFailed}: ${data.fatal_error}`
      : t.resultsFor(data.game, data.lang_label, list.length);

    const pills = document.getElementById('sourcesPills');
    pills.textContent = '';
    (data.sources || []).forEach(s => {
      const p = document.createElement('span');
      p.className = 'pill ' + (s.err ? 'err' : (s.count > 0 ? 'ok' : ''));
      p.textContent = s.err ? `${s.name}: ${t.error}` : `${s.name}: ${s.count}`;
      if (s.err) p.title = s.err;
      pills.appendChild(p);
    });

    const scBox = document.getElementById('shortcutsBox');
    scBox.textContent = '';
    (data.shortcuts || []).forEach(s => {
      const c = document.createElement('button');
      c.className = 'chip';
      c.textContent = `${s.label} ↗`;
      c.addEventListener('click', () => pywebview.api.open_url(s.url));
      scBox.appendChild(c);
    });

    const box = document.getElementById('resultsBox');
    box.textContent = '';
    if (data.fatal_error) {
      box.innerHTML = `<div class="empty-state"><strong>${t.searchFailed}</strong><span></span></div>`;
      box.querySelector('span').textContent = data.fatal_error;
      return;
    }
    if (!list.length) {
      box.innerHTML = `<div class="empty-state"><strong>${t.noResults}</strong><span>${t.noResultsSub}</span></div>`;
      return;
    }

    list.forEach(item => {
      const card = document.createElement('div');
      card.className = 'rcard';
      const main = document.createElement('div');
      main.className = 'rmain';

      const head = document.createElement('div');
      head.className = 'rhead';
      const title = document.createElement('div');
      title.className = 'rtitle';
      title.textContent = item.title;
      const badge = document.createElement('span');
      badge.className = 'rbadge' + ((item.source === 'github' || item.source === 'google') ? ' verified' : '');
      badge.textContent = item.badge;
      head.appendChild(title);
      head.appendChild(badge);

      const url = document.createElement('div');
      url.className = 'rurl';
      url.textContent = item.url;

      main.appendChild(head);
      main.appendChild(url);
      if (item.snippet) {
        const snip = document.createElement('div');
        snip.className = 'rsnip';
        snip.textContent = item.snippet;
        main.appendChild(snip);
      }

      const openBtn = document.createElement('button');
      openBtn.className = 'btn btn-primary';
      openBtn.textContent = t.openBtn;
      openBtn.addEventListener('click', () => pywebview.api.open_url(item.url));

      card.appendChild(main);
      card.appendChild(openBtn);
      box.appendChild(card);
    });
  }

  function renderGames(games) {
    ALL_GAMES = games || [];
    drawGames();
  }

  function drawGames() {
    const t = tr();
    const grid = document.getElementById('gamesGrid');
    grid.textContent = '';
    const q = document.getElementById('libFilter').value.trim().toLowerCase();
    const list = ALL_GAMES.filter(g => !q || g.name.toLowerCase().includes(q));
    if (!list.length) {
      grid.innerHTML = `<div class="empty-state" style="grid-column:1/-1;"><strong>${t.noGames}</strong><span>${t.noGamesSub}</span></div>`;
      return;
    }
    list.forEach(g => {
      const c = document.createElement('div');
      c.className = 'gcard';
      const name = document.createElement('div');
      name.className = 'gname';
      name.textContent = g.name;
      const meta = document.createElement('span');
      meta.className = 'rbadge';
      meta.style.alignSelf = 'flex-start';
      meta.textContent = g.platform;
      const path = document.createElement('div');
      path.className = 'gpath';
      path.textContent = g.path;

      const acts = document.createElement('div');
      acts.className = 'gacts';
      const sBtn = document.createElement('button');
      sBtn.className = 'btn btn-primary';
      sBtn.textContent = t.searchBtn;
      sBtn.addEventListener('click', () => runSearch(g.name));
      acts.appendChild(sBtn);

      const iBtn = document.createElement('button');
      iBtn.className = 'btn btn-ghost';
      iBtn.textContent = t.installBtn;
      iBtn.addEventListener('click', async () => {
        if (!confirm(t.installWarn)) return;
        const res = await pywebview.api.install_patch_file(g.id);
        if (res && res.msg) showToast(res.msg);
      });
      acts.appendChild(iBtn);

      const fBtn = document.createElement('button');
      fBtn.className = 'btn btn-ghost';
      fBtn.textContent = t.folderBtn;
      fBtn.addEventListener('click', () => pywebview.api.open_folder(g.id));
      acts.appendChild(fBtn);

      if (g.has_backup) {
        const rBtn = document.createElement('button');
        rBtn.className = 'btn btn-ok';
        rBtn.textContent = t.restoreBtn;
        rBtn.addEventListener('click', () => pywebview.api.restore_backup(g.id));
        acts.appendChild(rBtn);
      }

      c.appendChild(name); c.appendChild(meta); c.appendChild(path); c.appendChild(acts);
      grid.appendChild(c);
    });
  }

  async function saveCfg() {
    const res = await pywebview.api.save_settings({
      ui_lang: UI_LANG,
      theme: THEME,
      target_lang: document.getElementById('langSelect').value,
      check_bing: document.getElementById('chkBing').checked,
      check_github: document.getElementById('chkGh').checked,
      serper_key: document.getElementById('serperKey').value,
      brave_key: document.getElementById('braveKey').value,
      max_web_results: parseInt(document.getElementById('maxWeb').value || '15', 10),
      timeout_sec: parseInt(document.getElementById('timeoutSec').value || '12', 10),
    });
    if (res && !res.ok) {
      showToast(res.msg || tr().error);
      return;
    }
    showToast(tr().saved);
  }

  async function clearKeys() {
    document.getElementById('serperKey').value = '';
    document.getElementById('braveKey').value = '';
    await pywebview.api.clear_api_keys();
  }

  window.addEventListener('pywebviewready', async () => {
    const init = await pywebview.api.get_init();
    const sel = document.getElementById('langSelect');
    sel.textContent = '';
    Object.entries(init.langs || {}).forEach(([k, v]) => {
      const opt = document.createElement('option');
      opt.value = k; opt.textContent = v;
      sel.appendChild(opt);
    });
    const c = init.config || {};
    sel.value = c.target_lang || 'ar';
    document.getElementById('chkBing').checked = c.check_bing !== false;
    document.getElementById('chkGh').checked = c.check_github !== false;
    document.getElementById('serperKey').value = c.serper_key || '';
    document.getElementById('braveKey').value = c.brave_key || '';
    document.getElementById('maxWeb').value = c.max_web_results || 15;
    document.getElementById('timeoutSec').value = c.timeout_sec || 12;

    setTheme(c.theme || 'indigo', false);
    setUiLang(c.ui_lang || 'en', false);
    pywebview.api.load_games();
  });
</script>
</body>
</html>
"""

if __name__ == "__main__":
    api = Api()
    win = webview.create_window("Patch Finder", html=HTML, js_api=api, width=1160, height=740)
    api._window = win
    webview.start()
