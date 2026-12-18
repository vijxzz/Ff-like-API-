from flask import Flask, request, jsonify
import asyncio
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from google.protobuf.json_format import MessageToJson
import binascii
import aiohttp
import requests
import json
import like_pb2
import like_count_pb2
import uid_generator_pb2
import time
from collections import defaultdict
import random
import os
import urllib.parse
import urllib3
import re
import base64

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

OB_VERSION = "OB56"
APP_VERSION = "1.132.12"

JWT_TIMEOUT = 10
FAILED_TTL = 300
RACE_TIMEOUT = 20
LIKE_TOTAL_TIMEOUT = 60

# ============================================================
# SERVER URLS — region-wise
# ============================================================
REGION_TO_SERVER = {
    "BD":  "https://clientbp.ppmainecoonghj.com",
    "IND": "https://clientbp.freefireind.in",
    "ID":  "https://clientbp.ppmainecoonghj.com",
    "ME":  "https://clientbp.ppmainecoonghj.com",
    "PK":  "https://clientbp.ppmainecoonghj.com",
    "RU":  "https://clientbp.ppmainecoonghj.com",
    "BR":  "https://client.us.freefiremobile.com",
    "US":  "https://client.us.freefiremobile.com",
    "SAC": "https://client.us.freefiremobile.com",
    "NA":  "https://client.us.freefiremobile.com",
}

REGION_FAMILY = {
    "BD": "BD", "ID": "BD", "ME": "BD", "PK": "BD", "RU": "BD",
    "IND": "IND",
    "BR": "US", "US": "US", "SAC": "US", "NA": "US",
}

# ✅ ONLY external JWT API — no internal generation
JWT_API_URLS = [
    "https://all-in-one-jwt.vercel.app/api/token",
]

liked_cache = defaultdict(set)
token_cache = {}
failed_accounts = {}
TOKEN_MAX_AGE = 86400

# ============================================================
# JWT HELPERS
# ============================================================
def _extract_jwt_claim(token, claim):
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return None
        p = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(p).decode("utf-8", errors="ignore"))
        return payload.get(claim)
    except Exception:
        return None

def _extract_release_version(token_info):
    v = token_info.get("version", "")
    if v and "OB" in v:
        m = re.search(r"OB\d+", v)
        if m:
            return m.group(0)
    jwt_ob = _extract_jwt_claim(token_info.get("token", ""), "release_version")
    if jwt_ob:
        return str(jwt_ob)
    return OB_VERSION

def resolve_server_url(token_info, fallback_region="BD"):
    if token_info.get("server_url"):
        return token_info["server_url"].rstrip("/")
    lock = (token_info.get("lock_region") or fallback_region).upper()
    return REGION_TO_SERVER.get(lock, REGION_TO_SERVER["BD"])

def region_matches(token_lock, requested_server):
    a = REGION_FAMILY.get((token_lock or "").upper())
    b = REGION_FAMILY.get((requested_server or "").upper())
    if a is None or b is None:
        return (token_lock or "").upper() == (requested_server or "").upper()
    return a == b

async def generate_jwt_token(uid, password, region="BD"):
    """
    ONLY external JWT API.
    API response: {access_token, account_id, success, token}
    lock_region / version / real_uid JWT claims + fallbacks se extract.
    """
    try:
        encoded_password = urllib.parse.quote(str(password))
        last_err = None
        for base in JWT_API_URLS:
            url = f"{base}?uid={uid}&password={encoded_password}"
            try:
                timeout = aiohttp.ClientTimeout(total=JWT_TIMEOUT)
                async with aiohttp.ClientSession(timeout=timeout) as session:
                    async with session.get(url) as response:
                        if response.status == 200:
                            data = await response.json()
                            if isinstance(data, dict) and data.get("token"):
                                tok = data["token"]

                                # --- lock_region: API field -> JWT claim -> requested region
                                lock_region = (
                                    data.get("lock_region")
                                    or _extract_jwt_claim(tok, "lock_region")
                                    or _extract_jwt_claim(tok, "region")
                                    or _extract_jwt_claim(tok, "lockRegion")
                                    or region
                                )
                                lock_region = str(lock_region).upper()

                                # --- version: API field -> JWT claim -> default
                                version = (
                                    data.get("version")
                                    or _extract_jwt_claim(tok, "release_version")
                                    or _extract_jwt_claim(tok, "releaseVersion")
                                    or f"{APP_VERSION} ({OB_VERSION})"
                                )

                                # --- real_uid: API field -> account_id
                                real_uid = data.get("real_uid") or data.get("account_id")

                                # --- server_url: API field -> region map
                                server_url = data.get("server_url") or REGION_TO_SERVER.get(
                                    lock_region,
                                    REGION_TO_SERVER.get(region.upper(), REGION_TO_SERVER["BD"])
                                )

                                return {
                                    "token": tok,
                                    "server_url": server_url,
                                    "lock_region": lock_region,
                                    "version": str(version),
                                    "real_uid": str(real_uid) if real_uid else None,
                                }
                            last_err = f"bad response: {str(data)[:100]}"
                        else:
                            body_text = await response.text()
                            last_err = f"HTTP {response.status}: {body_text[:100]!r}"
            except Exception as e:
                last_err = str(e)
        print(f"[-] JWT fail {uid}: {last_err}")
        return None
    except Exception as e:
        print(f"[-] generate_jwt_token exc: {e}")
        return None

async def get_valid_token_info(uid, password, region="BD"):
    now = time.time()
    if uid in token_cache:
        info, cached_at = token_cache[uid]
        if now - cached_at < TOKEN_MAX_AGE:
            return info
    fresh = await generate_jwt_token(uid, password, region)
    if fresh:
        token_cache[uid] = (fresh, now)
        return fresh
    if uid in token_cache:
        return token_cache[uid][0]
    return None

# ============================================================
# FAST RACE — region match (soft: agar JWT me region nahi, to requested maan lo)
# ============================================================
async def acquire_working_token(accounts, server_name, max_parallel=20, race_timeout=RACE_TIMEOUT):
    now = time.time()
    candidates = [
        a for a in accounts
        if a['uid'] not in failed_accounts
        or (now - failed_accounts[a['uid']] >= FAILED_TTL)
    ]
    if not candidates:
        return None

    found = {"acc": None, "info": None}
    event = asyncio.Event()
    sem = asyncio.Semaphore(max_parallel)

    async def worker(acc):
        async with sem:
            if event.is_set():
                return

            if acc.get('token'):
                found['acc'] = acc
                found['info'] = {
                    "token": acc['token'],
                    "lock_region": server_name,
                    "version": f"{APP_VERSION} ({OB_VERSION})",
                    "server_url": None,
                    "real_uid": None,
                }
                event.set()
                return

            info = await get_valid_token_info(acc['uid'], acc['password'], server_name)
            if info and info.get('token'):
                if not region_matches(info.get('lock_region'), server_name):
                    print(f"[!] Region mismatch: acc={acc['uid']} lock={info.get('lock_region')} req={server_name} — skip")
                    return
                if found['acc'] is None:
                    found['acc'] = acc
                    found['info'] = info
                    event.set()
            else:
                failed_accounts[acc['uid']] = time.time()

    tasks = [asyncio.create_task(worker(acc)) for acc in candidates[:100]]
    try:
        await asyncio.wait_for(event.wait(), timeout=race_timeout)
    except asyncio.TimeoutError:
        pass
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()

    if found['acc']:
        return found['acc'], found['info']
    return None

# ============================================================
# ENCRYPTION
# ============================================================
def encrypt_message(plaintext):
    key = b'4>!?DMF*4U+:T$.4'
    iv = b'tru1*eN!tIC.b}j~'
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded = pad(plaintext, AES.block_size)
    return binascii.hexlify(cipher.encrypt(padded)).decode('utf-8')

def enc(uid):
    message = uid_generator_pb2.uid_generator()
    message.krishna_ = int(uid)
    message.teamXdarks = 1
    return encrypt_message(message.SerializeToString())

def create_protobuf_message(user_id, region):
    message = like_pb2.like()
    message.uid = int(user_id)
    message.region = region
    return message.SerializeToString()

# ============================================================
# ACCOUNTS
# ============================================================
def load_accounts(server_name):
    try:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        json_filename = os.path.join(base_dir, f"accounts-{server_name.upper()}.json")
        if os.path.exists(json_filename):
            with open(json_filename, "r", encoding="utf-8") as f:
                data = json.load(f)
                accounts = []
                for item in data:
                    accounts.append({
                        "uid": str(item["uid"]),
                        "password": item.get("password", ""),
                        "token": item.get("jwt_token")
                    })
                print(f"[+] Loaded {len(accounts)} accounts from JSON for {server_name}")
                return accounts
        if server_name == "IND":
            filename = "account_ind.txt"
        elif server_name in {"BR", "US", "SAC", "NA"}:
            filename = "account_br.txt"
        else:
            filename = "account_bd.txt"
        filepath = os.path.join(base_dir, filename)
        if not os.path.exists(filepath):
            filepath = os.path.join(base_dir, "account_ind.txt")
            if not os.path.exists(filepath):
                return []
        accounts = []
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                if ':' in line:
                    parts = line.split(':', 1)
                    uid = parts[0].strip()
                    password = parts[1].strip()
                    if uid and password:
                        accounts.append({"uid": uid, "password": password, "token": None})
        print(f"[+] Loaded {len(accounts)} accounts from txt for {server_name}")
        return accounts
    except Exception as e:
        print(f"[-] Error loading accounts: {e}")
        return []

# ============================================================
# PLAYER INFO
# ============================================================
def decode_protobuf(binary):
    try:
        items = like_count_pb2.Info()
        items.ParseFromString(binary)
        return items
    except Exception as e:
        print(f"[!] decode_protobuf failed: {e}")
        return None

def get_player_info(encrypted_uid, server_url, token, release_version):
    url = f"{server_url.rstrip('/')}/GetPlayerPersonalShow"
    edata = bytes.fromhex(encrypted_uid)
    headers = {
        'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
        'Authorization': f"Bearer {token}",
        'Content-Type': "application/x-www-form-urlencoded",
        'X-GA': "v1 1",
        'ReleaseVersion': release_version,
    }
    try:
        response = requests.post(url, data=edata, headers=headers, verify=False, timeout=10)
        print(f"[INFO] HTTP {response.status_code} | {len(response.content)}B | {url} | Rel={release_version}")
        if response.status_code != 200:
            print(f"[INFO] body: {response.text[:200]}")
            return None
        return decode_protobuf(response.content)
    except Exception as e:
        print(f"[-] get_player_info exc: {e}")
        return None

# ============================================================
# LIKE SENDING
# ============================================================
async def send_like(encrypted_uid, token, url, release_version, account_uid="?"):
    try:
        edata = bytes.fromhex(encrypted_uid)
        headers = {
            'User-Agent': "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            'Authorization': f"Bearer {token}",
            'Content-Type': "application/x-www-form-urlencoded",
            'X-GA': "v1 1",
            'X-Unova': "1",
            'ReleaseVersion': release_version,
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(url, data=edata, headers=headers, timeout=5, ssl=False) as response:
                if response.status != 200:
                    body = await response.text()
                    print(f"[LIKE-FAIL] acc={account_uid} HTTP {response.status} | {body[:100]!r}")
                return response.status
    except Exception as e:
        print(f"[LIKE-ERR] acc={account_uid}: {e}")
        return 500

async def process_account(target_uid, encrypted_uid, account, like_url, semaphore, server_name, release_version):
    async with semaphore:
        now = time.time()
        if account['uid'] in failed_accounts and (now - failed_accounts[account['uid']] < FAILED_TTL):
            return 499, account['uid']

        token_info = None
        if account.get('token'):
            token_info = {
                "token": account['token'],
                "lock_region": server_name,
                "version": f"{APP_VERSION} ({OB_VERSION})",
                "server_url": None,
                "real_uid": None,
            }
        else:
            token_info = await get_valid_token_info(account['uid'], account['password'], server_name)

        if not token_info:
            failed_accounts[account['uid']] = time.time()
            return 500, account['uid']

        # Region check — soft (JWT me region na ho to requested maan lo)
        if not region_matches(token_info.get('lock_region'), server_name):
            return 498, account['uid']

        status = await send_like(
            encrypted_uid, token_info["token"], like_url, release_version,
            account_uid=account['uid']
        )
        if status == 200:
            liked_cache[target_uid].add(account['uid'])
        return status, account['uid']

async def send_all_likes(target_uid, server_name, like_url, release_version, total_timeout=LIKE_TOTAL_TIMEOUT):
    protobuf_message = create_protobuf_message(target_uid, server_name)
    encrypted_uid = encrypt_message(protobuf_message)
    accounts = load_accounts(server_name)
    if not accounts:
        return {'success': 0, 'failed': 0, 'skipped': 0, 'total': 0, 'already_liked': 0}

    already_liked = liked_cache.get(target_uid, set())
    now = time.time()
    fresh = [
        acc for acc in accounts
        if acc['uid'] not in already_liked
        and (acc['uid'] not in failed_accounts or now - failed_accounts[acc['uid']] >= FAILED_TTL)
    ]
    print(f"[+] Total: {len(accounts)} | Fresh: {len(fresh)} | Already: {len(already_liked)}")

    if not fresh:
        return {
            'success': 0, 'failed': 0, 'skipped': 0,
            'total': len(accounts), 'already_liked': len(already_liked),
            'fresh_used': 0
        }

    cached_first = [a for a in fresh if a['uid'] in token_cache]
    rest = [a for a in fresh if a['uid'] not in token_cache]
    random.shuffle(rest)
    fresh = cached_first + rest

    semaphore = asyncio.Semaphore(25)
    tasks = [
        asyncio.create_task(process_account(target_uid, encrypted_uid, acc, like_url, semaphore, server_name, release_version))
        for acc in fresh[:2000]
    ]

    results = []
    deadline = time.time() + total_timeout
    try:
        while tasks:
            remaining = deadline - time.time()
            if remaining <= 0:
                print(f"[!] Total timeout {total_timeout}s — cancelling {len(tasks)} pending")
                break
            done, pending = await asyncio.wait(tasks, timeout=remaining, return_when=asyncio.FIRST_COMPLETED)
            tasks = list(pending)
            for t in done:
                if not t.cancelled():
                    try:
                        r = t.result()
                        if isinstance(r, tuple):
                            results.append(r)
                    except Exception:
                        pass
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()

    successful = 0
    failed = 0
    skipped = 0
    region_mismatch = 0
    status_counts = defaultdict(int)
    for status, _ in results:
        status_counts[status] += 1
        if status == 200:
            successful += 1
        elif status == 499:
            skipped += 1
        elif status == 498:
            region_mismatch += 1
        else:
            failed += 1

    print(f"[+] Likes: {successful} ok | {failed} fail | {skipped} skip | {region_mismatch} region-mismatch | statuses: {dict(status_counts)}")
    return {
        'success': successful,
        'failed': failed,
        'skipped': skipped,
        'region_mismatch': region_mismatch,
        'status_counts': dict(status_counts),
        'total': len(accounts),
        'already_liked': len(already_liked),
        'fresh_used': len(results)
    }

# ============================================================
# ROUTES — LIKE
# ============================================================
@app.route('/like', methods=['GET'])
def handle_requests():
    uid = request.args.get("uid")
    server_name = request.args.get("server_name", "").upper()
    if not uid or not server_name:
        return jsonify({"error": "UID and server_name required"}), 400
    valid_servers = ["IND", "BR", "US", "SAC", "NA", "BD", "RU", "ID", "ME", "PK"]
    if server_name not in valid_servers:
        return jsonify({"error": f"Invalid server. Use: {valid_servers}"}), 400
    accounts = load_accounts(server_name)
    if not accounts:
        return jsonify({"error": f"No accounts for {server_name}"}), 500
    encrypted_uid = enc(uid)

    result = asyncio.run(acquire_working_token(accounts, server_name))
    if not result:
        return jsonify({
            "error": "No working account found for this region",
            "failed_cached": len(failed_accounts),
            "hint": "Check account file — mixed regions ho sakte hain",
            "status": 0
        }), 200

    acc, token_info = result
    print(f"[+] Working token: acc={acc['uid']} | lock={token_info.get('lock_region')} | ver={token_info.get('version')}")

    server_url = resolve_server_url(token_info, server_name)
    release_version = _extract_release_version(token_info)
    print(f"[+] server_url={server_url} | RelVer={release_version}")

    before = get_player_info(encrypted_uid, server_url, token_info["token"], release_version)
    if before is None:
        return jsonify({"error": "Invalid UID or server", "status": 0}), 200

    try:
        before_data = json.loads(MessageToJson(before))
        before_like = int(before_data['AccountInfo'].get('Likes', 0))
    except Exception as e:
        print(f"[-] before parse: {e}")
        return jsonify({"error": "Data parsing failed", "status": 0}), 200

    like_url = f"{server_url.rstrip('/')}/LikeProfile"
    asyncio.run(send_all_likes(uid, server_name, like_url, release_version))

    after = get_player_info(encrypted_uid, server_url, token_info["token"], release_version)
    if after is None:
        return jsonify({"error": "Could not verify likes after command", "status": 0}), 200

    try:
        after_data = json.loads(MessageToJson(after))
        after_like = int(after_data['AccountInfo'].get('Likes', 0))
        player_id = int(after_data['AccountInfo']['UID'])
        player_name = str(after_data['AccountInfo']['PlayerNickname'])
        like_given = after_like - before_like
        status = 1 if like_given != 0 else 2
        return jsonify({
            "LikesGivenByAPI": like_given,
            "LikesafterCommand": after_like,
            "LikesbeforeCommand": before_like,
            "PlayerNickname": player_name,
            "UID": player_id,
            "status": status,
        })
    except Exception as e:
        return jsonify({"error": str(e), "status": 0}), 500

# ============================================================
# GEN TOKENS — parallel + save (external API only)
# ============================================================
@app.route('/gen-tokens', methods=['GET'])
def gen_tokens():
    key = request.args.get("key")
    server_name = request.args.get("server", "IND").upper()
    parallel = int(request.args.get("parallel", 20))
    save = request.args.get("save", "0") == "1"
    force = request.args.get("force", "0") == "1"

    if key != "RISHANT":
        return jsonify({"error": "Invalid key"}), 403
    accounts = load_accounts(server_name)
    if not accounts:
        return jsonify({"error": "No accounts found"}), 404

    base_dir = os.path.dirname(os.path.abspath(__file__))
    json_filename = os.path.join(base_dir, f"accounts-{server_name}.json")

    existing = {}
    if not force and os.path.exists(json_filename):
        try:
            with open(json_filename, "r", encoding="utf-8") as f:
                for item in json.load(f):
                    if item.get("jwt_token"):
                        existing[str(item["uid"])] = item["jwt_token"]
        except Exception as e:
            print(f"[!] existing read: {e}")

    print(f"[*] gen-tokens: server={server_name} | accounts={len(accounts)} | parallel={parallel} | save={save} | force={force}")

    async def generate_all():
        sem = asyncio.Semaphore(parallel)
        progress = {"done": 0, "total": len(accounts), "start": time.time()}
        lock = asyncio.Lock()

        async def worker(acc):
            async with sem:
                if not force and acc['uid'] in existing:
                    async with lock:
                        progress["done"] += 1
                    return {
                        "uid": acc['uid'], "password": acc['password'],
                        "jwt_token": existing[acc['uid']],
                        "lock_region": None, "version": None,
                        "status": "already_have"
                    }

                info = await generate_jwt_token(acc['uid'], acc['password'], server_name)
                async with lock:
                    progress["done"] += 1
                    if progress["done"] % 25 == 0:
                        elapsed = round(time.time() - progress["start"], 1)
                        print(f"[PROGRESS] {progress['done']}/{progress['total']} | {elapsed}s")

                if info:
                    return {
                        "uid": acc['uid'], "password": acc['password'],
                        "jwt_token": info["token"],
                        "lock_region": info.get("lock_region"),
                        "version": info.get("version"),
                        "status": "ok"
                    }
                return {
                    "uid": acc['uid'], "password": acc['password'],
                    "jwt_token": None, "lock_region": None, "version": None,
                    "status": "failed"
                }

        return await asyncio.gather(*[worker(acc) for acc in accounts])

    started = time.time()
    result = asyncio.run(generate_all())
    elapsed = round(time.time() - started, 2)

    ok = [r for r in result if r['status'] == 'ok']
    already = [r for r in result if r['status'] == 'already_have']
    failed = [r for r in result if r['status'] == 'failed']

    saved = False
    saved_count = 0
    if save:
        out = [
            {"uid": r["uid"], "password": r["password"], "jwt_token": r["jwt_token"]}
            for r in result if r["jwt_token"]
        ]
        try:
            with open(json_filename, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=2)
            saved = True
            saved_count = len(out)
            print(f"[+] Saved {saved_count} to {json_filename}")
        except Exception as e:
            print(f"[-] Save failed: {e}")

    print(f"[*] Done: {len(ok)} new | {len(already)} already | {len(failed)} failed | {elapsed}s")
    return jsonify({
        "total": len(result),
        "success_new": len(ok),
        "already_had": len(already),
        "failed": len(failed),
        "time": f"{elapsed}s",
        "saved_to_file": saved,
        "saved_count": saved_count,
        "accounts": result
    })

# ============================================================
# MISC
# ============================================================
@app.route('/reset-cache', methods=['GET'])
def reset_cache():
    key = request.args.get("key")
    if key != "RISHANT":
        return jsonify({"error": "Invalid key"}), 403
    liked_cache.clear()
    token_cache.clear()
    failed_accounts.clear()
    return jsonify({"message": "All caches cleared"})

@app.route('/', methods=['GET'])
def root():
    return jsonify({
        "status": "online",
        "version": OB_VERSION,
        "app_version": APP_VERSION,
        "failed_cached": len(failed_accounts),
    })

if __name__ == '__main__':
    print(f"Server started — {OB_VERSION} | App {APP_VERSION}")
    print(f"JWT API: {JWT_API_URLS}")
    app.run(host='0.0.0.0', port=5001, debug=True, use_reloader=False)