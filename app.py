from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import time
import re
import base64
from typing import Dict, Any, List, Tuple, Optional

from Crypto.Cipher import AES

app = Flask(__name__)
CORS(app)

CLIENT_ID = "100067"
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
USER_AGENT = "GarenaMSDK/4.0.19P10(I2404 ;Android 15;en;US;)"

GRANT_URLS = [
    "https://100067.connect.garena.com/oauth/guest/token/grant",
    "https://ffmconnect.live.gop.garenanow.com/api/v2/oauth/guest/token:grant",
]

MAJOR_LOGIN_URL = "https://loginbp.ppmainecoonghj.com/MajorLogin"

# OB55 returns 200 with plaintext JWT inside binary body; OB56 currently returns 500 on this endpoint
RELEASE_VERSIONS = ["OB55", "OB56", "OB54", "OB52"]
UNITY_VERSIONS = ["2018.4.11f1", "2022.3.47f1"]

MAIN_KEY = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
MAIN_IV = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")

JWT_RE = re.compile(rb"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})")


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_string(field_number: int, value: str) -> bytes:
    raw = value.encode("utf-8")
    return _varint((field_number << 3) | 2) + _varint(len(raw)) + raw


def encode_login_req(open_id: str, access_token: str) -> bytes:
    return (
        _pb_string(22, open_id)
        + _pb_string(23, "4")
        + _pb_string(29, access_token)
        + _pb_string(99, "4")
    )


def extract_jwt(raw: bytes) -> str:
    m = JWT_RE.search(raw)
    if m:
        return m.group(1).decode("ascii", "ignore")
    return ""


def decode_login_res(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "account_id": 0,
        "lock_region": "",
        "token": "",
        "ttl": 0,
        "server_url": "",
    }
    # Direct regex first (handles arbitrary prefix / obfuscation before protobuf payload)
    jwt = extract_jwt(data)
    if jwt:
        out["token"] = jwt

    # Try protobuf scan starting at any byte where field tags look valid
    i = 0
    n = len(data)
    while i < n:
        try:
            tag = data[i]
            field = tag >> 3
            wire = tag & 7
            if field == 0:
                i += 1
                continue
            idx = i + 1
            if wire == 0:
                val = 0
                shift = 0
                while idx < n:
                    b = data[idx]
                    idx += 1
                    val |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                if field == 1:
                    out["account_id"] = val
                elif field == 9:
                    out["ttl"] = val
                i = idx
            elif wire == 2:
                length = 0
                shift = 0
                ok = False
                while idx < n:
                    b = data[idx]
                    idx += 1
                    length |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        ok = True
                        break
                    shift += 7
                if not ok or length > n - idx:
                    i += 1
                    continue
                val = data[idx:idx + length]
                idx += length
                if field == 2:
                    out["lock_region"] = val.decode("utf-8", "ignore")
                elif field == 8:
                    cand = val.decode("utf-8", "ignore")
                    if cand.startswith("eyJ"):
                        out["token"] = cand
                    else:
                        sub = extract_jwt(val)
                        if sub:
                            out["token"] = sub
                elif field == 10:
                    out["server_url"] = val.decode("utf-8", "ignore")
                i = idx
            elif wire == 1:
                i += 9
            elif wire == 5:
                i += 5
            else:
                i += 1
        except Exception:
            i += 1

    return out


class Handler:

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=50, pool_maxsize=50, max_retries=0
        )
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def _grant(self, uid: str, password: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
        attempts: List[Dict[str, Any]] = []
        legacy_payload = {
            "uid": uid,
            "password": password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": CLIENT_SECRET,
            "client_id": CLIENT_ID,
        }
        for url in GRANT_URLS:
            try:
                if "api/v2" in url:
                    payload = {
                        "client_id": int(CLIENT_ID),
                        "client_secret": CLIENT_SECRET,
                        "client_type": 2,
                        "password": password,
                        "response_type": "token",
                        "uid": int(uid) if str(uid).isdigit() else uid,
                    }
                    r = self.session.post(
                        url, json=payload,
                        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
                        timeout=self.timeout,
                    )
                    body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                    data = body.get("data", body) if isinstance(body, dict) else {}
                else:
                    r = self.session.post(
                        url, data=legacy_payload,
                        headers={"User-Agent": USER_AGENT},
                        timeout=self.timeout,
                    )
                    data = r.json() if r.status_code == 200 else {}

                attempts.append({"url": url, "status": r.status_code})
                if isinstance(data, dict) and data.get("access_token") and data.get("open_id"):
                    return data, attempts
            except Exception as e:
                attempts.append({"url": url, "error": str(e)[:200]})
        return None, attempts

    def _major_login_once(
        self, encrypted: bytes, release_version: str, unity_version: str
    ) -> Tuple[str, Dict[str, Any]]:
        headers = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 15; I2404 Build/AP3A.240905.015.A2_V000L1)",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/octet-stream",
            "Expect": "100-continue",
            "Authorization": "Bearer",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": unity_version,
            "ReleaseVersion": release_version,
        }

        try:
            r = self.session.post(
                MAJOR_LOGIN_URL, data=encrypted, headers=headers, timeout=self.timeout
            )
            raw = r.content
            info: Dict[str, Any] = {
                "url": MAJOR_LOGIN_URL,
                "release_version": release_version,
                "unity_version": unity_version,
                "status": r.status_code,
                "content_len": len(raw),
                "preview": raw[:200].decode("utf-8", "ignore"),
            }
            if r.status_code != 200 or not raw:
                return "", info

            jwt = extract_jwt(raw)
            if jwt:
                parsed = decode_login_res(raw)
                info["decoded"] = parsed
                return jwt, info

            parsed = decode_login_res(raw)
            info["decoded"] = parsed
            return parsed.get("token", ""), info
        except Exception as e:
            return "", {
                "release_version": release_version,
                "unity_version": unity_version,
                "error": str(e)[:200],
            }

    def _major_login(self, access_token: str, open_id: str) -> Tuple[str, List[Dict[str, Any]]]:
        plain = encode_login_req(open_id, access_token)
        encrypted = AES.new(MAIN_KEY, AES.MODE_CBC, MAIN_IV).encrypt(_pkcs7_pad(plain))

        attempts: List[Dict[str, Any]] = []
        for release_version in RELEASE_VERSIONS:
            for unity_version in UNITY_VERSIONS:
                jwt, info = self._major_login_once(
                    encrypted, release_version, unity_version
                )
                attempts.append(info)
                if jwt:
                    return jwt, attempts
        return "", attempts

    def jwt_from_uid_password(self, uid: str, password: str) -> Dict[str, Any]:
        start = time.perf_counter()
        grant, grant_attempts = self._grant(uid, password)
        if not grant:
            return {
                "status": "error",
                "error": "grant failed — invalid uid/password",
                "grant_attempts": grant_attempts,
                "token": "",
                "jwt": "",
                "time": f"{time.perf_counter() - start:.2f}s",
                "developer": "@heyvelvet",
            }

        access_token = grant.get("access_token", "")
        open_id = grant.get("open_id", "")

        jwt, major_attempts = self._major_login(access_token, open_id)

        return {
            "access_token": access_token,
            "open_id": open_id,
            "token": jwt,
            "jwt": jwt,
            "status": "success" if jwt else "error",
            "error": "" if jwt else "MajorLogin failed — check major_attempts[]",
            "grant_attempts": grant_attempts,
            "major_attempts": major_attempts,
            "time": f"{time.perf_counter() - start:.2f}s",
            "developer": "@heyvelvet",
        }


handler = Handler(timeout=15)


@app.route("/token", methods=["GET"])
def token():
    uid = request.args.get("uid")
    password = request.args.get("password")
    if not uid or not password:
        return jsonify({"status": "error", "error": "uid and password required"}), 400
    return jsonify(handler.jwt_from_uid_password(uid, password))


@app.route("/", methods=["GET"])
def root():
    return jsonify({
        "status": "ok",
        "endpoint": "/token?uid=<UID>&password=<PASSWORD>",
        "flow": "grant -> OB55 MajorLogin -> regex JWT extract",
        "developer": "@heyvelvet",
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
