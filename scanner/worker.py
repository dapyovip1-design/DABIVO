#!/usr/bin/env python3
"""DABIVO APK-only scanner. Secrets are read only from the worker environment."""
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = os.environ["SUPABASE_URL"].rstrip("/")
KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
VT_KEY = os.environ["VIRUSTOTAL_API_KEY"]
MAX_WAIT = int(os.getenv("VT_MAX_WAIT_SECONDS", "240"))

def request(url, method="GET", data=None, headers=None, timeout=60):
    h = {"apikey": KEY, "Authorization": f"Bearer {KEY}"}
    if headers:
        h.update(headers)
    body = data
    if isinstance(data, (dict, list)):
        body = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
        return json.loads(raw) if raw else None

def vt_request(url, method="GET", data=None, headers=None, timeout=60):
    h = {"x-apikey": VT_KEY}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
        return json.loads(raw) if raw else None

def patch_job(job_id, values):
    request(f"{BASE}/rest/v1/scan_jobs?id=eq.{urllib.parse.quote(str(job_id))}",
            "PATCH", values, {"Prefer": "return=minimal"})

def patch_version(version_id, values):
    request(f"{BASE}/rest/v1/app_versions?id=eq.{urllib.parse.quote(str(version_id))}",
            "PATCH", values, {"Prefer": "return=minimal"})

def google_access_token():
    client_id = os.environ.get("GOOGLE_CLIENT_ID")
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET")
    if not client_id or not client_secret:
        raise RuntimeError("Missing GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET GitHub Actions secrets")
    rows = request(f"{BASE}/rest/v1/google_drive_tokens?id=eq.1&select=refresh_token")
    if not rows or not rows[0].get("refresh_token"):
        raise RuntimeError("Google Drive refresh token was not found in google_drive_tokens (id=1)")
    form = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": rows[0]["refresh_token"],
        "grant_type": "refresh_token",
    }).encode()
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            token_data = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:1500]
        raise RuntimeError(f"Google OAuth refresh failed ({exc.code}): {detail}") from exc
    access_token = token_data.get("access_token")
    if not access_token:
        raise RuntimeError("Google OAuth did not return an access_token")
    return access_token

def download_package(path, dest):
    if path.startswith("gdrive:"):
        file_id = path[len("gdrive:"):].strip()
        if not file_id:
            raise RuntimeError("Google Drive file ID is empty")
        token = google_access_token()
        url = "https://www.googleapis.com/drive/v3/files/" + urllib.parse.quote(file_id, safe="") + "?alt=media&supportsAllDrives=true"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=240) as response, open(dest, "wb") as f:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:2000]
            raise RuntimeError(f"Google Drive download failed ({exc.code}): {detail}") from exc
        if not os.path.exists(dest) or os.path.getsize(dest) == 0:
            raise RuntimeError("Google Drive returned an empty package")
        return

    # Legacy Supabase Storage paths remain supported.
    encoded = urllib.parse.quote(path, safe="/")
    url = f"{BASE}/storage/v1/object/authenticated/app-packages/{encoded}"
    req = urllib.request.Request(url, headers={"apikey": KEY, "Authorization": f"Bearer {KEY}"})
    with urllib.request.urlopen(req, timeout=240) as r, open(dest, "wb") as f:
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            f.write(chunk)

def verify_signature(path):
    if os.path.splitext(path)[1].lower() != ".apk":
        return False, {"error": "Only APK files are supported"}
    tool = os.getenv("APKSIGNER", "apksigner")
    p = subprocess.run([tool, "verify", "--verbose", path], text=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
    return p.returncode == 0, {"tool_output": p.stdout[-12000:], "exit_code": p.returncode}

def vt_scan(path, sha256):
    # Submit file; VirusTotal's public API may rate-limit or reject oversized uploads.
    size = os.path.getsize(path)
    if size > 32 * 1024 * 1024:
        upload = vt_request("https://www.virustotal.com/api/v3/files/upload_url")
        upload_url = upload["data"]
        with open(path, "rb") as f:
            boundary = "----DABIVOFormBoundary7MA4YWxkTrZu0gW"
            filename = os.path.basename(path)
            prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
            suffix = f"\r\n--{boundary}--\r\n".encode()
            payload = prefix + f.read() + suffix
        req = urllib.request.Request(upload_url, data=payload, headers={
            "x-apikey": VT_KEY, "Content-Type": f"multipart/form-data; boundary={boundary}"
        }, method="POST")
        with urllib.request.urlopen(req, timeout=240) as r:
            result = json.loads(r.read())
    else:
        boundary = "----DABIVOFormBoundary7MA4YWxkTrZu0gW"
        filename = os.path.basename(path)
        with open(path, "rb") as f:
            payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n".encode()
                       + f.read() + f"\r\n--{boundary}--\r\n".encode())
        result = vt_request("https://www.virustotal.com/api/v3/files", "POST", payload,
                            {"Content-Type": f"multipart/form-data; boundary={boundary}"}, timeout=240)
    analysis_id = result.get("data", {}).get("id")
    if not analysis_id:
        raise RuntimeError("VirusTotal did not return an analysis ID")
    deadline = time.time() + MAX_WAIT
    while time.time() < deadline:
        time.sleep(20)
        analysis = vt_request("https://www.virustotal.com/api/v3/analyses/" + urllib.parse.quote(analysis_id, safe=""))
        attrs = analysis.get("data", {}).get("attributes", {})
        if attrs.get("status") == "completed":
            stats = attrs.get("stats", {})
            return {"analysis_id": analysis_id, "stats": stats, "sha256": sha256}
    raise RuntimeError("VirusTotal analysis is still pending; retry the job later")

def main():
    jobs = request(f"{BASE}/rest/v1/scan_jobs?select=*&status=eq.queued&order=created_at.asc&limit=1") or []
    if not jobs:
        print("No queued DABIVO scan jobs.")
        return
    job = jobs[0]
    jid, vid, path = job["id"], job["version_id"], job["package_path"]
    # Claim only if it is still queued, preventing two scheduled workers from processing it.
    claimed = request(f"{BASE}/rest/v1/scan_jobs?id=eq.{urllib.parse.quote(str(jid))}&status=eq.queued",
                      "PATCH", {"status": "processing", "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                "attempts": int(job.get("attempts") or 0) + 1},
                      {"Prefer": "return=representation"})
    if not claimed:
        print("Job was claimed by another worker.")
        return
    temp = "/tmp/dabivo-package.apk"
    try:
        download_package(path, temp)
        digest = hashlib.sha256()
        with open(temp, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                digest.update(chunk)
        sha = digest.hexdigest()
        valid, sig_report = verify_signature(temp)
        vt_report = vt_scan(temp, sha)
        stats = vt_report.get("stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        scan_status = "infected" if malicious else ("suspicious" if suspicious else "clean")
        signature_status = "valid" if valid else "invalid"
        report = {"sha256": sha, "virus_total": vt_report, "signature": sig_report}
        patch_version(vid, {"sha256": sha, "scan_status": scan_status,
                            "signature_status": signature_status, "scan_report": report,
                            "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "scan_error": None})
        patch_job(jid, {"status": "completed", "sha256": sha, "malware_result": vt_report,
                        "signature_result": sig_report,
                        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        print(f"Scanned {vid}: malware={scan_status}, signature={signature_status}")
    except Exception as exc:
        message = str(exc)[:3000]
        try:
            patch_version(vid, {"scan_status": "error", "scan_error": message})
            patch_job(jid, {"status": "failed", "error_message": message,
                            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
        except Exception as save_exc:
            print("Could not persist failure state:", save_exc, file=sys.stderr)
        raise
    finally:
        if os.path.exists(temp):
            os.remove(temp)

if __name__ == "__main__":
    main()
