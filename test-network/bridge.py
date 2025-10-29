#!/usr/bin/env python3
"""
bridge.py — Trích Merkle Root từ Fabric bằng peer CLI, demo tấn công băm (MD5 vs SHA3), 
và (tuỳ chọn) gửi Merkle Root đến public prototype (http://localhost:8000/add_block).

Cách chạy (trong cùng shell đã export biến Fabric: PATH, CORE_PEER_*, ORDERER_CA...):
  python3 bridge.py                 # mặc định simulate md5 attack (thực tế không tạo collision)
  python3 bridge.py --alg sha3      # thử SHA3 branch
  python3 bridge.py --send          # gửi merkle root tới public API
  python3 bridge.py --timeout 10    # timeout subprocess peer (giây)
"""

import subprocess
import hashlib
import json
import argparse
import os
import sys

try:
    import requests
except Exception:
    requests = None

PEER_CMD = ["peer", "chaincode", "query", "-C", "mychannel", "-n", "studentcc", "-c",
            '{"function":"GetMerkleRoot","Args":[]}']

def env_check():
    """Kiểm tra một số biến môi trường cơ bản để chạy peer CLI."""
    missing = []
    for key in ("CORE_PEER_MSPCONFIGPATH", "CORE_PEER_ADDRESS", "CORE_PEER_TLS_ROOTCERT_FILE"):
        if not os.environ.get(key):
            missing.append(key)
    if "peer" not in os.environ.get("PATH", ""):
        # Không ép buộc vì có thể peer nằm ở /home/user/fabric-samples/bin
        pass
    return missing

def run_peer_query(timeout=5):
    """Chạy peer chaincode query và trả về chuỗi payload (đã strip).
       Nếu lỗi (bao gồm chaincode trả lỗi) trả về tuple (None, error_string) hoặc (None, None).
    """
    try:
        out = subprocess.check_output(PEER_CMD, stderr=subprocess.STDOUT, timeout=timeout)
        s = out.decode().strip()
        # peer query thường trả payload thẳng (có thể có quotes), ví dụ: "abcdef..." hoặc abcdef...
        # Loại bỏ dấu ngoặc kép ở đầu/cuối nếu có
        if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
            s = s[1:-1]
        s = s.strip()
        # Nếu chaincode in ra message lỗi (status 500) thì thường bị raised CalledProcessError,
        # nhưng đôi khi peer trả payload dạng lỗi — check text for known message:
        if "merkle root not found" in s.lower():
            return None, "merkle root not found"
        return s, None
    except subprocess.CalledProcessError as e:
        stderr = e.output.decode() if e.output else ""
        # nếu chaincode trả lỗi 500, e.output chứa message
        if "merkle root not found" in stderr.lower():
            return None, "merkle root not found"
        return None, stderr.strip()
    except subprocess.TimeoutExpired:
        return None, "peer command timed out"

def simulate_attack(hash_value: str, alg: str):
    """Demo tấn công — lưu ý: thực tế MD5 collision không thể làm bằng code ngắn.
       Hàm chỉ minh họa khác biệt giữa MD5 (có collision) và SHA3 (khó).
    """
    if not hash_value:
        print("[simulate_attack] No hash provided.")
        return

    print(f"[simulate_attack] Using algorithm: {alg}")
    if alg.lower() == "md5":
        # Chỉ là demo: tạo một fake payload và show md5
        payload_fake = "FakePrefix" + "FakeData" + "FakeSuffix"
        fake_hash = hashlib.md5(payload_fake.encode()).hexdigest()
        print(f"[simulate_attack] Demo fake md5: {fake_hash}")
        if fake_hash == hash_value:
            print("[simulate_attack] Tấn công MD5 thành công: collision match!")
        else:
            print("[simulate_attack] Tấn công MD5 (demo) thất bại: không match (thường sẽ không match).")
            print("Note: Thực tế để tạo collision cần tools chuyên dụng (hashclash).")
    else:
        # SHA3 avalanche
        payload_fake = "SomeDifferentPayload"
        fake_hash = hashlib.sha3_256(payload_fake.encode()).hexdigest()
        print(f"[simulate_attack] Demo fake sha3-256: {fake_hash}")
        if fake_hash == hash_value:
            print("[simulate_attack] Điều này hiếm — match (ngẫu nhiên).")
        else:
            print("[simulate_attack] Tấn công SHA3 thất bại (rất khó tạo collision).")

def send_to_public(merkle_root: str, url="http://localhost:8000/add_block"):
    """Gửi merkle root đến public prototype. Bắt lỗi network."""
    if requests is None:
        print("[send_to_public] Thư viện requests chưa cài. Chạy: pip install requests")
        return False
    try:
        data = {"merkle_root": merkle_root}
        resp = requests.post(url, json=data, timeout=5)
        try:
            body = resp.json()
        except Exception:
            body = resp.text
        print(f"[send_to_public] HTTP {resp.status_code}, response: {body}")
        return resp.status_code == 200
    except requests.exceptions.ConnectionError:
        print("[send_to_public] Không kết nối được tới public API (connection error).")
        return False
    except requests.exceptions.Timeout:
        print("[send_to_public] Gửi tới public API timeout.")
        return False
    except Exception as e:
        print(f"[send_to_public] Lỗi khi gửi: {e}")
        return False

def main():
    parser = argparse.ArgumentParser(description="Bridge demo: lấy Merkle Root từ Fabric, simulate attack, gửi public.")
    parser.add_argument("--alg", choices=["md5", "sha3"], default="md5", help="Thuật toán tấn công demo")
    parser.add_argument("--send", action="store_true", help="Gửi merkle root tới public prototype")
    parser.add_argument("--timeout", type=int, default=5, help="Timeout cho peer CLI (giây)")
    parser.add_argument("--check-env", action="store_true", help="In cảnh báo nếu env Fabric thiếu")
    args = parser.parse_args()

    if args.check_env:
        missing = env_check()
        if missing:
            print("[env_check] Thiếu biến môi trường:", missing)
            print("Hãy chạy trong shell đã export CORE_PEER_*, PATH tới peer, ORDERER_CA, v.v.")
            # Không exit ngay, chỉ cảnh báo

    root, err = run_peer_query(timeout=args.timeout)
    if err:
        print("[get_merkle_root] Lỗi query:", err)
    if not root:
        print("[get_merkle_root] Chưa có Merkle Root - Add record trước!")
        return 1

    print("[get_merkle_root] Merkle Root từ Fabric:", root)
    simulate_attack(root, args.alg)

    if args.send:
        ok = send_to_public(root)
        print("[main] Gửi lên public:", "OK" if ok else "FAILED")

    return 0

if __name__ == "__main__":
    sys.exit(main())
