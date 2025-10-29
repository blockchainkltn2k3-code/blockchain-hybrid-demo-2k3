#!/usr/bin/env python3
# public_chain.py - simple Flask receiver for merkle root anchoring demo
from flask import Flask, request, jsonify
import datetime, json, os

app = Flask(__name__)
DB = "public_blocks.json"
if not os.path.exists(DB):
    with open(DB, "w") as f:
        json.dump([], f)

@app.route("/add_block", methods=["POST"])
def add_block():
    j = request.get_json() or {}
    merkle = j.get("merkle_root")
    if not merkle:
        return jsonify({"error":"missing merkle_root"}), 400
    with open(DB, "r+") as f:
        blocks = json.load(f)
        block = {
            "index": len(blocks)+1,
            "merkle_root": merkle,
            "timestamp": datetime.datetime.utcnow().isoformat()+"Z"
        }
        blocks.append(block)
        f.seek(0)
        json.dump(blocks, f, indent=2)
        f.truncate()
    print("Received block:", block)
    return jsonify({"status":"ok", "block_index": block["index"]}), 200

@app.route("/blocks", methods=["GET"])
def get_blocks():
    with open(DB, "r") as f:
        return jsonify(json.load(f))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)

