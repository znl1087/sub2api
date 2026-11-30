"""假上游：把收到的请求原样落盘，并回一个最小的合法 Anthropic 响应。

用于真机 Claude Code 的逐字节抓取（`tools/` 之外的临时脚本，跑完即可丢）。
"""

import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT = sys.argv[1] if len(sys.argv) > 1 else "captures"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8791

os.makedirs(OUT, exist_ok=True)
counter = {"n": 0}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _record(self, body):
        counter["n"] += 1
        seq = counter["n"]
        with open(os.path.join(OUT, f"{seq:03d}.head"), "wb") as fh:
            fh.write(self.raw_requestline)
            for key, value in self.headers.items():
                fh.write(f"{key}: {value}\r\n".encode())
            fh.write(b"\r\n")
        with open(os.path.join(OUT, f"{seq:03d}.body"), "wb") as fh:
            fh.write(body)

    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)
        if "count_tokens" in self.path:
            payload = json.dumps({"input_tokens": 12}).encode()
        elif "models" in self.path:
            payload = json.dumps({"data": [], "has_more": False}).encode()
        else:
            stream = b""
            try:
                stream = json.loads(body or b"{}").get("stream", False)
            except Exception:
                pass
            if stream:
                payload = (
                    b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"stop_reason":null,"usage":{"input_tokens":10,"output_tokens":1}}}\n\n'
                    b'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
                    b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"OK"}}\n\n'
                    b'event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n'
                    b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}\n\n'
                    b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
                )
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            payload = json.dumps({
                "id": "msg_1", "type": "message", "role": "assistant",
                "model": "claude-opus-5-5",
                "content": [{"type": "text", "text": "OK"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 10, "output_tokens": 1},
            }).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._record(b"")
        payload = json.dumps({"data": [], "has_more": False}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        sys.stderr.write("[fake] " + (fmt % args) + "\n")
        sys.stderr.flush()


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
