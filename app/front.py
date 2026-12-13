#!/usr/bin/env python3
"""front.py -- single public port -> two loopback VLESS+WS listeners.

Render exposes exactly one HTTPS port ($PORT). The gateway needs two
entrances (auto pool / pinned) distinguished by WS path, so this tiny
stdlib splicer reads the HTTP request head, routes by path to the
matching loopback Mihomo listener, then forwards raw bytes both ways
(the WebSocket upgrade is just HTTP headers followed by frames).
GET / and /healthz answer 200 locally so Render's port scan and any
uptime ping wake/keep the service without touching Mihomo.

No TLS here: Render terminates TLS at its edge and forwards plain
HTTP/WS to $PORT, which is exactly what the Mihomo ws-path listeners
expect. Client side is VLESS+WS+TLS to the Render domain on 443.
"""
import os
import select
import socket
import threading

PORT = int(os.environ.get("PORT", "10000"))
AUTO_PORT = int(os.environ.get("AUTO_PORT", "18081"))
PIN_PORT = int(os.environ.get("PIN_PORT", "18082"))
WS_PATH_AUTO = os.environ.get("WS_PATH_AUTO", "/auto")
WS_PATH_PIN = os.environ.get("WS_PATH_PIN", "/pinned")
ROUTES = {WS_PATH_AUTO: AUTO_PORT, WS_PATH_PIN: PIN_PORT}


def splice(a, b):
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 300)
            if not r:
                break
            for src in r:
                data = src.recv(65536)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def handle(client):
    try:
        client.settimeout(30)
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                client.close()
                return
            head += chunk
        first = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split(" ")
        path = parts[1].split("?", 1)[0] if len(parts) >= 2 else "/"
        uuid_auto = os.environ.get("VLESS_UUID_AUTO", "")
        uuid_pin = os.environ.get("VLESS_UUID_PIN", "")
        if uuid_auto and path == "/sub/" + uuid_auto:
            host = "jp-gateway.onrender.com"
            for line in head.split(b"\r\n")[1:]:
                if line.lower().startswith(b"host:"):
                    host = line.split(b":", 1)[1].strip().decode("latin1")
                    break
            body = (
                "[Proxy]\n"
                'JP家宽自动池 = VLESS,%s,443,"%s",transport=ws,path=%s,'
                "host=%s,over-tls=true,sni=%s,skip-cert-verify=false,"
                "udp=true\n"
                'JP家宽钉死 = VLESS,%s,443,"%s",transport=ws,path=%s,'
                "host=%s,over-tls=true,sni=%s,skip-cert-verify=false,"
                "udp=true\n"
                % (host, uuid_auto, WS_PATH_AUTO, host, host,
                   host, uuid_pin, WS_PATH_PIN, host, host)
            ).encode("utf-8")
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; "
                           b"charset=utf-8\r\nContent-Length: %d\r\n"
                           b"Connection: close\r\n\r\n" % len(body) + body)
            client.close()
            return
        if path in ("/", "/healthz"):
            body = b"jp-gateway ok\n"
            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain"
                           b"\r\nContent-Length: %d\r\nConnection: close"
                           b"\r\n\r\n" % len(body) + body)
            client.close()
            return
        backend_port = ROUTES.get(path)
        if backend_port is None:
            client.sendall(b"HTTP/1.1 404 Not Found\r\n"
                           b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            client.close()
            return
        backend = socket.create_connection(("127.0.0.1", backend_port),
                                           timeout=10)
        backend.sendall(head)
        client.settimeout(None)
        backend.settimeout(None)
        splice(client, backend)
    except OSError:
        try:
            client.close()
        except OSError:
            pass


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(128)
    print("front listening on :%d routes=%s" % (PORT, ROUTES), flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,),
                         daemon=True).start()


if __name__ == "__main__":
    main()
