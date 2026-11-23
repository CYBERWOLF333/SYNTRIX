#!/usr/bin/env python3
"""Local laboratory services for testing SYNTRIX against known ground truth.

Binds only to 127.0.0.1. Each service emits protocol-realistic responses so
the scanner and fingerprinting engines can be verified end to end.

Usage: python3 lab/lab_services.py [--base 20000]
Ports (relative to base): +21 FTP, +22 SSH, +25 SMTP, +80 HTTP, +79 Redis-like,
+33 MySQL-like handshake.
"""
import argparse
import socket
import struct
import threading


def serve(port, handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(128)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=safe, args=(handler, conn), daemon=True).start()


def safe(handler, conn):
    try:
        conn.settimeout(5)
        handler(conn)
    except OSError:
        pass  # resets/timeouts from scanners are expected
    finally:
        try:
            conn.close()
        except OSError:
            pass


def recv_some(conn, n=4096):
    try:
        return conn.recv(n)
    except OSError:
        return b""


def ssh(conn):
    conn.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n")
    recv_some(conn)


def ftp(conn):
    conn.sendall(b"220 (vsFTPd 3.0.3)\r\n")
    while True:
        line = recv_some(conn)
        if not line:
            return
        cmd = line.strip().upper()
        if cmd.startswith(b"AUTH TLS"):
            conn.sendall(b"530 Please login with USER and PASS.\r\n")
        elif cmd.startswith(b"QUIT"):
            conn.sendall(b"221 Goodbye.\r\n")
            return
        else:
            conn.sendall(b"530 Please login with USER and PASS.\r\n")


def smtp(conn):
    conn.sendall(b"220 mail.lab.test ESMTP Postfix (Ubuntu)\r\n")
    while True:
        line = recv_some(conn)
        if not line:
            return
        cmd = line.strip().upper()
        if cmd.startswith(b"EHLO"):
            conn.sendall(b"250-mail.lab.test\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n"
                         b"250-STARTTLS\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
        elif cmd.startswith(b"QUIT"):
            conn.sendall(b"221 2.0.0 Bye\r\n")
            return
        else:
            conn.sendall(b"502 5.5.2 Error: command not recognized\r\n")


def http(conn):
    req = recv_some(conn)
    if not req:
        return
    body = b"<html><head><title>Lab App</title></head><body>ok</body></html>"
    conn.sendall(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nX-Powered-By: PHP/7.4.3\r\n"
                 b"Content-Type: text/html\r\nContent-Length: " + str(len(body)).encode() +
                 b"\r\nConnection: close\r\n\r\n" + body)


def redis(conn):
    while True:
        data = recv_some(conn)
        if not data:
            return
        up = data.upper()
        if b"PING" in up:
            conn.sendall(b"+PONG\r\n")
        elif b"INFO" in up:
            info = b"# Server\r\nredis_version:6.0.9\r\nredis_mode:standalone\r\nos:Linux 5.4.0 x86_64\r\n"
            conn.sendall(b"$" + str(len(info)).encode() + b"\r\n" + info + b"\r\n")
        else:
            conn.sendall(b"-ERR unknown command\r\n")


def mysql(conn):
    version = b"5.7.33-0ubuntu0.18.04.1"
    payload = (b"\x0a" + version + b"\x00" + struct.pack("<I", 42) + b"abcdefgh\x00" +
               struct.pack("<H", 0xF7FF) + b"\x21" + struct.pack("<H", 2) + struct.pack("<H", 0x81FF) +
               b"\x15" + b"\x00" * 10 + b"ijklmnopqrst\x00" + b"mysql_native_password\x00")
    conn.sendall(struct.pack("<I", len(payload))[:3] + b"\x00" + payload)
    recv_some(conn)


def udp_responder(port):
    """Replies to every datagram (ground truth: open)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, peer = s.recvfrom(4096)
        s.sendto(b"LAB-UDP-REPLY " + data[:16], peer)


def udp_silent(port):
    """Bound but never replies (ground truth: open, observable only as open|filtered)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        s.recvfrom(4096)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", type=int, default=20000)
    a = ap.parse_args()
    services = {21: ftp, 22: ssh, 25: smtp, 80: http, 79: redis, 33: mysql}
    for off, h in services.items():
        threading.Thread(target=serve, args=(a.base + off, h), daemon=True).start()
    threading.Thread(target=udp_responder, args=(a.base + 53,), daemon=True).start()
    threading.Thread(target=udp_silent, args=(a.base + 61,), daemon=True).start()
    print("lab services on 127.0.0.1:", ", ".join(f"{a.base + o}={h.__name__}" for o, h in services.items()),
          f"| udp {a.base + 53}=responder {a.base + 61}=silent", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
