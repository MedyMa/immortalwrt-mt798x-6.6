"""Only in VM ucg namespace. Local stand-in for a remote TCP/UDP service."""

import sys
import selectors
import socket

sel = selectors.DefaultSelector()
for family, host in [
    (socket.AF_INET, "151.101.194.132"),
    (socket.AF_INET6, "2606:4700:4700::1111"),
]:
    if (family == socket.AF_INET6) != ("ipv6" in sys.argv):
        continue
    for kind, port in [
        (socket.SOCK_STREAM, 443),
        (socket.SOCK_DGRAM, 443),
        (socket.SOCK_STREAM, 8443),
    ]:
        s = socket.socket(family, kind)
        s.bind((host, port))
        if kind == socket.SOCK_STREAM:
            s.listen(8)
        sel.register(s, selectors.EVENT_READ)
while True:
    for key, _ in sel.select():
        sock = key.fileobj
        if sock.type == socket.SOCK_STREAM:
            c, addr = sock.accept()
            with c:
                c.sendall(addr[0].encode() + b":" + c.recv(200))
        else:
            data, addr = sock.recvfrom(200)
            sock.sendto(addr[0].encode() + b":" + data, addr)
