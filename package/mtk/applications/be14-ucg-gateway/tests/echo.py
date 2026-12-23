"""Only in VM ucg namespace. Local stand-in for a remote TCP/UDP service."""

import selectors
import socket

sel = selectors.DefaultSelector()
for kind, port in [(socket.SOCK_STREAM, 443), (socket.SOCK_DGRAM, 443), (socket.SOCK_STREAM, 8443)]:
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("151.101.194.132", port))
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
