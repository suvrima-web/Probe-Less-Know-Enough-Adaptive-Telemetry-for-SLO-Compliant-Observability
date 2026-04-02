import socket

HOST = "0.0.0.0"
PORT = 9000
BUF_SIZE = 4096

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
server.bind((HOST, PORT))
server.listen(1)

print("Echo server listening on port 9000")

conn, addr = server.accept()
print("Connection from", addr)

while True:
    data = conn.recv(BUF_SIZE)
    if not data:
        break
    conn.sendall(data)

conn.close()
