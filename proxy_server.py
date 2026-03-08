from http import server
import socket
import threading
import time
import select
import os

LOG_FILE = "proxy_traffic.log"

def log(message):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}\n"
    print(line.strip())
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line)

def handle_client(client_sock, client_addr):
    try:
        request = client_sock.recv(8192)
        if not request:
            return

        first_line = request.split(b'\n')[0].decode('utf-8', errors='ignore').strip()
        log(f"From {client_addr[0]}:{client_addr[1]} → {first_line}")

        method, url, _ = first_line.split()
        url = url.strip()

        if method == 'CONNECT':
            # HTTPS tunnel
            host_port = url
            if ':' not in host_port:
                host_port += ':443'
            host, port_str = host_port.rsplit(':', 1)
            port = int(port_str)

            try:
                remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                remote_sock.connect((host, port))
                client_sock.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            except Exception as e:
                client_sock.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                return

            # Tunnel: bidirectional copy
            def forward(src, dst):
                while True:
                    r, _, _ = select.select([src], [], [], 10)
                    if not r:
                        break
                    data = src.recv(8192)
                    if not data:
                        break
                    dst.sendall(data)

            t1 = threading.Thread(target=forward, args=(client_sock, remote_sock))
            t2 = threading.Thread(target=forward, args=(remote_sock, client_sock))
            t1.start(); t2.start()
            t1.join(); t2.join()

        else:
            # Plain HTTP
            host_start = url.find('://') + 3 if '://' in url else 0
            host_end = url.find('/', host_start)
            if host_end == -1: host_end = len(url)
            host_port = url[host_start:host_end]
            if ':' not in host_port:
                host_port += ':80'
            host, port_str = host_port.rsplit(':', 1)
            port = int(port_str)

            path = url[host_end:] or '/'

            log(f"HTTP request to {host}:{port} path {path}")

            try:
                remote_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                remote_sock.connect((host, port))
                remote_sock.sendall(request)
                while True:
                    data = remote_sock.recv(8192)
                    if not data: break
                    client_sock.sendall(data)
            except Exception as e:
                log(f"HTTP error {host}:{port} → {e}")
            finally:
                remote_sock.close()

    except Exception as e:
        log(f"Client error {client_addr} → {e}")
    finally:
        client_sock.close()

def start_proxy_w_log(host='0.0.0.0', port=8888, clear=False):
    if os.path.exists(LOG_FILE):
        if clear:
            os.remove(LOG_FILE)  # optional: clear old log
    else:
        open(LOG_FILE, 'w').close()  # create log file if not exists

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(20)
    log(f"Proxy listening on {host}:{port} (accessible from LAN)")

    while True:
        try:
            client_sock, addr = server.accept()
            log(f"New connection from {addr}")
            threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True).start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            log(f"Server error: {e}")

def start_proxy(host='0.0.0.0', port=8888):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(20)
    log(f"Proxy listening on {host}:{port} (accessible from LAN)")

    while True:
        try:
            client_sock, addr = server.accept()
            log(f"New connection from {addr}")
            threading.Thread(target=handle_client, args=(client_sock, addr), daemon=True).start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            log(f"Server error: {e}")



if __name__ == "__main__":
    choice = input('Do you want logging? (y/n): ').strip().lower()
    clear_log = choice == 'y'
    port = input('Enter proxy port (default 8888): ').strip()
    if port.isdigit():
        port = int(port)
    else:
        port = 8888

    if choice == 'y':
        start_proxy_w_log(port=port, clear=clear_log)   # change port if needed
    else:
        start_proxy(port=port)
 
