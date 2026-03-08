import argparse
import socket

BUFFER_SIZE = 4096

def run_server(host, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(5)
        print(f"Server listening on {host}:{port}")

        while True:
            client, addr = server.accept()
            print(f"Connection from {addr}")
            with client:
                while True:
                    data = client.recv(BUFFER_SIZE)
                    if not data:
                        break
                    client.sendall(data)


def prompt_value(label, default):
    value = input(f"{label} [{default}]: ").strip()
    return value or default

def prompt_optional(label):
    return input(f"{label}: ").strip()

def run_client(host, port, message):
    host = prompt_value("Server IP/host", host)
    port = int(prompt_value("Server port", str(port)))

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect((host, port))

        while True:
            prompt = f"Message or command (default {message}, type quit to exit)"
            user_message = prompt_optional(prompt)
            if user_message.lower() in {"quit", "exit"}:
                break
            if not user_message:
                user_message = message

            client.sendall(user_message.encode("utf-8", errors="replace"))
            response = client.recv(BUFFER_SIZE)
            print(response.decode("utf-8", errors="replace"))


def parse_args():
    parser = argparse.ArgumentParser(description="Simple TCP echo client/server")
    subparsers = parser.add_subparsers(dest="mode", required=True)

    server_parser = subparsers.add_parser("server", help="Run as echo server")
    server_parser.add_argument("--host", default="0.0.0.0")
    server_parser.add_argument("--port", type=int, default=9000)

    client_parser = subparsers.add_parser("client", help="Run as client")
    client_parser.add_argument("--host", default="127.0.0.1")
    client_parser.add_argument("--port", type=int, default=9000)
    client_parser.add_argument("--message", default="hello")

    return parser.parse_args()


def main():
    args = parse_args()
    if args.mode == "server":
        run_server(args.host, args.port)
    else:
        run_client(args.host, args.port, args.message)


if __name__ == "__main__":
    main()
