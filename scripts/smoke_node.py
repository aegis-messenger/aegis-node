"""Start the packaged node with temporary data and check a mined block."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from wsproto import WSConnection, ConnectionType
from wsproto.events import AcceptConnection, Request, TextMessage
import sys
import tempfile
from urllib.request import urlopen


def main():
    executable = Path(sys.argv[1]).absolute()
    with tempfile.TemporaryDirectory() as data:
        with subprocess.Popen(
            [str(executable), "--data", data, "--port", "0", "--mine", "1"],
            stdout=subprocess.PIPE, text=True,
        ) as process:
            try:
                line = process.stdout.readline()
                match = re.search(r"'127\.0\.0\.1', (\d+)\)", line)
                if not match:
                    raise RuntimeError(f"Node failed to announce its address: {line!r}")
                with urlopen(f"http://127.0.0.1:{match[1]}/info", timeout=10) as response:
                    info = json.load(response)
                if info["network"] != "aegis-lab-1" or info["height"] != 1:
                    raise RuntimeError("Unexpected ledger from packaged node")
                ws = WSConnection(ConnectionType.CLIENT)
                with socket.create_connection(("127.0.0.1", int(match[1])), timeout=10) as stream:
                    stream.sendall(ws.send(Request(host="127.0.0.1", target="/ws")))
                    payload = ""
                    while True:
                        chunk = stream.recv(8192)
                        if not chunk:
                            raise RuntimeError("WebSocket closed before info reply")
                        ws.receive_data(chunk)
                        for event in ws.events():
                            if isinstance(event, AcceptConnection):
                                stream.sendall(ws.send(TextMessage(data='{"id":1,"path":"/info"}')))
                            if isinstance(event, TextMessage):
                                payload += event.data
                        if payload and event.message_finished:
                            break
                    if json.loads(payload) != {"id": 1, "status": 200, "data": info}:
                        raise RuntimeError("REST and WebSocket disagree")
                print("Verified mined block over REST and WebSocket")
            finally:
                # PyInstaller one-file builds supervise a separate application process.
                if os.name == "nt" and process.poll() is None:
                    subprocess.run(
                        ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                        check=True, stdout=subprocess.DEVNULL,
                    )
                elif process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main()
