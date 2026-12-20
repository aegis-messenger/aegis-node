"""Install a newer stable Aegis node release using the host's existing installer."""
import json
import re
import subprocess
from importlib.metadata import version
from urllib.request import Request, urlopen

API = "https://api.github.com/repos/aegis-messenger/aegis"


def read(path):
    with urlopen(Request(API + path, headers={"User-Agent": "Aegis-node-updater"}), timeout=30) as reply:
        body = reply.read(1024 * 1024 + 1)
    if len(body) > 1024 * 1024:
        raise ValueError("Oversized GitHub response")
    return json.loads(body)


def main():
    release = read("/releases/latest")
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return
    installed = version("aegis-testnet-node")
    if tuple(map(int, tag[1:].split("."))) <= tuple(map(int, installed.split("."))):
        print(f"Aegis node {installed} is current.")
        return
    commit = read("/commits/" + tag)["sha"]
    if not re.fullmatch("[0-9a-f]{40}", commit):
        raise ValueError("Invalid release commit")
    subprocess.run(["/bin/bash", "/opt/aegis-node/install.sh", "--ref", commit], check=True)


if __name__ == "__main__":
    main()
