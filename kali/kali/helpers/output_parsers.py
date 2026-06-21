"""Tool-specific stdout parsers -> structured outputs."""

import re

_NMAP_PORT_RE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)", re.MULTILINE)
_HYDRA_RE = re.compile(r"login:\s*(\S+)\s+password:\s*(\S+)")
_RESPONDER_HASH_RE = re.compile(r"Hash\s*:\s*(\S+)")


def parse_nmap(stdout: str) -> dict:
    ports = [f"{m.group(1)}/{m.group(2)}" for m in _NMAP_PORT_RE.finditer(stdout)]
    return {"open_ports": ports, "text": stdout}


def parse_hydra(stdout: str) -> dict:
    creds = [
        {"login": m.group(1), "password": m.group(2)}
        for m in _HYDRA_RE.finditer(stdout)
    ]
    return {"credentials": creds}


def parse_responder(stdout: str) -> dict:
    hashes = [m.group(1) for m in _RESPONDER_HASH_RE.finditer(stdout)]
    return {"captured_hashes": hashes, "text": stdout}


def parse_impacket(stdout: str) -> dict:
    return {"text": stdout}


def parse_generic(stdout: str) -> dict:
    return {"text": stdout}


_DISPATCH = {
    "nmap": parse_nmap,
    "hydra": parse_hydra,
    "responder": parse_responder,
    "impacket": parse_impacket,
    "generic": parse_generic,
}


def parse(stdout: str, contract: str) -> dict:
    parser = _DISPATCH.get(contract, parse_generic)
    return {"outputs": parser(stdout)}
