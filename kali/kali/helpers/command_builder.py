"""Pure command builders: contract content -> argv. Never executes anything."""

import re
import shlex

from kali.library.library_loader import get_entry

SENSITIVE_KEYS = {"password", "hash", "key_file", "username", "domain"}
_CREDENTIAL_FLAGS = {"-p", "-H", "--password", "-P"}
_PLACEHOLDER_RE = re.compile(r"#\{([a-z_]+)\}")

_NMAP_PROFILES = {
    "quick": ["-T4", "-F"],
    "full": ["-T4", "-p-"],
    "vuln": ["-T4", "-sV", "--script", "vuln"],
}


def substitute_placeholders(template: str, values: dict[str, str]) -> str:
    result = template
    for key, val in values.items():
        result = result.replace("#{" + key + "}", str(val))
    leftover = _PLACEHOLDER_RE.findall(result)
    if leftover:
        raise ValueError(f"Unresolved placeholders: {sorted(set(leftover))}")
    return result


def redact_content(content: dict) -> dict:
    return {k: "***" if k in SENSITIVE_KEYS else v for k, v in content.items()}


def redact_cmd(cmd: list[str]) -> list[str]:
    redacted: list[str] = []
    skip = False
    for arg in cmd:
        if skip:
            redacted.append("***")
            skip = False
        elif arg in _CREDENTIAL_FLAGS:
            redacted.append(arg)
            skip = True
        else:
            redacted.append(arg)
    return redacted


def build_nmap(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for nmap")
    profile = content.get("scan_profile", "quick")
    cmd = ["nmap"] + _NMAP_PROFILES.get(profile, _NMAP_PROFILES["quick"])
    ports = content.get("ports")
    if ports:
        cmd.extend(["-p", str(ports)])
    extra = content.get("extra_args")
    if extra:
        cmd.extend(shlex.split(str(extra)))
    cmd.extend(targets)
    return cmd


def build_hydra(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for hydra")
    service = content.get("service")
    if not service:
        raise ValueError("hydra requires a 'service'")
    cmd = ["hydra"]
    username = content.get("username")
    if username:
        cmd.extend(["-l", username])
    if content.get("password"):
        cmd.extend(["-p", content["password"]])
    elif content.get("wordlist"):
        cmd.extend(["-P", content["wordlist"]])
    extra = content.get("extra_args")
    if extra:
        cmd.extend(shlex.split(str(extra)))
    cmd.append(f"{service}://{targets[0]}")
    return cmd


def build_impacket(target: str, content: dict) -> list[str]:
    action = content.get("action")
    if action not in {"psexec", "wmiexec", "secretsdump", "GetUserSPNs"}:
        raise ValueError(f"Unsupported impacket action: {action}")
    domain = content.get("domain", "")
    username = content.get("username", "")
    secret = content.get("password") or ""
    cred = f"{username}:{secret}" if secret else username
    prefix = f"{domain}/" if domain else ""
    if action == "GetUserSPNs":
        target_str = f"{prefix}{cred}"
        cmd = ["impacket-GetUserSPNs", target_str, "-request"]
        cmd.extend(["-dc-ip", target])
        return cmd
    target_str = f"{prefix}{cred}@{target}"
    return [f"impacket-{action}", target_str]


def build_responder(content: dict) -> list[str]:
    interface = content.get("interface", "eth0")
    cmd = ["responder", "-I", interface]
    if content.get("analyze"):
        cmd.append("-A")
    return cmd


def build_generic(targets: list[str], content: dict) -> list[str]:
    freehand = content.get("command")
    target = targets[0] if targets else content.get("target", "")
    values = {
        "target": target,
        "domain": content.get("domain", ""),
        "username": content.get("username", ""),
        "password": content.get("password", ""),
    }
    if freehand:
        rendered = substitute_placeholders(freehand, values) if "#{" in freehand else freehand
        return shlex.split(rendered)
    library_id = content.get("library_id")
    if not library_id:
        raise ValueError("Generic contract requires either 'command' or 'library_id'")
    entry = get_entry(library_id)
    if entry is None:
        raise ValueError(f"Unknown library entry: {library_id}")
    needed = {k: values[k] for k in entry.placeholders}
    rendered = substitute_placeholders(entry.command, needed)
    return shlex.split(rendered)
