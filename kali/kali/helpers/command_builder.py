"""Pure command builders: contract content -> argv. Never executes anything."""

import re
import shlex

from kali.library.library_loader import get_entry

SENSITIVE_KEYS = {"password", "hash", "key_file", "username", "domain"}
_CREDENTIAL_FLAGS = {"-p", "-H", "--password", "-P", "-hashes"}
_PLACEHOLDER_RE = re.compile(r"#\{([a-z_]+)\}")
# Matches impacket inline credential tokens: [DOMAIN/]USER:SECRET[@HOST]
# Explicitly excludes URL tokens (those with ://) so ssh://10.0.0.5 is never mangled.
# The negative lookahead (?!/) after the colon ensures we skip scheme://... URLs.
_INLINE_CRED_RE = re.compile(r"^(?:[^\s:@/]+/)?([^\s:@/]+):(?!/)([^@\s]+)((?:@\S+)?)$")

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


def _redact_inline_cred(token: str) -> str:
    """Mask the secret in impacket-style inline credential tokens.

    Handles tokens of the form [DOMAIN/]USER:SECRET[@HOST].
    URL tokens like ssh://10.0.0.5 are left unchanged because the negative
    lookahead (?!/) after the colon rejects any token where the secret starts
    with '/', i.e. the URL-scheme://host pattern.
    """
    if not _INLINE_CRED_RE.match(token):
        return token
    # Replace the ':SECRET' segment (up to '@' or end-of-string), keeping the
    # leading [DOMAIN/]USER part and the trailing [@HOST] part intact.
    return re.sub(r":(?!/)([^@\s]+)", ":***", token, count=1)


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
            redacted.append(_redact_inline_cred(arg))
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
    nt_hash = content.get("hash")
    secret = content.get("password") or ""
    prefix = f"{domain}/" if domain else ""

    if nt_hash:
        # Pass-the-hash: no password in cred token, append -hashes :NTHASH
        cred = username
        extra_flags = ["-hashes", f":{nt_hash}"]
    else:
        cred = f"{username}:{secret}" if secret else username
        extra_flags = []

    if action == "GetUserSPNs":
        target_str = f"{prefix}{cred}"
        cmd = ["impacket-GetUserSPNs", target_str, "-request"]
        cmd.extend(["-dc-ip", target])
        cmd.extend(extra_flags)
        return cmd
    target_str = f"{prefix}{cred}@{target}"
    cmd = [f"impacket-{action}", target_str]
    cmd.extend(extra_flags)
    return cmd


def build_responder(content: dict) -> list[str]:
    interface = content.get("interface", "eth0")
    cmd = ["responder", "-I", interface]
    if content.get("analyze") in (True, "true"):
        cmd.append("-A")
    return cmd


def _creds(content: dict) -> list[str]:
    """Common -u/-p (or -H hash) credential args for nxc-style tools."""
    args: list[str] = []
    if content.get("username"):
        args.extend(["-u", content["username"]])
    if content.get("hash"):
        args.extend(["-H", content["hash"]])
    elif content.get("password"):
        args.extend(["-p", content["password"]])
    return args


def build_netexec(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for netexec")
    protocol = content.get("protocol", "smb")
    cmd = ["nxc", protocol, targets[0]]
    cmd.extend(_creds(content))
    if content.get("local_auth") in (True, "true"):
        cmd.append("--local-auth")
    module = content.get("module")
    if module:
        cmd.extend(["-M", module])
    exec_command = content.get("exec_command")
    if exec_command:
        cmd.extend(["-x", exec_command])
    extra = content.get("extra_args")
    if extra:
        cmd.extend(shlex.split(str(extra)))
    return cmd


def build_enum4linux(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for enum4linux-ng")
    cmd = ["enum4linux-ng", "-A"]
    if content.get("username"):
        cmd.extend(["-u", content["username"]])
    if content.get("password"):
        cmd.extend(["-p", content["password"]])
    cmd.append(targets[0])
    return cmd


def build_smbmap(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for smbmap")
    cmd = ["smbmap", "-H", targets[0]]
    if content.get("username"):
        cmd.extend(["-u", content["username"]])
    if content.get("password"):
        cmd.extend(["-p", content["password"]])
    if content.get("domain"):
        cmd.extend(["-d", content["domain"]])
    if content.get("recurse") in (True, "true"):
        cmd.extend(["-R", "--depth", "5"])
    exec_command = content.get("exec_command")
    if exec_command:
        cmd.extend(["-x", exec_command])
    return cmd


def build_certipy(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("At least one target is required for certipy (the DC IP)")
    action = content.get("action", "find")
    if action not in {"find", "req"}:
        raise ValueError(f"Unsupported certipy action: {action}")
    username = content.get("username", "")
    domain = content.get("domain", "")
    upn = f"{username}@{domain}" if domain else username
    cmd = ["certipy-ad", action, "-u", upn]
    if content.get("password"):
        cmd.extend(["-p", content["password"]])
    cmd.extend(["-dc-ip", targets[0]])
    if action == "find":
        cmd.extend(["-vulnerable", "-enabled", "-stdout"])
    else:  # req
        if content.get("ca"):
            cmd.extend(["-ca", content["ca"]])
        if content.get("template"):
            cmd.extend(["-template", content["template"]])
        if content.get("upn"):
            cmd.extend(["-upn", content["upn"]])
    return cmd


def build_bloodhound(targets: list[str], content: dict) -> list[str]:
    if not targets:
        raise ValueError("A target (the DC / nameserver) is required for bloodhound")
    domain = content.get("domain")
    if not domain:
        raise ValueError("bloodhound requires a 'domain'")
    cmd = ["bloodhound-python", "-d", domain]
    if content.get("username"):
        cmd.extend(["-u", content["username"]])
    if content.get("password"):
        cmd.extend(["-p", content["password"]])
    cmd.extend(["-ns", targets[0], "-c", content.get("collection", "All"), "--zip"])
    return cmd


def build_msfvenom(content: dict) -> list[str]:
    payload = content.get("payload")
    if not payload:
        raise ValueError("msfvenom requires a 'payload'")
    lhost = content.get("lhost", "")
    lport = content.get("lport", "")
    fmt = content.get("format", "exe")
    out = content.get("output", f"/tmp/payload.{fmt}")
    cmd = ["msfvenom", "-p", payload]
    if lhost:
        cmd.append(f"LHOST={lhost}")
    if lport:
        cmd.append(f"LPORT={lport}")
    cmd.extend(["-f", fmt, "-o", out])
    return cmd


def build_generic(targets: list[str], content: dict) -> list[str]:
    freehand = content.get("command")
    target = targets[0] if targets else content.get("target", "")
    values = {
        "target": target,
        "domain": content.get("domain", ""),
        "username": content.get("username", ""),
        "password": content.get("password", ""),
        "wordlist": content.get("wordlist", ""),
        "port": content.get("port", ""),
        "exec_command": content.get("exec_command", ""),
        "lhost": content.get("lhost", ""),
        "lport": content.get("lport", ""),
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
