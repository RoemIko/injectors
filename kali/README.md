# OpenAEV Kali Injector

Run remote attacks from a Kali Linux container as part of an OpenAEV adversary-emulation scenario.

## Purpose

The Kali injector exposes a curated subset of the Kali Linux toolbox to OpenAEV scenarios. It connects to an OpenAEV platform instance, registers itself, and executes attack commands sourced from a built-in HackTricks-style attack library or supplied directly as custom commands.

## Contracts

Five injector contracts are registered at startup:

| Contract ID | Tool | Description |
|---|---|---|
| `kali_nmap` | nmap | Network discovery and port scanning |
| `kali_hydra` | hydra | Online password-brute-force attacks |
| `kali_impacket` | impacket suite | Windows/SMB/Kerberos attack primitives |
| `kali_responder` | Responder | LLMNR/NBT-NS/MDNS poisoning and credential capture |
| `kali_generic` | any | Execute any shell command available on the Kali image |

## Attack Library

Pre-built attack commands live in `kali/library/attack_library.yml`. Each entry maps a MITRE ATT&CK technique ID to a templated shell command and a set of required input fields.

### Extending the library

To add new techniques, open a data-only PR that edits `kali/library/attack_library.yml`. No Python changes are needed unless the new technique requires a new input field type not already present in `kali/contracts/common_fields.py`.

## Environment Variables

| Variable | Description |
|---|---|
| `OPENAEV_URL` | Base URL of the OpenAEV platform (e.g. `https://openaev.example.com`) |
| `OPENAEV_TOKEN` | API token for authentication |
| `OPENAEV_TENANT_ID` | Tenant/organisation identifier |
| `INJECTOR_ID` | UUID for this injector instance (must match the injector created in the UI) |
| `INJECTOR_NAME` | Display name (e.g. `kali`) |
| `INJECTOR_LOG_LEVEL` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR` |

## Deployment

1. **Create the injector in OpenAEV**
   - Go to Settings → Injectors → Add injector
   - Choose "Kali" and copy the generated Injector ID and Token

2. **Configure environment**
   ```bash
   cp .env.example .env
   # Fill in OPENAEV_URL, OPENAEV_TOKEN, OPENAEV_TENANT_ID, INJECTOR_ID, INJECTOR_NAME, INJECTOR_LOG_LEVEL
   ```

3. **Start the injector**
   ```bash
   docker compose up -d
   ```

   The container pulls `openaev/injector-kali:latest` (based on `kalilinux/kali-rolling`) and registers itself with the platform on startup.

## Known Build Considerations

### a) Image size

The runner stage installs `kali-linux-headless`, the standard Kali metapackage for headless operation. Expect a final image of approximately 4 GB. Build time on a standard CI runner is 10–20 minutes. Consider caching the base layer in a private registry if you rebuild frequently.

### b) Cross-Python site-packages copy

The builder stage uses `python:3.13-slim`, so pip-installed packages land in `/usr/local/lib/python3.13/site-packages`. The runner stage copies this path verbatim. Kali Rolling ships its own `python3` package; if its minor version differs from 3.13 (e.g., the system python is 3.12 or 3.13.x with a different ABI), the copy path will not be found automatically.

**Mitigation:** At build time, verify with `docker run --rm openaev/injector-kali python3 -c "import kali"`. If the import fails, switch to installing the built wheel inside the runner via `pip install --break-system-packages /opt/injector` rather than copying site-packages directly.

### c) Responder and Impacket availability

`kali-linux-headless` includes most common attack tools, but the exact package manifest changes with Kali Rolling. Confirm that `responder` and the full `impacket-scripts` package are present after build:

```bash
docker run --rm openaev/injector-kali which responder impacket-secretsdump
```

If either is missing, add explicit `apt-get install -y responder impacket-scripts` to the runner stage's `RUN apt-get` command.
