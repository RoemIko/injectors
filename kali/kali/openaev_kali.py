import json
import time
from importlib.resources import files

from pyoaev.helpers import OpenAEVConfigHelper, OpenAEVInjectorHelper

from injector_common.constants import (
    TARGET_PROPERTY_SELECTOR_KEY,
    TARGET_SELECTOR_KEY,
)
from injector_common.data_helpers import DataHelpers
from injector_common.dump_config import intercept_dump_argument
from injector_common.targets import TargetProperty, Targets

from kali.configuration.config_loader import ConfigLoader
from kali.contracts import parse_contract_id
from kali.helpers import command_builder as cb
from kali.helpers import kali_process
from kali.helpers.output_parsers import parse as parse_output


class OpenAEVKaliInjector:
    def __init__(self):
        self.config = OpenAEVConfigHelper.from_configuration_object(
            ConfigLoader().to_daemon_config()
        )
        intercept_dump_argument(self.config.get_config_obj())
        icon_path = files("kali").joinpath("img/icon-kali.png")
        with icon_path.open("rb") as icon_file:
            icon_bytes = icon_file.read()
        self.helper = OpenAEVInjectorHelper(self.config, icon_bytes)

    def _resolve_targets(self, content: dict, data: dict) -> list[str]:
        selector_key = content[TARGET_SELECTOR_KEY]
        selector_property = content[TARGET_PROPERTY_SELECTOR_KEY]
        result = Targets.extract_targets(
            selector_key, selector_property, data, self.helper
        )
        if not result.targets:
            prop = TargetProperty[selector_property.upper()].value
            raise ValueError(f"No target identified for the property {prop}")
        return result.targets

    def _build_cmd(self, tool: str, targets: list[str], content: dict) -> list[str]:
        if tool == "nmap":
            return cb.build_nmap(targets, content)
        if tool == "hydra":
            return cb.build_hydra(targets, content)
        if tool == "impacket":
            return cb.build_impacket(targets[0], content)
        if tool == "responder":
            return cb.build_responder(content)
        if tool == "netexec":
            return cb.build_netexec(targets, content)
        if tool == "enum4linux":
            return cb.build_enum4linux(targets, content)
        if tool == "smbmap":
            return cb.build_smbmap(targets, content)
        if tool == "certipy":
            return cb.build_certipy(targets, content)
        if tool == "bloodhound":
            return cb.build_bloodhound(targets, content)
        if tool == "msfvenom":
            return cb.build_msfvenom(content)
        if tool == "generic":
            return cb.build_generic(targets, content)
        raise ValueError(f"Unknown tool: {tool}")

    def execute(self, start: float, data: dict) -> dict:
        inject_id = DataHelpers.get_inject_id(data)
        inject_contract = DataHelpers.get_injector_contract_id(data)
        parsed = parse_contract_id(inject_contract)
        tool = parsed.tool
        content = DataHelpers.get_content(data)

        if tool in ("responder", "msfvenom"):
            targets: list[str] = []
        else:
            targets = self._resolve_targets(content, data)

        self.helper.injector_logger.info(
            "Data: " + str(cb.redact_content(content))
        )
        cmd = self._build_cmd(tool, targets, content)

        self.helper.api.inject.execution_callback(
            inject_id=inject_id,
            data={
                "execution_message": " ".join(cb.redact_cmd(cmd)),
                "execution_status": "INFO",
                "execution_duration": int(time.time() - start),
                "execution_action": "command_execution",
            },
        )

        timeout = kali_process.DEFAULT_TIMEOUT
        if tool == "responder" and content.get("duration"):
            try:
                timeout = int(content["duration"])
            except (TypeError, ValueError):
                pass

        stdout, stderr, rc = kali_process.run(cmd, timeout=timeout)
        parsed_out = parse_output(stdout, tool)
        return {
            "success": rc == 0,
            "stdout": stdout,
            "stderr": stderr,
            "parsed": parsed_out,
        }

    def process_message(self, data: dict) -> None:
        start = time.time()
        inject_id = DataHelpers.get_inject_id(data)
        self.helper.api.inject.execution_reception(
            inject_id=inject_id, data={"tracking_total_count": 1}
        )
        try:
            result = self.execute(start, data)
            stdout = (result.get("stdout") or "").strip()
            stderr = (result.get("stderr") or "").strip()
            parsed = result.get("parsed")
            if result["success"]:
                message = f"Kali command succeeded:\n{stdout}" if stdout else "Kali command succeeded: no output"
            else:
                message = f"Kali command failed:\n{stderr or stdout or 'No error output'}"
            callback_data = {
                "execution_message": message,
                "execution_status": "SUCCESS" if result["success"] else "ERROR",
                "execution_duration": int(time.time() - start),
                "execution_action": "complete",
                "execution_output_structured": json.dumps(
                    parsed["outputs"] if parsed and parsed.get("outputs") else {}
                ),
            }
            self.helper.api.inject.execution_callback(
                inject_id=inject_id, data=callback_data
            )
        except Exception as e:
            # pyoaev's AppLogger.error() takes a single pre-formatted message,
            # not %-style args — pass an f-string so reporting the failure does
            # not itself raise (which would leave the inject stuck PENDING).
            self.helper.injector_logger.error(
                f"Execution failed for inject {inject_id}: {e}"
            )
            self.helper.api.inject.execution_callback(
                inject_id=inject_id,
                data={
                    "execution_message": str(e),
                    "execution_status": "ERROR",
                    "execution_duration": int(time.time() - start),
                    "execution_action": "complete",
                },
            )

    def start(self):
        self.helper.listen(message_callback=self.process_message)


if __name__ == "__main__":
    injector = OpenAEVKaliInjector()
    injector.start()
