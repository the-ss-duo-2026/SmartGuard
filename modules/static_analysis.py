import json
import os
import shutil
import subprocess
import solcx
from solcx.install import get_executable
import solcx
from solcx.install import get_executable
import tempfile
from pathlib import Path

import solcx
from solcx.install import get_executable


_SOLC_VERSION = "0.8.20"
_SOLC_PATH = None
_SOLC_CHECKED = False


def get_solc_path():
    global _SOLC_PATH, _SOLC_CHECKED

    if _SOLC_CHECKED:
        return _SOLC_PATH

    _SOLC_CHECKED = True

    try:
        custom_path = os.environ.get("SMARTGUARD_SOLC_PATH")

        if custom_path and Path(custom_path).is_file():
            _SOLC_PATH = custom_path
            return _SOLC_PATH

        compiler_path = get_executable(_SOLC_VERSION)

        if not Path(compiler_path).is_file():
            solcx.install_solc(_SOLC_VERSION)
            compiler_path = get_executable(_SOLC_VERSION)

        if Path(compiler_path).is_file():
            _SOLC_PATH = str(compiler_path)

    except Exception:
        _SOLC_PATH = None

    return _SOLC_PATH


def run_slither_analysis(solidity_code, timeout=120):

    result = {
        "available": False,
        "success": False,
        "findings": [],
        "errors": [],
        "summary": {
            "total_findings": 0,
            "security_findings": 0
        }
    }

    slither_path = shutil.which("slither")

    if not slither_path:
        result["errors"].append("Slither is not installed.")
        return result

    compiler_path = get_solc_path()

    if not compiler_path:
        result["errors"].append(
            "Solidity compiler 0.8.20 could not be installed or located."
        )
        return result

    result["available"] = True

    with tempfile.TemporaryDirectory() as temp_dir:
        contract_path = Path(temp_dir) / "SmartGuardInput.sol"
        contract_path.write_text(solidity_code, encoding="utf-8")

        command = [
            slither_path,
            str(contract_path),
            "--solc",
            compiler_path,
            "--json",
            "-"
        ]

        try:
            process = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout
            )

            output = process.stdout.strip()

            if not output:
                result["errors"].append(
                    process.stderr[-4000:] or
                    "Slither returned no analysis output."
                )
                return result

            try:
                report = json.loads(output)
            except json.JSONDecodeError:
                result["errors"].append(
                    "Could not parse Slither JSON output."
                )
                result["errors"].append(output[-4000:])
                return result

            detectors = report.get("results", {}).get("detectors", [])

            for detector in detectors:
                source_lines = []

                for element in detector.get("elements", []):
                    source_mapping = element.get("source_mapping", {})
                    source_lines.extend(source_mapping.get("lines", []))

                result["findings"].append({
                    "check": detector.get("check", "unknown"),
                    "description": detector.get("description", ""),
                    "impact": detector.get("impact", "Unknown"),
                    "confidence": detector.get("confidence", "Unknown"),
                    "lines": sorted(set(source_lines))
                })

            result["summary"]["total_findings"] = len(result["findings"])
            result["summary"]["security_findings"] = sum(
                1 for finding in result["findings"]
                if finding["impact"].lower() in ["high", "medium"]
            )

            result["success"] = True

            if process.stderr.strip():
                result["errors"].append(process.stderr[-4000:])

        except subprocess.TimeoutExpired:
            result["errors"].append("Slither analysis timed out.")

        except Exception as error:
            result["errors"].append(str(error))

    return result
