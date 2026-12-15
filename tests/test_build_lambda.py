"""Checks for the Lambda build script.

The handler string in scripts/build_lambda.sh is what Lambda will call.
If it names a function that does not exist, every request fails after a
deploy, so these tests catch that before anything reaches AWS.
"""
import importlib
import os
import re
import subprocess
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = ROOT / "scripts" / "build_lambda.sh"


def handler_string():
    match = re.search(r'^HANDLER="([^"]+)"$', BUILD_SCRIPT.read_text(), re.MULTILINE)
    assert match, "build_lambda.sh must set HANDLER on its own line"
    return match.group(1)


def resolve(handler):
    module_name, _, attribute = handler.rpartition(".")
    module = importlib.import_module(module_name)
    return getattr(module, attribute)


def test_handler_in_build_script_is_the_expected_one():
    assert handler_string() == "logguard.aws_lambda.handler"


def test_handler_in_build_script_points_at_a_real_callable():
    assert callable(resolve(handler_string()))


def test_build_script_targets_arm64_python_312():
    text = BUILD_SCRIPT.read_text()

    assert "--platform manylinux2014_aarch64" in text
    assert "--python-version 3.12" in text
    assert "--only-binary=:all:" in text


# This test downloads packages, so it only runs when asked:
# LOGGUARD_NETWORK_TESTS=1 python -m pytest
@pytest.mark.skipif(
    os.environ.get("LOGGUARD_NETWORK_TESTS") != "1",
    reason="needs network; set LOGGUARD_NETWORK_TESTS=1 to run",
)
def test_build_makes_a_zip_with_the_handler_and_arm64_binaries():
    subprocess.run(["bash", str(BUILD_SCRIPT)], check=True, cwd=ROOT)

    with zipfile.ZipFile(ROOT / "build" / "lambda.zip") as archive:
        names = archive.namelist()

    module_path = handler_string().rpartition(".")[0].replace(".", "/") + ".py"
    assert module_path in names
    assert "mangum/__init__.py" in names
    # pydantic is compiled, so the zip must hold the Linux arm64 build, not a Mac one.
    assert any(name.endswith("aarch64-linux-gnu.so") for name in names)
    assert not any(name.endswith("darwin.so") for name in names)
