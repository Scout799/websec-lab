"""The documented browser installation command works on Windows as well."""

import os

import pytest

from websec_lab.browser import discover_browsers


@pytest.mark.skipif(os.name != "nt", reason="Windows Chromium cache layout")
@pytest.mark.parametrize("folder", ["chrome-win64", "chrome-win"])
def test_playwright_chromium_cache_is_discovered_on_windows(tmp_path, folder):
    executable = tmp_path / "chromium-9999" / folder / "chrome.exe"
    executable.parent.mkdir(parents=True)
    executable.write_bytes(b"test browser placeholder")
    browsers = discover_browsers(
        {
            "PLAYWRIGHT_BROWSERS_PATH": str(tmp_path),
            "ProgramFiles": str(tmp_path / "absent-pf"),
            "ProgramFiles(x86)": str(tmp_path / "absent-pf86"),
        }
    )
    assert len(browsers) == 1
    assert browsers[0].channel == "chrome"
    assert browsers[0].executable_path == executable.resolve()
    assert browsers[0].source == "playwright-cache"
