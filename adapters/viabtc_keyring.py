"""Launch the ViaBTC read-only monitor using an OS keyring credential.

Install the optional keyring package and store the API key with the platform
credential manager. The key is never accepted on argv or printed.
"""
from __future__ import annotations

import os
import subprocess
import sys


SERVICE = "CRYPTIC-ViaBTC"
USERNAME = "api_key"


def main(argv: list[str] | None = None) -> int:
    try:
        import keyring
    except ImportError:
        print("ERROR: install the optional keyring package first", file=sys.stderr)
        return 2
    try:
        api_key = keyring.get_password(SERVICE, USERNAME)
    except Exception:
        print("ERROR: OS credential store is unavailable", file=sys.stderr)
        return 2
    if not api_key:
        print("ERROR: ViaBTC API key is not stored in the OS credential manager", file=sys.stderr)
        return 2
    env = os.environ.copy()
    env["VIABTC_API_KEY"] = api_key
    command = [
        sys.executable, "-m", "adapters.viabtc_readonly",
        *(sys.argv[1:] if argv is None else argv),
    ]
    return subprocess.call(command, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
