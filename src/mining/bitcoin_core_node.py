"""Optional Bitcoin Core process supervisor for the CRYPTIC solo package.

The Bitcoin Core executable and blockchain data remain user-installed assets.
This supervisor starts only an explicitly configured local node and stops only
the process it created.
"""
from __future__ import annotations

import socket
import subprocess
import time
import urllib.parse
from pathlib import Path

from src.mining.bitcoin_core_solo import BitcoinCoreRPC, SoloMiningError


def parsed_host(url: str) -> str:
    return urllib.parse.urlparse(url).hostname or "127.0.0.1"


def parsed_port(url: str, chain: str) -> int:
    parsed = urllib.parse.urlparse(url)
    defaults = {"main": 8332, "test": 18332, "testnet4": 48332, "regtest": 18443}
    return parsed.port or defaults[chain]


class BitcoinCoreNodeSupervisor:
    def __init__(self, config):
        self.config = config
        parsed = urllib.parse.urlparse(config.rpc_url)
        if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "::1", "localhost"):
            raise SoloMiningError("managed_bitcoin_core_requires_local_http_rpc")
        self.datadir = Path(config.datadir).expanduser().resolve()
        self.state_dir = Path(config.state_dir).expanduser()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.cookie_file = (Path(config.cookie_file).expanduser() if config.cookie_file
                            else self._default_cookie_path())
        self.rpc = BitcoinCoreRPC(config.rpc_url, cookie_file=str(self.cookie_file),
                                  timeout=min(float(config.rpc_timeout), 5.0))
        self.process = None
        self.log_handle = None

    def _default_cookie_path(self) -> Path:
        subdirs = {
            "main": "",
            "test": "testnet3",
            "testnet4": "testnet4",
            "regtest": "regtest",
        }
        subdir = subdirs[self.config.expected_chain]
        return self.datadir / subdir / ".cookie" if subdir else self.datadir / ".cookie"

    def _chain_flag(self) -> str | None:
        return {
            "main": None,
            "test": "-testnet=1",
            "testnet4": "-testnet4=1",
            "regtest": "-regtest=1",
        }[self.config.expected_chain]

    def start(self) -> None:
        try:
            with socket.create_connection((parsed_host(self.config.rpc_url), parsed_port(self.config.rpc_url, self.config.expected_chain)), timeout=1.0):
                raise SoloMiningError("bitcoin_core_already_running_refusing_duplicate_start")
        except OSError:
            pass

        self.datadir.mkdir(parents=True, exist_ok=True)
        command = [
            str(self.config.bitcoind_path),
            f"-datadir={self.datadir}",
            "-server=1",
            "-daemon=0",
            "-printtoconsole=1",
            "-rpcbind=127.0.0.1",
            "-rpcallowip=127.0.0.1",
            f"-rpcport={parsed_port(self.config.rpc_url, self.config.expected_chain)}",
        ]
        if self.config.bitcoin_conf:
            command.append(f"-conf={Path(self.config.bitcoin_conf).expanduser()}")
        chain_flag = self._chain_flag()
        if chain_flag:
            command.append(chain_flag)

        log_path = self.state_dir / "bitcoind.log"
        self.log_handle = log_path.open("ab")
        try:
            self.process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=self.log_handle,
                stderr=subprocess.STDOUT, shell=False,
            )
        except OSError as exc:
            self.log_handle.close()
            self.log_handle = None
            raise SoloMiningError("bitcoind_executable_start_failed") from exc

        deadline = time.monotonic() + float(self.config.node_start_timeout)
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self._close_log()
                raise SoloMiningError("bitcoind_exited_before_rpc_ready")
            try:
                self.rpc.call("getblockchaininfo")
                return
            except SoloMiningError:
                time.sleep(1.0)
        self._terminate_owned_process()
        raise SoloMiningError("bitcoind_rpc_start_timeout")

    def _close_log(self) -> None:
        if self.log_handle is not None:
            self.log_handle.close()
            self.log_handle = None

    def _terminate_owned_process(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self._close_log()

    def stop(self) -> None:
        if self.process is None:
            return
        if self.process.poll() is None:
            try:
                self.rpc.call("stop")
            except SoloMiningError:
                pass
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self._terminate_owned_process()
        self._close_log()
        self.process = None
