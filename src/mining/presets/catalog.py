from __future__ import annotations
from dataclasses import dataclass
from typing import Mapping

@dataclass(frozen=True)
class CoinPreset:
    coin: str
    network: str
    consensus: str
    algorithm: str | None
    header_bytes: int | None
    nonce_offset: int | None
    nonce_width: int | None
    nonce_byteorder: str | None
    digest_byteorder: str | None
    kernel: str
    pool_protocols: tuple[str, ...]
    merged_mining: bool = False
    auxiliary_consensus: str | None = None
    required_runtime: str | None = None

PRESETS: Mapping[str, CoinPreset] = {
    "bitcoin": CoinPreset("BTC", "bitcoin-mainnet", "nakamoto-pow", "sha256d", 80, 76, 4, "little", "little", "native", ("stratum-v1", "stratum-v2", "getblocktemplate-rpc")),
    "bitcoin-cash": CoinPreset("BCH", "bitcoincash-mainnet", "nakamoto-pow-cash", "sha256d", 80, 76, 4, "little", "little", "native", ("stratum-v1", "getblocktemplate-rpc"), auxiliary_consensus="bch-header-and-daa-validation"),
    "litecoin": CoinPreset("LTC", "litecoin-mainnet", "scrypt-pow", "scrypt-1024-1-1", 80, 76, 4, "little", "little", "native", ("stratum-v1", "stratum-v2", "getblocktemplate-rpc")),
    "dogecoin": CoinPreset("DOGE", "dogecoin-mainnet", "scrypt-auxpow", "scrypt-1024-1-1", 80, 76, 4, "little", "little", "native", ("stratum-v1", "getblocktemplate-rpc"), merged_mining=True, auxiliary_consensus="dogecoin-auxpow-validation"),
    "monero": CoinPreset("XMR", "monero-mainnet", "randomx-pow", "randomx", None, None, None, None, None, "external", ("stratum-v1",), required_runtime="RandomX native runtime"),
    "kaspa": CoinPreset("KAS", "kaspa-mainnet", "kheavyhash-pow", "kheavyhash", None, None, None, None, None, "external", ("stratum-v1",), required_runtime="KHeavyHash native runtime"),
    "ethereum-classic": CoinPreset("ETC", "ethereum-classic-mainnet", "etchash-pow", "etchash", None, None, None, None, None, "external", ("stratum-v1",), required_runtime="ETChash native runtime"),
    "zcash": CoinPreset("ZEC", "zcash-mainnet", "equihash-pow", "equihash-200-9", None, None, None, None, None, "external", ("stratum-v1",), required_runtime="Equihash solver runtime"),
    "ravencoin": CoinPreset("RVN", "ravencoin-mainnet", "kawpow-pow", "kawpow", None, None, None, None, None, "external", ("stratum-v1",), required_runtime="KawPoW native runtime"),
    "ethereum": CoinPreset("ETH", "ethereum-mainnet", "proof-of-stake", None, None, None, None, None, None, "disabled", ()),
    "solana": CoinPreset("SOL", "solana-mainnet", "proof-of-stake", None, None, None, None, None, None, "disabled", ()),
}

def get_preset(name: str) -> CoinPreset:
    key = name.strip().lower()
    try:
        return PRESETS[key]
    except (KeyError, AttributeError) as exc:
        raise KeyError(f"unsupported_coin_preset:{name}") from exc

def list_presets() -> tuple[CoinPreset, ...]:
    return tuple(PRESETS[key] for key in sorted(PRESETS))
