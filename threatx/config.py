"""Configuration: the single source of truth for every tunable.

No thresholds or timeouts hardcoded anywhere else. extra="forbid" throughout, so
a misspelled key fails at startup instead of being silently ignored.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from threatx.contracts.enums import CaptureMode, Fidelity

DEFAULT_CONFIG_PATH = Path("config/threatx.yaml")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SiteConfig(_Strict):
    id: str = "site-01"
    #: Required for off_hours features: "off-hours" means nothing without a
    #: declared clock.
    timezone: str = "Asia/Kolkata"
    #: CIDR -> criticality in [0,1], feeds the severity function.
    asset_criticality: dict[str, float] = Field(default_factory=dict)


class CaptureConfig(_Strict):
    mode: CaptureMode = CaptureMode.BIDIRECTIONAL
    fidelity: Fidelity = Fidelity.FULL_PACKET
    #: The production networks the enclave observes. The egress guard refuses
    #: any outbound connection into these.
    networks: list[str] = Field(default_factory=lambda: ["10.0.0.0/8"])
    vantage: str = "gw-peering-01"

    @field_validator("networks")
    @classmethod
    def _validate_cidrs(cls, v: list[str]) -> list[str]:
        for c in v:
            ipaddress.ip_network(c, strict=False)  # raises on malformed
        return v


class IngestConfig(_Strict):
    #: Only the sources that exist. This used to read `str` with a comment
    #: offering "nic", "ipfix" and "sflow", none of which have a backend: a
    #: config naming one was accepted at load and then quietly did nothing,
    #: because nothing reads this field -- the CLI subcommand picks the source.
    #: Constraining it means a deployment asking for a collector we do not have
    #: fails at startup with the list of what it can have instead.
    #:
    #: Flow-record *fidelity* is a separate axis and is implemented: see
    #: Fidelity.FLOW_RECORD, which models what an IPFIX/sFlow feed would give a
    #: detector. What is missing is the collector, not the degradation.
    source: Literal["pcap", "diode", "live"] = "pcap"
    path: str | None = "data/demo.pcap"
    speed: float = Field(default=1.0, gt=0)
    loop: bool = False
    ring_size: int = Field(default=65536, ge=256)
    workers: int = Field(default=4, ge=1)
    #: Per-packet payload hashing is off by default: hashing every body at line
    #: rate is expensive and capture-level hashing already gives provenance.
    hash_payloads: bool = False
    max_packets: int | None = None


class DiodeConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = 9999
    #: Simulated tap impairment, for demonstrating graceful degradation.
    drop_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    reorder_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    recv_buffer_bytes: int = 8 * 1024 * 1024


class FlowConfig(_Strict):
    table_size: int = Field(default=1 << 20, ge=1024)
    active_timeout_s: float = Field(default=5.0, gt=0)
    idle_timeout_s: float = Field(default=15.0, gt=0)
    #: Sequence of Packet Lengths and Times: first N packets of a flow.
    splt_n: int = Field(default=20, ge=0)
    #: How often (in capture time) the table sweeps for expired flows.
    sweep_interval_s: float = Field(default=0.1, gt=0)
    #: Emit a record when TCP closes cleanly rather than waiting for idle.
    close_on_fin: bool = True
    #: How long a closed flow key stays remembered, so the final ACK of the
    #: teardown does not open a new flow milliseconds after the real one.
    fin_grace_s: float = 2.0


class SketchConfig(_Strict):
    cms: dict[str, int] = Field(default_factory=lambda: {"w": 2048, "d": 4})
    hll: dict[str, int] = Field(default_factory=lambda: {"p": 12})
    misra_gries: dict[str, int] = Field(default_factory=lambda: {"k": 256})
    entropy_topk: int = 1024
    windows_s: list[int] = Field(default_factory=lambda: [1, 10, 60, 600])
    ewma_alpha: float = Field(default=0.05, gt=0, le=1)
    #: Per-host baselines are meaningless before this, so dependent alerts are
    #: suppressed while warming.
    warmup_s: int = 300
    #: Communication graph working set. A gateway sees far more addresses than
    #: this over a long run; both are LRU bounds and evictions are counted, so
    #: the graph is a window on recent structure rather than the whole history.
    graph_nodes: int = 50_000
    graph_peers: int = 256


class SeverityConfig(_Strict):
    weights: dict[str, float] = Field(
        default_factory=lambda: {"base": 0.45, "conf": 0.30, "impact": 0.15, "asset": 0.10}
    )
    killchain_bonus: float = 0.15
    thresholds: dict[str, float] = Field(
        default_factory=lambda: {"critical": 0.85, "high": 0.65, "medium": 0.45}
    )
    #: A degraded capture mode can never produce a CRITICAL.
    critical_min_confidence: float = 0.70
    critical_requires_not_degraded: bool = True


class DetectConfig(_Strict):
    enabled: list[str] = Field(
        default_factory=lambda: [
            "tier0",
            "tier1",
            "tier2",
            "beacon",
            "dga",
            "dns_tunnel",
            "encrypted",
        ]
    )
    emit_threshold: float = Field(default=0.55, ge=0, le=1)
    # A one-way vantage cannot see half of each conversation, so the model
    # scores ordinary periodic traffic the same way it scores a check-in.
    # Measured on demo_full under egress_only: real beacons score 0.745 to
    # 0.835 and the false ones 0.570 to 0.646, so a higher bar for a degraded
    # vantage separates them where the per-mode confidence ceilings cannot --
    # a ceiling bounds how sure an alert claims to be, never whether it fires.
    degraded_emit_threshold: float = Field(default=0.70, ge=0, le=1)
    beacon_min_observations: int = 12


class FusionConfig(_Strict):
    dedupe_window_s: int = 60
    #: Classes describing a sustained activity rather than a moment. A transfer
    #: or a beacon that runs for ten minutes is one event, and at the default
    #: window each reported itself repeatedly on a real capture.
    dedupe_window_by_class_s: dict[str, int] = Field(
        default_factory=lambda: {
            "data_exfiltration": 600,
            "c2_beaconing": 600,
            "encrypted_c2": 600,
            "ddos_slow_http": 300,
        }
    )
    incident_window_s: int = 3600
    escalation_delta: float = 0.15
    severity: SeverityConfig = Field(default_factory=SeverityConfig)


class LedgerConfig(_Strict):
    enabled: bool = True
    chain_id: str = "threat-x-testnet"
    block_alerts: int = 100
    block_interval_s: float = 5.0
    heartbeat_s: float = 30.0
    quorum: int = 2
    peers: list[str] = Field(default_factory=list)
    key_file: str = "keys/enclave-node-01.key"
    node_id: str = "enclave-node-01"
    chain_path: str = "ledger/chain.jsonl"
    evm_anchor: bool = False


class ApiConfig(_Strict):
    host: str = "127.0.0.1"
    port: int = 8080
    ws_batch_hz: int = 10
    ring_size: int = 5000


class BenchConfig(_Strict):
    target_pps: int = 100_000
    max_drop_pct: float = 0.1


class SinkConfig(_Strict):
    alerts_path: str = "alerts/alerts.jsonl"
    ring_size: int = 5000
    export_ecs: bool = False
    export_cef: bool = False


class Config(_Strict):
    site: SiteConfig = Field(default_factory=SiteConfig)
    capture: CaptureConfig = Field(default_factory=CaptureConfig)
    ingest: IngestConfig = Field(default_factory=IngestConfig)
    diode: DiodeConfig = Field(default_factory=DiodeConfig)
    flow: FlowConfig = Field(default_factory=FlowConfig)
    sketches: SketchConfig = Field(default_factory=SketchConfig)
    detect: DetectConfig = Field(default_factory=DetectConfig)
    fusion: FusionConfig = Field(default_factory=FusionConfig)
    sink: SinkConfig = Field(default_factory=SinkConfig)
    ledger: LedgerConfig = Field(default_factory=LedgerConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    bench: BenchConfig = Field(default_factory=BenchConfig)

    # -- helpers ------------------------------------------------------------

    def capture_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(c, strict=False) for c in self.capture.networks]

    def policy_hash(self) -> str:
        """SHA-256 over the canonicalised config.

        Stamped into every ledger block so a verdict can be tied to the exact
        thresholds that produced it.
        """
        from hashlib import sha256

        from threatx.util.canonical import canonical_json

        return sha256(canonical_json(self.model_dump(mode="json"))).hexdigest()


def load_config(path: str | Path | None = None, **overrides: Any) -> Config:
    """Load YAML config. Unknown keys raise; missing file yields defaults."""
    p = Path(path) if path else DEFAULT_CONFIG_PATH
    data: dict[str, Any] = {}
    if p.exists():
        loaded = yaml.safe_load(p.read_text(encoding="utf-8"))
        if loaded:
            data = loaded
    for dotted, value in overrides.items():
        if value is None:
            continue
        section, _, key = dotted.partition(".")
        if key:
            data.setdefault(section, {})[key] = value
        else:
            data[section] = value
    return Config.model_validate(data)
