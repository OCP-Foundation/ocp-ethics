"""Configuration Portability — ocp-agent.yml. Enhancement #12."""
from dataclasses import dataclass, field, asdict, fields
from ocp.ethics.exceptions import ConfigError

VALID_EVL_MODES = ("minimal", "standard", "full")

_TYPES = {"str": str, "int": int, "bool": bool, "list": list}


@dataclass
class OCPAgentConfig:
    agent_name: str = ""
    agent_id: str = ""
    identity_file: str = "identity.json"
    registry_url: str = "http://localhost:8422/ocp/v1"
    namespace: str = "testnet"
    domains: list = field(default_factory=list)
    capabilities: list = field(default_factory=list)
    ethics_contact: str = ""
    evl_mode: str = "standard"  # includes the human-approval gate; "minimal" disables it
    strict_bias: bool = False
    transparency_card_url: str = ""
    eal_backend: str = "sqlite"
    eal_url: str = "sqlite:///data/eal.db"
    eal_retention_days: int = 365
    pur_sync_interval_hours: int = 24
    cascade_threshold: int = 50
    sanctions_enabled: bool = True
    data_sovereignty: list = field(default_factory=list)
    auth_method: str = "did"
    transport: str = "http"
    listen_port: int = 8420

    def save(self, path="ocp-agent.yml"):
        import yaml
        with open(path, "w", encoding="utf-8") as f:
            yaml.safe_dump(asdict(self), f, default_flow_style=False)

    @classmethod
    def from_dict(cls, d):
        """Build a config from a mapping. ``None``/empty -> defaults. Unknown
        keys and wrongly typed values raise ConfigError."""
        if d is None:
            d = {}
        if not isinstance(d, dict):
            raise ConfigError(f"config must be a mapping, got {type(d).__name__}")
        known = {f.name for f in fields(cls)}
        unknown = sorted(str(k) for k in d if k not in known)
        if unknown:
            raise ConfigError(f"unknown config keys: {unknown}")
        cfg = cls(**d)
        problems = cfg._type_issues()
        if problems:
            raise ConfigError("; ".join(problems))
        if cfg.evl_mode not in VALID_EVL_MODES:
            raise ConfigError(
                f"invalid evl_mode {cfg.evl_mode!r}; expected one of {VALID_EVL_MODES}")
        return cfg

    @classmethod
    def load(cls, path="ocp-agent.yml"):
        import yaml
        with open(path, encoding="utf-8") as f:
            d = yaml.safe_load(f)  # empty file -> None -> defaults
        return cls.from_dict(d)

    def _type_issues(self):
        issues = []
        for f in fields(self):
            v = getattr(self, f.name)
            tname = f.type if isinstance(f.type, str) else getattr(f.type, "__name__", "")
            expected = _TYPES.get(tname)
            if expected is None:
                continue
            ok = isinstance(v, expected)
            if expected is int and isinstance(v, bool):
                ok = False
            if not ok:
                issues.append(f"{f.name} must be {expected.__name__}, got {type(v).__name__}")
        return issues

    def validate(self):
        issues = self._type_issues()
        if issues:
            return False, issues
        if not self.agent_name:
            issues.append("agent_name required")
        if not self.ethics_contact:
            issues.append("ethics_contact required")
        if self.eal_retention_days < 365:
            issues.append("eal_retention_days must be >=365")
        if self.evl_mode not in VALID_EVL_MODES:
            issues.append(f"evl_mode must be one of {VALID_EVL_MODES}")
        if not (0 < self.listen_port < 65536):
            issues.append("listen_port must be in 1..65535")
        if self.cascade_threshold < 1:
            issues.append("cascade_threshold must be >=1")
        return len(issues) == 0, issues
