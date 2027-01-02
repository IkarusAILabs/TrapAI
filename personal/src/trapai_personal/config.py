"""Personal settings. Everything stays in one private folder on this computer."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from trapai_core import security
from trapai_core.models import Event, new_id, utc_now


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Suppression:
    """'Do not alert me about this program and this decoy.' Evidence is still kept."""

    suppression_id: str
    program: str  # full executable path
    script: str  # script path, when the program is an interpreter
    decoy_id: str
    created_at: str

    def matches(self, event: Event) -> bool:
        process = event.attribution.process
        return bool(process and process.exe and (process.exe, process.script, event.decoy_id)
                    == (self.program, self.script, self.decoy_id))


@dataclass
class Config:
    device_id: str = field(default_factory=lambda: new_id("device"))
    retention_days: int = 30
    notifications: bool = True
    suppressions: list[Suppression] = field(default_factory=list)


class Home:
    """The private data folder and the files in it."""

    def __init__(self, directory: Path | None = None) -> None:
        self.directory = Path(directory or security.user_data_dir("trapai-personal"))
        self._config = self.directory / "config.json"

    @property
    def exists(self) -> bool:
        return self._config.exists()

    def create(self) -> Config:
        security.private_dir(self.directory)
        if self.exists:
            return self.load()
        config = Config()
        self.save(config)
        return config

    def load(self) -> Config:
        if not self.exists:
            raise ConfigError("TrapAI is not set up yet. Run: trapai setup")
        try:
            raw = json.loads(security.read_private(self._config))
            config = Config(
                device_id=str(raw["device_id"]),
                retention_days=int(raw["retention_days"]),
                notifications=raw["notifications"] is True,
                suppressions=[Suppression(**s) for s in raw["suppressions"]],
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise ConfigError(f"{self._config} is damaged: {exc}") from exc
        if config.retention_days < 1:
            raise ConfigError("retention_days must be at least 1")
        return config

    def save(self, config: Config) -> None:
        data = json.dumps({"version": 1, **asdict(config)}, indent=2).encode()
        security.write_private(self._config, data)

    def suppress(self, event: Event) -> Suppression:
        process = event.attribution.process
        if process is None or not process.exe:
            raise ConfigError("The program behind this alert is not known, so it cannot be "
                              "allowed. Remove the decoy instead if the alert is not useful.")
        config = self.load()
        rule = Suppression(new_id("allow"), process.exe, process.script, event.decoy_id, utc_now())
        config.suppressions.append(rule)
        self.save(config)
        return rule

    def alert_again(self, suppression_id: str) -> Suppression:
        """Take back an earlier 'allow'."""
        config = self.load()
        for rule in config.suppressions:
            if rule.suppression_id == suppression_id:
                config.suppressions.remove(rule)
                self.save(config)
                return rule
        raise ConfigError("This program is not allowed any more.")
