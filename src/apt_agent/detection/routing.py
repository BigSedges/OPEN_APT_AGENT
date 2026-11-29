"""Check detector matches against the rule's declared Sigma log source."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

import yaml

from apt_agent.detection.base import AdapterOutput, resolve_rule_files
from apt_agent.models import Event

_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _key(value: object) -> str:
    return str(value or "").strip().casefold()


@dataclass(frozen=True)
class Logsource:
    product: str
    service: str
    category: str = ""

    def matches(self, event: Event) -> bool:
        products, services = _event_scope(event)
        if (self.product and self.product not in products) or (
            self.service and self.service not in services
        ):
            return False

        category = self.category.strip().lower() if isinstance(self.category, str) else ""
        if category in _SEMANTIC_RULE_CATEGORIES:
            observed = _semantic_event_category(event)
            if observed is not None:
                return observed == category

        return (
            self.category != "process_creation"
            or "windows" not in products
            or "sysmon" not in services
            or _matches_sysmon_process_creation(event)
        )


_SEMANTIC_RULE_CATEGORIES = frozenset({
    "process_creation", "process_termination", "network_connection", "image_load",
    "file_event", "registry_event", "dns_query", "process_access",
})

_WINDOWS_EVENT_CATEGORIES = (
    (
        "microsoft-windows-sysmon",
        "microsoft-windows-sysmon/operational",
        (
            (1, "process_creation"), (3, "network_connection"),
            (5, "process_termination"), (7, "image_load"), (10, "process_access"),
            (11, "file_event"), (12, "registry_event"), (13, "registry_event"),
            (14, "registry_event"), (22, "dns_query"),
        ),
    ),
    (
        "microsoft-windows-security-auditing",
        "security",
        ((4688, "process_creation"), (4689, "process_termination"), (5156, "network_connection")),
    ),
    ("microsoft-windows-kernel-general", "system", ((1, "__known_other__"),)),
)

_ZEEK_EVENT_CATEGORIES = (
    ("zeek_dns", "dns", "dns_query"),
    ("zeek_conn", "conn", "network_connection"),
)


def _semantic_event_category(event: Event) -> str | None:
    # None means there is not enough evidence to override the legacy decision.
    source = event.source_type.strip().lower() if isinstance(event.source_type, str) else ""
    fields = event.fields
    for source_type, log_type, category in _ZEEK_EVENT_CATEGORIES:
        if source != source_type:
            continue
        product = fields.get("log_source")
        subtype = fields.get("zeek_log_type")
        if (
            isinstance(product, str)
            and product.strip().lower() == "zeek"
            and isinstance(subtype, str)
            and subtype.strip().lower() == log_type
        ):
            return category
        return None

    if not source.startswith("winxml"):
        return None
    provider = fields.get("Provider_Name")
    channel = fields.get("Channel")
    if not isinstance(provider, str) or not isinstance(channel, str):
        return None
    provider, channel = provider.strip().lower(), channel.strip().lower()
    event_id = fields.get("EventID")
    if isinstance(event_id, str) and event_id.isascii():
        digits = event_id.strip()
        if digits.isdecimal() and len(digits) <= 10:
            event_id = int(digits)
    if type(event_id) is not int:
        return None

    for known_provider, known_channel, event_categories in _WINDOWS_EVENT_CATEGORIES:
        if provider == known_provider and channel == known_channel:
            return next((category for number, category in event_categories if number == event_id), None)
    return None


def _matches_sysmon_process_creation(event: Event) -> bool:
    # Network connection and image load are known incompatible Sysmon events.
    # Preserve prior behavior when the event type has not been classified.
    return event.fields.get("EventID") not in (3, 7, "3", "7")


def _event_scope(event: Event) -> tuple[set[str], set[str]]:
    source = event.source_type or ""
    fields = event.fields
    if source.startswith("winxml"):
        channel = _key(fields.get("Channel"))
        service = source.removeprefix("winxml_")
        aliases = {
            "microsoft-windows-sysmon/operational": "sysmon",
            "microsoft-windows-powershell/operational": "powershell",
            "windows powershell": "powershell",
            "microsoft-windows-windows defender/operational": "windefend",
            "microsoft-windows-taskscheduler/operational": "taskscheduler",
        }
        return {"windows"}, {service, channel, aliases.get(channel, "")}
    if source.startswith("zeek_"):
        service = source.removeprefix("zeek_")
        services = {service, "zeek"}
        if service == "ssl":
            services.add("tls")
        return {"zeek"}, services
    if source == "syslog":
        program = _key(fields.get("program") or fields.get("app_name") or fields.get("service"))
        return {"linux"}, {"syslog", program}
    if source == "bash_history":
        return {"linux"}, {"bash", "bash_history"}
    if source == "web_access":
        return {"apache", "nginx", "iis"}, {"http", "access", "webserver"}
    if source == "ecar":
        products = {"ecar"}
        platform = _key(fields.get("platform") or fields.get("os"))
        if platform in {"windows", "linux", "macos"}:
            products.add(platform)
        else:
            for name in ("Image", "ParentImage", "TargetFilename", "image_path"):
                path = fields.get(name)
                if not isinstance(path, str) or not path:
                    continue
                if PureWindowsPath(path).drive or path.startswith("\\"):
                    products.add("windows")
                    break
                if path.startswith("/"):
                    products.add("linux")
                    break
        return products, {"ecar"}
    return set(), set()


def read_rule_logsources(rules_path: Path | None) -> dict[str, Logsource]:
    """Read scope metadata from YAML rules without interpreting detections."""
    scopes = {}
    for path in resolve_rule_files(rules_path):
        if path.suffix.lower() not in {".yaml", ".yml"}:
            continue
        try:
            docs = list(yaml.load_all(path.read_text(encoding="utf-8-sig"), Loader=_YAML_LOADER))
        except (OSError, UnicodeError, yaml.YAMLError):
            continue
        for doc in docs:
            if not isinstance(doc, dict) or not isinstance(doc.get("logsource"), dict):
                continue
            source = doc["logsource"]
            scope = Logsource(
                _key(source.get("product")),
                _key(source.get("service")),
                _key(source.get("category")),
            )
            if scope.product or scope.service or scope.category:
                for rule_id in (doc.get("id"), doc.get("title")):
                    if isinstance(rule_id, str) and rule_id:
                        scopes[rule_id] = scope
    return scopes


def scope_detector_output(
    output: AdapterOutput, scopes: dict[str, Logsource], events: dict[str, Event]
) -> AdapterOutput:
    """Drop detections from mismatched sources while retaining the coverage record."""
    if not scopes:
        return output
    rejected: Counter[str] = Counter()
    accepted: Counter[str] = Counter()
    hits = []
    for hit in output.hits:
        scope = scopes.get(hit.rule_id)
        if scope is None or hit.is_lead_only:
            hits.append(hit)
            continue
        ids = [
            event_id for event_id in hit.event_ids
            if event_id in events and scope.matches(events[event_id])
        ]
        rejected[hit.rule_id] += len(hit.event_ids) - len(ids)
        if ids:
            hits.append(hit if ids == hit.event_ids else hit.model_copy(update={"event_ids": ids}))
            accepted[hit.rule_id] += 1

    coverage = [
        run.model_copy(update={
            "status": "partial" if accepted[run.rule_id] else "skipped",
            "reason": "detector_matches_outside_rule_logsource",
            "hit_count": accepted[run.rule_id],
        }) if rejected[run.rule_id] and run.status in {"ran", "partial"} else run
        for run in output.coverage
    ]
    return output.model_copy(update={"hits": hits, "coverage": coverage})
