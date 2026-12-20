"""
DID Document Ethics Service Extensions.
Ref: Integration Spec INT-009,010,048

Helpers for adding ethics service endpoints to DID Documents. Inputs are never
mutated (documents are deep-copied) and malformed input is rejected or reported.
"""
from __future__ import annotations
import copy
import re
from urllib.parse import urlsplit

_CTRL = re.compile(r"[\x00-\x1f\x7f\s]")
_ALLOWED_SCHEMES = ("https", "mailto")


def _check_endpoint(endpoint) -> str:
    if not isinstance(endpoint, str) or not endpoint or _CTRL.search(endpoint):
        raise ValueError("endpoint must be a non-empty string without whitespace/control characters")
    parts = urlsplit(endpoint)
    if parts.scheme not in _ALLOWED_SCHEMES:
        raise ValueError("endpoint scheme must be https or mailto")
    if parts.scheme == "https" and not parts.hostname:
        raise ValueError("https endpoint requires a host")
    if parts.scheme == "mailto" and not parts.path:
        raise ValueError("mailto endpoint requires an address")
    return endpoint


def _services(did_document: dict) -> list:
    svc = did_document.get("service", [])
    if svc is None:
        return []
    if not isinstance(svc, list):
        raise ValueError("DID document 'service' must be an array")
    return [s for s in svc if isinstance(s, dict)]


class DIDDocumentEthicsExtension:
    """
    Extends a DID Document with ethics service endpoints.

    Usage:
        ext = DIDDocumentEthicsExtension()
        did_doc = ext.add_ethics_contact(did_doc, "mailto:ethics@org.com")
        did_doc = ext.add_transparency_card(did_doc, "https://org.com/.well-known/ocp/transparency.json")
    """

    def _add_service(self, did_document: dict, svc_type: str, fragment: str, endpoint: str) -> dict:
        if not isinstance(did_document, dict):
            raise TypeError("did_document must be a dict")
        endpoint = _check_endpoint(endpoint)
        did_document = copy.deepcopy(did_document)
        agent_id = did_document.get("id", "")
        services = [s for s in _services(did_document) if s.get("type") != svc_type]
        services.append({
            "id": f"{agent_id}#{fragment}",
            "type": svc_type,
            "serviceEndpoint": endpoint
        })
        did_document["service"] = services
        return did_document

    def add_ethics_contact(self, did_document: dict, endpoint: str) -> dict:
        """Add OCPEthicsContact service to DID Document."""
        return self._add_service(did_document, "OCPEthicsContact", "ethics-contact", endpoint)

    def add_transparency_card(self, did_document: dict, endpoint: str) -> dict:
        """Add OCPTransparencyCard service to DID Document."""
        return self._add_service(did_document, "OCPTransparencyCard", "transparency-card", endpoint)

    def add_cognitive_classification(self, did_document: dict) -> dict:
        """Add cognitive_data_classification to capability declarations."""
        if not isinstance(did_document, dict):
            raise TypeError("did_document must be a dict")
        did_document = copy.deepcopy(did_document)  # do not mutate the caller's capability list
        caps = did_document.get("capabilityDeclaration")
        if not isinstance(caps, list):
            caps = []
        if "cognitive_data_classification" not in caps:
            caps.append("cognitive_data_classification")
        did_document["capabilityDeclaration"] = caps
        return did_document

    def validate(self, did_document: dict, conformance_level: str = "ocp_core") -> tuple[bool, list[str]]:
        """Validate ethics service endpoints."""
        issues = []
        if conformance_level != "ocp_ethical":
            return True, []
        if not isinstance(did_document, dict):
            return False, ["DID document must be an object"]

        try:
            services = _services(did_document)
        except ValueError as e:
            return False, [str(e)]
        by_type = {s.get("type"): s for s in services}

        for svc_type, label in (("OCPEthicsContact", "OCPEthicsContact"),
                                ("OCPTransparencyCard", "OCPTransparencyCard")):
            if svc_type not in by_type:
                issues.append(f"{label} service endpoint required for OCP Ethical")
            else:
                ep = by_type[svc_type].get("serviceEndpoint")
                if ep is not None:  # present endpoints must be well-formed
                    try:
                        _check_endpoint(ep)
                    except ValueError:
                        issues.append(f"{label} serviceEndpoint is invalid")

        return len(issues) == 0, issues
