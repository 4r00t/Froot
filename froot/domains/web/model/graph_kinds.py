"""Web-domain graph vocabulary.

The shared graph store (``froot.model.graph``) treats node/edge ``kind`` as
plain strings. Web modules use the constants below instead of editing the
AD-oriented vocabulary in ``froot/model/graph.py``.

Edge direction conventions:
    SERVES:       WebApp -> Endpoint
    EXPOSES:      Endpoint -> Parameter
    USES_TECH:    WebApp -> Technology
    VULNERABLE_TO: WebApp/Endpoint -> Vulnerability
"""
from __future__ import annotations


class WebNodeKind:
    """Node kinds emitted by web-domain modules."""

    WEB_APP = "WebApp"
    ENDPOINT = "Endpoint"
    PARAMETER = "Parameter"
    TECHNOLOGY = "Technology"
    VULNERABILITY = "Vulnerability"


class WebEdgeKind:
    """Edge kinds emitted by web-domain modules.

    Direction conventions:
        WebApp->Endpoint      via SERVES
        Endpoint->Parameter   via EXPOSES
        WebApp->Technology    via USES_TECH
        WebApp/Endpoint->Vulnerability via VULNERABLE_TO
    """

    SERVES = "Serves"
    EXPOSES = "Exposes"
    USES_TECH = "UsesTech"
    VULNERABLE_TO = "VulnerableTo"
