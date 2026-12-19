"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : sbom.py

Generation d'un SBOM (Software Bill of Materials) au format CycloneDX 1.5 JSON,
avec identifiants purl et section des vulnerabilites trouvees.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from cybershield import __version__
from .parsers import Dependency
from .osv_client import Vulnerability

_PURL_TYPE = {"PyPI": "pypi", "npm": "npm", "Packagist": "composer"}
_CDX_SEVERITY = {"CRITIQUE": "critical", "ELEVEE": "high", "MOYENNE": "medium",
                 "FAIBLE": "low", "INCONNUE": "unknown"}


def purl(dep: Dependency) -> str:
    ptype = _PURL_TYPE.get(dep.ecosystem, "generic")
    name = dep.name
    if "/" in name:                         # @scope/paquet (npm) ou vendeur/paquet (composer)
        namespace, base = name.rsplit("/", 1)
        path = f"{quote(namespace, safe='')}/{quote(base, safe='')}"
    else:
        path = quote(name, safe="")
    return f"pkg:{ptype}/{path}" + (f"@{quote(dep.version, safe='')}" if dep.version else "")


def build_sbom(project_name: str, deps: list[Dependency], vulns: list[Vulnerability] | None = None) -> dict:
    components, refs = [], {}
    for dep in sorted(deps, key=lambda d: (d.ecosystem, d.name)):
        ref = purl(dep)
        if ref in refs:
            continue
        refs[(dep.ecosystem, dep.name, dep.version)] = ref
        refs[ref] = ref
        component = {
            "type": "library",
            "bom-ref": ref,
            "name": dep.name,
            "purl": ref,
            "scope": "required",
            "properties": [
                {"name": "cybershield:ecosystem", "value": dep.ecosystem},
                {"name": "cybershield:source_file", "value": dep.source_file},
                {"name": "cybershield:direct", "value": str(dep.direct).lower()},
            ],
        }
        if dep.version:
            component["version"] = dep.version
        components.append(component)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{
                "type": "application", "name": "Cyber Shield 253", "version": __version__,
            }]},
            "component": {"type": "application", "name": project_name,
                          "bom-ref": f"app:{project_name}"},
        },
        "components": components,
    }

    if vulns:
        grouped: dict[str, dict] = {}
        for v in vulns:
            ref = refs.get((v.ecosystem, v.package, v.version))
            entry = grouped.setdefault(v.id, {
                "bom-ref": f"vuln:{v.id}",
                "id": v.id,
                "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{v.id}"},
                "ratings": [{
                    "source": {"name": "OSV"},
                    "severity": _CDX_SEVERITY.get(v.severity, "unknown"),
                    **({"score": v.cvss_score, "method": "CVSSv31", "vector": v.cvss_vector}
                       if v.cvss_score is not None else {}),
                }],
                "description": v.summary,
                "references": [{"id": a, "source": {"name": "alias"}} for a in v.aliases],
                "affects": [],
            })
            if v.fixed_version:
                entry["recommendation"] = f"Mettre a jour {v.package} vers la version {v.fixed_version} ou superieure."
            if ref and {"ref": ref} not in entry["affects"]:
                entry["affects"].append({"ref": ref})
        sbom["vulnerabilities"] = list(grouped.values())
    return sbom
