"""Contextual CVSS v3.1 calculator & perimeter re-rating helper for internal VAPT triage."""

from __future__ import annotations

import argparse
import json
import math

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"N": 0.0, "L": 0.22, "H": 0.56},
}

REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
PERIMETER_NOTES = {
    "external-lb": "Directly reachable from the public internet; treat base score as active exposure.",
    "zero-trust-gated": "Protected behind Zero Trust SSO / Access; confirm policy scope and JWT verification before lowering.",
    "vpn-or-iap-only": "Reachable only via VPN or identity-aware proxy; lateral/insider risk applies.",
    "staging-only": "Isolated non-production environment; check for shared secrets or production data.",
}
PLAIN_IMPACT = {
    "Critical": "Immediate risk of full takeover or exposed private data; fix within 24 hours.",
    "High": "Serious risk that could let an attacker hijack accounts, resources, or data; fix within 24-72 hours.",
    "Medium": "Meaningful weakness that increases attack risk or weakens defenses; fix within 7 days.",
    "Low": "Minor hardening gap with limited direct impact; fix within 30 days.",
    "None": "Informational finding with no direct security impact.",
}


def roundup(val: float) -> float:
    return math.ceil(round(val * 100000) / 10000.0) / 10.0


def parse_vector(vector: str) -> dict[str, str]:
    raw = vector.strip()
    if raw.startswith("CVSS:3.1/"):
        raw = raw[len("CVSS:3.1/") :]
    parts: dict[str, str] = {}
    for token in raw.split("/"):
        if ":" not in token:
            msg = f"Invalid CVSS v3.1 token: {token!r}"
            raise ValueError(msg)
        key, val = token.split(":", 1)
        parts[key.upper()] = val.upper()
    missing = [m for m in REQUIRED_METRICS if m not in parts]
    if missing:
        msg = f"Missing required CVSS v3.1 metrics: {', '.join(missing)}"
        raise ValueError(msg)
    if parts["S"] not in ("U", "C"):
        msg = f"Invalid Scope (S) value: {parts['S']!r} (expected U or C)"
        raise ValueError(msg)
    return parts


def score_cvss31(vector: str) -> tuple[float, str]:
    parts = parse_vector(vector)
    s = parts["S"]
    try:
        pr = WEIGHTS["PR_C" if s == "C" else "PR_U"][parts["PR"]]
        iss = 1 - (
            (1 - WEIGHTS["CIA"][parts["C"]])
            * (1 - WEIGHTS["CIA"][parts["I"]])
            * (1 - WEIGHTS["CIA"][parts["A"]])
        )
        exploit = (
            8.22
            * WEIGHTS["AV"][parts["AV"]]
            * WEIGHTS["AC"][parts["AC"]]
            * pr
            * WEIGHTS["UI"][parts["UI"]]
        )
    except KeyError as exc:
        msg = f"Invalid CVSS v3.1 metric value: {exc.args[0]!r}"
        raise ValueError(msg) from exc
    impact = (
        6.42 * iss
        if s == "U"
        else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    )
    if impact <= 0:
        return 0.0, "None"
    base = roundup(
        min(impact + exploit, 10.0)
        if s == "U"
        else min(1.08 * (impact + exploit), 10.0)
    )
    sev = (
        "Critical"
        if base >= 9.0
        else "High"
        if base >= 7.0
        else "Medium"
        if base >= 4.0
        else "Low"
    )
    return base, sev


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Score a CVSS v3.1 vector with deployment perimeter context and plain-English guidance."
    )
    ap.add_argument("vector", help="e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    ap.add_argument(
        "--perimeter",
        default="external-lb",
        choices=list(PERIMETER_NOTES.keys()),
        help="Actual deployed perimeter verified via DNS/TLS/WAF recon.",
    )
    ap.add_argument(
        "--controls",
        nargs="*",
        default=[],
        help="Verified compensating controls (e.g. waf-ratelimit zero-trust-sso opaque-sandbox).",
    )
    args = ap.parse_args()
    score, sev = score_cvss31(args.vector)
    print(
        json.dumps(
            {
                "vector": args.vector,
                "base_score": score,
                "severity": sev,
                "deployed_perimeter": args.perimeter,
                "perimeter_note": PERIMETER_NOTES[args.perimeter],
                "compensating_controls": args.controls,
                "plain_english_priority": PLAIN_IMPACT[sev],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
