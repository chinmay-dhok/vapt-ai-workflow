#!/usr/bin/env python3
"""Contextual CVSS v3.1 calculator & perimeter re-rating helper for internal VAPT triage."""
import argparse, json, math

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"N": 0.0, "L": 0.22, "H": 0.56},
}

def roundup(val: float) -> float:
    return math.ceil(round(val * 100000) / 10000.0) / 10.0

def score_cvss31(vector: str) -> tuple[float, str]:
    parts = dict(item.split(":") for item in vector.replace("CVSS:3.1/", "").split("/"))
    s = parts["S"]
    pr = WEIGHTS["PR_C" if s == "C" else "PR_U"][parts["PR"]]
    iss = 1 - ((1 - WEIGHTS["CIA"][parts["C"]]) * (1 - WEIGHTS["CIA"][parts["I"]]) * (1 - WEIGHTS["CIA"][parts["A"]]))
    impact = 6.42 * iss if s == "U" else 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0, "None"
    exploit = 8.22 * WEIGHTS["AV"][parts["AV"]] * WEIGHTS["AC"][parts["AC"]] * pr * WEIGHTS["UI"][parts["UI"]]
    base = roundup(min(impact + exploit, 10.0) if s == "U" else min(1.08 * (impact + exploit), 10.0))
    sev = "Critical" if base >= 9.0 else "High" if base >= 7.0 else "Medium" if base >= 4.0 else "Low"
    return base, sev

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Score CVSS v3.1 vector with deployment perimeter notes.")
    ap.add_argument("vector", help="e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
    ap.add_argument("--perimeter", default="external-lb", choices=["external-lb", "vpn-or-iap-only", "staging-only"])
    args = ap.parse_args()
    score, sev = score_cvss31(args.vector)
    print(json.dumps({"vector": args.vector, "base_score": score, "severity": sev, "deployed_perimeter": args.perimeter}, indent=2))
