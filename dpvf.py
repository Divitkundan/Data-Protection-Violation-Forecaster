import json

SENSITIVE = {
    "health", "biometric", "sexual", "religion",
    "genetic", "financial", "children", "location"
}

def risk_sensitive_fields(data_collected):
    risk = 0
    found = []
    for item in data_collected:
        if item.lower() in SENSITIVE:
            risk += 15
            found.append(item)
    return risk, found

def risk_cross_border(transfer_country):
    if transfer_country.lower() not in ["india", "eu", "usa"]:
        return 20
    return 5

def risk_retention(days):
    if days > 365:
        return 15
    if days > 90:
        return 8
    return 2

def risk_lawful_basis(basis):
    if basis.lower() not in ["consent", "contract", "legitimate interest"]:
        return 20
    return 5

def compute_privacy_risk(payload):
    total = 0
    details = {}

    s_risk, found_sensitive = risk_sensitive_fields(payload["data_collected"])
    total += s_risk
    details["sensitive_data_found"] = found_sensitive
    details["sensitive_data_risk"] = s_risk

    cb = risk_cross_border(payload["transfer_country"])
    total += cb
    details["cross_border_risk"] = cb

    rt = risk_retention(payload["retention_days"])
    total += rt
    details["retention_risk"] = rt

    lb = risk_lawful_basis(payload["lawful_basis"])
    total += lb
    details["lawful_basis_risk"] = lb

    total = min(total, 100)
    return {"risk_score": total, "details": details}

# ---------- TEST ----------
if __name__ == "__main__":
    sample = {
        "data_collected": ["name", "email", "biometric", "location"],
        "transfer_country": "Singapore",
        "retention_days": 400,
        "lawful_basis": "none"
    }
    print(json.dumps(compute_privacy_risk(sample), indent=4))
