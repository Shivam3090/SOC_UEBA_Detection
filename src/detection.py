"""Two ways to raise alerts on user-days: fixed rules, and per-user behaviour baselines (UEBA)."""
import numpy as np
import pandas as pd

# ---- Fixed rules, the way many SOCs start ----------------------------------------
RULES = {
    "5+ failed sign-ins": lambda d: d.failures >= 5,
    "sign-in between 10 pm and 6 am": lambda d: d.off_hours_logins >= 1,
    "sign-in from outside Canada": lambda d: d.abroad_logins >= 1,
    "10+ machines in a day": lambda d: d.distinct_hosts >= 10,
    "500+ MB sent out": lambda d: d.mb_out >= 500,
}


def rule_alerts(daily):
    hits = pd.DataFrame({name: rule(daily) for name, rule in RULES.items()})
    out = daily[["user", "date"]].copy()
    out["alert"] = hits.any(axis=1)
    out["reason"] = hits.apply(lambda r: ", ".join(r.index[r]), axis=1)
    return out


# ---- UEBA: compare each user with their own last 14 days ---------------------------
BASELINE_DAYS = 14
# feature: (smallest spread allowed, MITRE ATT&CK technique when it drives the alert)
FEATURES = {
    "failures": (1.0, "T1110 Brute Force"),
    "off_hours_logins": (1.0, "T1078 Valid Accounts"),
    "distinct_hosts": (1.0, "T1021 Remote Services"),
    "mb_out": (25.0, "T1567 Exfiltration Over Web Service"),
}
NEW_COUNTRY_POINTS = 6.0
Z_CAP = 10.0


def robust_z(x, history, floor):
    """How unusual x is against a user's own history, using median and MAD,
    which a single odd day in the history cannot distort the way mean and
    standard deviation can. `floor` stops a perfectly regular history from
    turning a tiny change into a huge score."""
    med = np.median(history)
    mad = 1.4826 * np.median(np.abs(history - med))
    return (x - med) / max(mad, floor)


def ueba_scores(daily, eval_from):
    """Score every user-day on or after `eval_from` against that user's previous 14 days."""
    rows = []
    for user, g in daily.groupby("user"):
        g = g.set_index("date").sort_index()
        dates = pd.date_range(g.index.min(), g.index.max())
        g = g.reindex(dates)
        g["countries"] = g.countries.apply(lambda c: c if isinstance(c, frozenset) else frozenset())
        g = g.fillna({c: 0 for c in FEATURES})
        for i, day in enumerate(dates):
            if day < eval_from or i < BASELINE_DAYS:
                continue
            hist = g.iloc[i - BASELINE_DAYS:i]
            today = g.iloc[i]
            parts = {f: min(Z_CAP, max(0.0, robust_z(today[f], hist[f].to_numpy(), floor)))
                     for f, (floor, _) in FEATURES.items()}
            seen = frozenset().union(*hist.countries)
            new_countries = today.countries - seen
            parts["new_country"] = NEW_COUNTRY_POINTS if new_countries else 0.0
            score = sum(parts.values())
            top = max(parts, key=parts.get)
            technique = "T1078 Valid Accounts" if top == "new_country" else FEATURES[top][1]
            rows.append({"user": user, "date": day, "score": round(score, 2),
                         "top_signal": top, "technique": technique,
                         "new_countries": ",".join(sorted(new_countries)), **{f"z_{k}": round(v, 2) for k, v in parts.items()}})
    return pd.DataFrame(rows)


def threshold_for_capacity(scores, alerts_per_day):
    """Pick the score cut-off that gives about `alerts_per_day` alerts on average."""
    days = scores.date.nunique()
    k = int(alerts_per_day * days)
    return float(np.sort(scores.score.to_numpy())[::-1][k - 1])
