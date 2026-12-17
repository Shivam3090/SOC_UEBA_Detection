"""Compare fixed rules with per-user behaviour baselines (UEBA) for the security team.

Run from the repo root after generate.py:  python src/run_detection.py
October 1-14 build the first baselines, October 15-16 set the alert cut-off for
the team's capacity, and October 17-30 are the test, when the red team attacked.
Writes docs/results.csv, docs/alert_queue_example.csv and two charts.
"""
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from detection import rule_alerts, threshold_for_capacity, ueba_scores  # noqa: E402
from features import build_daily  # noqa: E402

ANALYST_CAPACITY = 20                    # alerts the team can properly investigate per day
CALIBRATE_FROM = pd.Timestamp("2026-10-15")
TEST_FROM = pd.Timestamp("2026-10-17")
END = pd.Timestamp("2026-10-31")         # night-shift sign-ins spill past midnight; drop that stub day


def caught(alerts, incidents):
    hit = incidents.merge(alerts[["user", "date"]].drop_duplicates(), on=["user", "date"], how="left",
                          indicator=True)
    return hit["_merge"].eq("both")


def main():
    daily = build_daily()
    daily = daily[daily.date < END]
    users = pd.read_csv("data/raw/users.csv")
    incidents = pd.read_csv("data/raw/incidents.csv", parse_dates=["date"])
    test_days = daily[daily.date >= TEST_FROM].date.nunique()

    # Fixed rules
    rules = rule_alerts(daily)
    rules = rules[(rules.date >= TEST_FROM) & rules.alert]
    rules_caught = caught(rules, incidents)
    rules_per_day = len(rules) / test_days

    # UEBA
    scores = ueba_scores(daily, CALIBRATE_FROM)
    cut = threshold_for_capacity(scores[scores.date < TEST_FROM], ANALYST_CAPACITY)
    test = scores[scores.date >= TEST_FROM]
    ueba = test[test.score >= cut]
    ueba_caught = caught(ueba, incidents)
    ueba_per_day = len(ueba) / test_days

    # Did the top signal point the analyst to the right ATT&CK technique?
    hits = incidents.merge(ueba, on=["user", "date"], suffixes=("_true", "_alert"))
    right_technique = (hits.technique_true == hits.technique_alert).sum()

    # With only 20 investigations a day, a rules queue of 300+ is sampled, not worked.
    rules_effective = rules_caught.sum() * min(1, ANALYST_CAPACITY / rules_per_day)

    summary = pd.DataFrame([
        {"method": "Fixed rules", "alerts_per_day": round(rules_per_day, 1),
         "incidents_caught": int(rules_caught.sum()), "incidents": len(incidents),
         "precision_pct": round(100 * rules_caught.sum() / len(rules), 2),
         "caught_at_20_reviews_a_day": round(rules_effective, 1)},
        {"method": "UEBA baselines", "alerts_per_day": round(ueba_per_day, 1),
         "incidents_caught": int(ueba_caught.sum()), "incidents": len(incidents),
         "precision_pct": round(100 * ueba_caught.sum() / len(ueba), 2),
         "caught_at_20_reviews_a_day": int(ueba_caught.sum())},
    ])

    print(f"Test period: {test_days} days, {len(incidents)} red-team incidents, "
          f"analyst capacity {ANALYST_CAPACITY} alerts a day\n")
    for r in summary.itertuples():
        print(f"{r.method:<15} {r.alerts_per_day:>6.1f} alerts/day  caught {r.incidents_caught}/{r.incidents}  "
              f"precision {r.precision_pct:.2f}%  caught when the team can review {ANALYST_CAPACITY} a day: "
              f"{r.caught_at_20_reviews_a_day}")
    print(f"\nUEBA score cut-off {cut:.2f}; top signal named the right ATT&CK technique "
          f"for {right_technique} of {len(hits)} caught incidents")
    missed = incidents[~rules_caught]
    print("Rules missed:", ", ".join(missed.kind) or "none")
    missed = incidents[~ueba_caught]
    print("UEBA missed: ", ", ".join(missed.kind) or "none")

    # Where the rules' false alarms come from
    bad = set(zip(incidents.user, incidents.date))
    noise = rules[[(u, d) not in bad for u, d in zip(rules.user, rules.date)]].merge(users, on="user")
    headcount = users.role.value_counts()
    by_role = (noise.groupby("role").size() / test_days / headcount * 100).fillna(0)
    print("\nRule false alarms per day for every 100 staff, by role:")
    for role, n in by_role.sort_values(ascending=False).items():
        print(f"  {role:<12} {n:6.1f}   ({headcount[role]} staff)")

    Path("docs/images").mkdir(parents=True, exist_ok=True)
    summary.to_csv("docs/results.csv", index=False)
    example_day = incidents.date.min()
    queue = test[(test.date == example_day) & (test.score >= cut)].sort_values("score", ascending=False)
    queue.merge(users, on="user").to_csv("docs/alert_queue_example.csv", index=False)
    charts(rules, ueba, by_role)


def charts(rules, ueba, by_role):
    r = rules.groupby("date").size()
    u = ueba.groupby("date").size().reindex(r.index, fill_value=0)
    fig, ax = plt.subplots(figsize=(8, 3.6))
    ax.plot(r.index, r.values, color="#d1242f", lw=2, marker="o", ms=3, label="Fixed rules")
    ax.plot(u.index, u.values, color="#1f6feb", lw=2, marker="o", ms=3, label="UEBA baselines")
    ax.axhline(ANALYST_CAPACITY, color="#555", ls="--", lw=1, label=f"Team capacity ({ANALYST_CAPACITY}/day)")
    ax.set_ylabel("Alerts per day")
    ax.set_title("Rules bury the team; baselines fit its capacity", loc="left")
    ax.legend(frameon=False, fontsize=8)
    fig.autofmt_xdate()
    fig.tight_layout()
    fig.savefig("docs/images/alerts_per_day.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8, 3.2))
    s = by_role.sort_values()
    ax.barh([n.replace("_", " ") for n in s.index], s.values, color="#d1242f")
    for y, v in enumerate(s.values):
        ax.text(v + 1, y, f"{v:.0f}", va="center", fontsize=8)
    ax.set_xlabel("False alarms per day from fixed rules, per 100 staff")
    ax.set_title("Night-shift and IT admin staff trip the rules just by doing their jobs", loc="left")
    fig.tight_layout()
    fig.savefig("docs/images/rule_false_alarms_by_role.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
