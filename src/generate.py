"""Generate 30 days of sign-in and data-transfer logs for a 1,500-person Canadian company.

Writes two raw files to data/raw/:
  auth.csv        one row per sign-in attempt: time, user, host, country, result
  transfers.csv   one row per outbound data transfer: time, user, megabytes, destination
and data/raw/incidents.csv, the red-team answer key (never used for detection,
only to score it afterwards).

Normal behaviour differs by role, which is what fools fixed rules:
night-shift staff work at night, IT admins touch many machines,
sales staff travel, developers move large files.
"""
from pathlib import Path

import numpy as np
import pandas as pd

SEED = 11
USERS = 1500
DAYS = 30
START = pd.Timestamp("2026-10-01")

#            share, work hours (start, end), hosts/day, logins/day, MB out/day, travel chance/day
ROLES = {
    "office":      (0.70, (8, 17), (1, 2), 8, 40, 0.00),
    "it_admin":    (0.08, (7, 19), (8, 22), 25, 150, 0.00),
    "night_shift": (0.07, (22, 31), (1, 3), 9, 40, 0.00),   # 22:00 to 07:00 next day
    "sales":       (0.10, (8, 18), (1, 2), 7, 60, 0.12),
    "developer":   (0.05, (9, 19), (2, 6), 12, 350, 0.00),
}
TRAVEL = ["US", "US", "US", "GB", "FR", "MX", "JP"]
DESTINATIONS = ["sharepoint", "salesforce", "github", "s3-corp"]

# Red-team incidents, all in the second half of the month (days 16-29).
#   kind, MITRE ATT&CK technique, how many
INCIDENTS = [
    ("brute_force", "T1110 Brute Force", 3),
    ("compromised_account", "T1078 Valid Accounts", 4),
    ("lateral_movement", "T1021 Remote Services", 3),
    ("exfiltration", "T1567 Exfiltration Over Web Service", 4),
]


def make_users(rng):
    roles = rng.choice(list(ROLES), size=USERS, p=[r[0] for r in ROLES.values()])
    return pd.DataFrame({"user": [f"u{i:04d}" for i in range(1, USERS + 1)], "role": roles})


def ts(day, hour_float):
    return START + pd.Timedelta(days=day) + pd.to_timedelta(hour_float, unit="h")


def normal_day(rng, user, role, day, auth, xfer):
    _, (h0, h1), (k0, k1), n_login, mb, travel = ROLES[role]
    country = rng.choice(TRAVEL) if rng.random() < travel else "CA"
    hosts = [f"ws-{user}"] + [f"srv-{rng.integers(1, 400):03d}" for _ in range(rng.integers(k0, k1 + 1) - 1)]
    for _ in range(max(1, rng.poisson(n_login))):
        hour = rng.uniform(h0, h1)
        if rng.random() < 0.03:                      # the odd late evening or early morning
            hour = rng.uniform(0, 24)
        auth.append((ts(day, hour), user, rng.choice(hosts), country, "success"))
    fails = rng.integers(3, 8) if rng.random() < 0.02 else rng.poisson(0.3)  # forgot password
    for _ in range(fails):
        auth.append((ts(day, rng.uniform(h0, h1)), user, hosts[0], country, "failure"))
    for _ in range(rng.poisson(3)):
        xfer.append((ts(day, rng.uniform(h0, h1)), user, round(rng.gamma(2, mb / 6), 1),
                     rng.choice(DESTINATIONS)))


def inject(rng, kind, user, day, auth, xfer):
    """Add the attacker's activity on top of the user's normal day."""
    if kind == "brute_force":
        for _ in range(rng.integers(25, 60)):
            auth.append((ts(day, rng.uniform(1, 4)), user, f"ws-{user}", "RU", "failure"))
    elif kind == "compromised_account":
        auth.append((ts(day, rng.uniform(2, 4)), user, f"ws-{user}", rng.choice(["NG", "RU", "BR"]), "success"))
        for _ in range(rng.integers(3, 6)):
            auth.append((ts(day, rng.uniform(2, 5)), user, f"srv-{rng.integers(1, 400):03d}", "CA", "success"))
        xfer.append((ts(day, 4.5), user, round(rng.uniform(120, 300), 1), "mega.nz"))
    elif kind == "lateral_movement":
        # Quiet: 6-9 new machines in an afternoon, under the usual 10-machine rule.
        for _ in range(rng.integers(6, 10)):
            auth.append((ts(day, rng.uniform(13, 16)), user, f"srv-{rng.integers(1, 400):03d}", "CA", "success"))
    elif kind == "exfiltration":
        # Low and slow: 250-450 MB in two uploads, under the usual 500 MB rule.
        for _ in range(2):
            xfer.append((ts(day, rng.uniform(12, 17)), user, round(rng.uniform(125, 225), 1), "dropbox-personal"))


def main():
    rng = np.random.default_rng(SEED)
    users = make_users(rng)
    auth, xfer = [], []
    for u in users.itertuples():
        for day in range(DAYS):
            normal_day(rng, u.user, u.role, day, auth, xfer)

    incidents = []
    targets = rng.choice(users.user, size=sum(n for *_, n in INCIDENTS), replace=False)
    i = 0
    for kind, technique, n in INCIDENTS:
        for _ in range(n):
            user, day = targets[i], int(rng.integers(16, DAYS))
            inject(rng, kind, user, day, auth, xfer)
            incidents.append({"user": user, "date": (START + pd.Timedelta(days=day)).date(),
                              "kind": kind, "technique": technique})
            i += 1

    out = Path("data/raw")
    out.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(auth, columns=["time", "user", "host", "country", "result"]) \
        .sort_values("time").to_csv(out / "auth.csv", index=False)
    pd.DataFrame(xfer, columns=["time", "user", "mb_out", "destination"]) \
        .sort_values("time").to_csv(out / "transfers.csv", index=False)
    users.to_csv(out / "users.csv", index=False)
    pd.DataFrame(incidents).to_csv(out / "incidents.csv", index=False)
    print(f"auth events     {len(auth):>9,}")
    print(f"transfers       {len(xfer):>9,}")
    print(f"red-team incidents {len(incidents)}")


if __name__ == "__main__":
    main()
