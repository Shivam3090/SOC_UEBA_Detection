"""Turn raw sign-in and transfer logs into one row per user per day."""
import pandas as pd

RAW = "data/raw"
OFF_HOURS = (22, 6)   # 10 pm to 6 am


def build_daily():
    auth = pd.read_csv(f"{RAW}/auth.csv", parse_dates=["time"])
    xfer = pd.read_csv(f"{RAW}/transfers.csv", parse_dates=["time"])
    auth["date"] = auth.time.dt.normalize()
    xfer["date"] = xfer.time.dt.normalize()
    hour = auth.time.dt.hour
    auth["off_hours"] = (hour >= OFF_HOURS[0]) | (hour < OFF_HOURS[1])
    auth["failed"] = auth.result.eq("failure")
    auth["abroad"] = auth.country.ne("CA")

    daily = auth.groupby(["user", "date"]).agg(
        logins=("failed", lambda s: (~s).sum()),
        failures=("failed", "sum"),
        off_hours_logins=("off_hours", "sum"),
        distinct_hosts=("host", "nunique"),
        abroad_logins=("abroad", "sum"),
        countries=("country", lambda s: frozenset(s)),
    )
    mb = xfer.groupby(["user", "date"]).mb_out.sum()
    daily = daily.join(mb, how="outer").reset_index()
    daily["mb_out"] = daily.mb_out.fillna(0)
    for col in ["logins", "failures", "off_hours_logins", "distinct_hosts", "abroad_logins"]:
        daily[col] = daily[col].fillna(0).astype(int)
    daily["countries"] = daily.countries.apply(lambda c: c if isinstance(c, frozenset) else frozenset())
    return daily.sort_values(["user", "date"]).reset_index(drop=True)
