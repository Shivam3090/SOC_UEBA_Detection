import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from detection import robust_z, rule_alerts, threshold_for_capacity, ueba_scores  # noqa: E402


def day(user, date, **kw):
    row = {"user": user, "date": pd.Timestamp(date), "logins": 8, "failures": 0, "off_hours_logins": 0,
           "distinct_hosts": 1, "abroad_logins": 0, "countries": frozenset({"CA"}), "mb_out": 40.0}
    row.update(kw)
    return row


def history(user, n=14, **kw):
    return [day(user, pd.Timestamp("2026-10-01") + pd.Timedelta(days=i), **kw) for i in range(n)]


def test_robust_z_ignores_one_odd_day_in_history():
    hist = np.array([40.0] * 13 + [5000.0])
    assert robust_z(400, hist, floor=25) == pytest.approx((400 - 40) / 25)


def test_robust_z_uses_floor_when_history_is_flat():
    assert robust_z(3, np.zeros(14), floor=1.0) == 3


def test_rules_flag_night_shift_every_day():
    d = pd.DataFrame(history("night", off_hours_logins=6))
    assert rule_alerts(d).alert.all()


def test_ueba_does_not_flag_a_normal_night_for_night_shift():
    rows = history("night", n=15, off_hours_logins=6)
    s = ueba_scores(pd.DataFrame(rows), pd.Timestamp("2026-10-15"))
    assert s.score.iloc[0] == 0


def test_ueba_flags_office_user_doing_lateral_movement():
    rows = history("office") + [day("office", "2026-10-15", distinct_hosts=9)]
    s = ueba_scores(pd.DataFrame(rows), pd.Timestamp("2026-10-15")).iloc[0]
    assert s.score >= 7
    assert s.technique == "T1021 Remote Services"


def test_new_country_is_scored():
    rows = history("sales") + [day("sales", "2026-10-15", countries=frozenset({"CA", "NG"}))]
    s = ueba_scores(pd.DataFrame(rows), pd.Timestamp("2026-10-15")).iloc[0]
    assert s.new_countries == "NG"
    assert s.technique == "T1078 Valid Accounts"


def test_threshold_matches_capacity():
    scores = pd.DataFrame({"date": np.repeat(pd.date_range("2026-10-15", periods=2), 100),
                           "score": np.arange(200, dtype=float)})
    cut = threshold_for_capacity(scores, alerts_per_day=10)
    assert (scores.score >= cut).sum() == 20
