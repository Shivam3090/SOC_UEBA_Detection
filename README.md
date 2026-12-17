# Security Alert Triage: Behaviour Baselines (UEBA) vs Fixed Rules

**Portfolio case study, synthetic logs.** A 1,500-person Canadian company's security operations centre (SOC) can investigate about **20 alerts a day**. Its fixed rules raise **336 a day**, so real attacks sit unread in the queue. Scoring each person against their own normal behaviour cuts the queue to **20 a day** and catches **all 14** red-team incidents, including the 2 that the rules missed.

**Stack:** Python · pandas · NumPy · robust statistics (median and MAD) · MITRE ATT&CK mapping · pytest · Matplotlib

![Alerts per day](docs/images/alerts_per_day.png)

## The answer

Test period: October 17-30, 14 red-team incidents.

| Method | Alerts a day | Incidents caught | Precision | Caught when the team can review 20 a day |
|---|---|---|---|---|
| Fixed rules | 336.5 | 12 of 14 | 0.25% | **about 0.7** |
| **UEBA baselines** | **20.4** | **14 of 14** | **4.90%** | **14** |

- **The rules' problem is noise, not blind spots.** They do fire on 12 incidents, but those alerts are buried among 336 a day. A team that can work 20 a day would, on average, reach less than one of them.
- **The rules punish normal jobs.** Every night-shift worker trips the "sign-in between 10 pm and 6 am" rule every day (about 100 false alarms per 100 staff), and IT admins trip the "10+ machines" rule (82 per 100). Office staff: 9 per 100.
- **UEBA catches the quiet attacks.** Low-and-slow data theft (250-450 MB, under the 500 MB rule) is invisible to the rules but obvious against an office worker's normal 40 MB a day.
- **Alerts arrive with a lead.** For 12 of 14 caught incidents, the strongest signal named the right MITRE ATT&CK technique.

![Rule false alarms by role](docs/images/rule_false_alarms_by_role.png)

## How it works

```
src/generate.py       30 days of sign-ins (445k) and data transfers (135k) for 1,500 staff in 5 roles,
                      plus 14 red-team incidents (the answer key, used only for scoring)
src/features.py       one row per person per day: sign-ins, failures, off-hours sign-ins,
                      distinct machines, countries, MB sent out
src/detection.py      fixed rules, and UEBA scoring
src/run_detection.py  calibrate, test, compare, charts
```

**UEBA scoring.** For each person and day, every signal is compared with that person's previous 14 days using a robust z-score: (today − median) ÷ MAD. Median and MAD are used instead of mean and standard deviation, so one odd day in the history can't hide the next one. Each signal adds up to 10 points, and a sign-in from a country the person hasn't used in 14 days adds 6. The strongest signal sets the ATT&CK technique on the alert:

| Signal | MITRE ATT&CK |
|---|---|
| Failed sign-ins | T1110 Brute Force |
| Off-hours sign-ins, new country | T1078 Valid Accounts |
| Distinct machines | T1021 Remote Services |
| MB sent out | T1567 Exfiltration Over Web Service |

**Fair test.** The alert cut-off is set on October 15-16, before any attack, to give about 20 alerts a day. It is not tuned on the attack days.

`docs/alert_queue_example.csv` shows one day's queue as an analyst would see it: score, strongest signal, technique, and each signal's contribution.

## Red-team incidents

| Kind | Technique | Count | What the attacker did |
|---|---|---|---|
| Brute force | T1110 | 3 | 25-60 failed sign-ins from Russia overnight |
| Compromised account | T1078 | 4 | Night sign-in from abroad, hops to servers, uploads to mega.nz |
| Lateral movement | T1021 | 3 | 6-9 new servers in an afternoon (under the 10-machine rule) |
| Exfiltration | T1567 | 4 | 250-450 MB to a personal Dropbox (under the 500 MB rule) |

## Run it

```bash
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt

python src/generate.py            # data/raw/, about 20 seconds
python -m pytest -q               # 7 tests
python src/run_detection.py       # about 20 seconds
```

## Limits

- Logs are synthetic, and the attacks are known in advance. Real red-team exercises and labelled incidents would be needed to confirm the numbers.
- A slow attacker who changes behaviour a little each day can shift their own baseline. Comparing each person with their peer group (same role) is the next addition.
- New staff have no 14-day history; they need peer-group scoring until a baseline exists.
