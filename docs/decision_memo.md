# Decision memo: replacing fixed alert rules with behaviour baselines

**To:** CISO and SOC Manager · **From:** Shivam Joshi, Analytics · **Data:** 30 days of synthetic sign-in and transfer logs, 1,500 staff, 14 red-team incidents (portfolio case study)

## Recommendation

Move the SOC's daily queue from fixed rules to **per-person behaviour baselines (UEBA)**, with the alert cut-off set to the team's capacity of 20 alerts a day. Keep the rules running in the background for audit for one quarter.

| | Fixed rules | UEBA baselines |
|---|---|---|
| Alerts a day | 336 | 20 |
| Red-team incidents caught | 12 of 14 | 14 of 14 |
| Incidents the team would actually reach at 20 reviews a day | about 0.7 | 14 |

## Why

The rules judge everyone against one standard. Night-shift staff sign in at night and IT admins touch many machines, so they trip the rules every day. That buries real attacks in 336 alerts a day, far beyond what the team can read.

Baselines judge each person against their own last 14 days. A night-shift sign-in is normal for a night-shift worker; 9 servers in an afternoon is not normal for an accountant. Baselines also catch the two quiet data thefts that stayed under the 500 MB rule.

Each alert names its strongest signal and the matching MITRE ATT&CK technique, so analysts start the investigation with a lead.

## Risks

- **Slow attackers** can drift their own baseline. Add peer-group comparison next quarter.
- **New staff** have no history for 14 days. Score them against their role until then.
- **Synthetic test.** Validate on the next real red-team exercise before retiring the rules.

## Next steps

1. Run UEBA alongside the rules for 4 weeks; compare what each catches.
2. Track weekly: alerts a day, share confirmed as real, time to triage.
3. Add peer-group scoring and review the cut-off monthly against team capacity.
