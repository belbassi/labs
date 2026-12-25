# Answer Key (try first!)

- Total alerts: `=COUNTA(Alerts!A2:A)` → 120
- Critical: `=COUNTIF(Alerts!J2:J,"Critical")`
- High: `=COUNTIF(Alerts!J2:J,"High")`
- Alerts today (using the latest date in the sample, 2026-11-23): `=COUNTIFS(Alerts!B2:B,">="&DATE(2026,11,23),Alerts!B2:B,"<"&DATE(2026,11,24))`
- High-severity SSH: `=COUNTIFS(Alerts!F2:F,"TCP",Alerts!G2:G,22,Alerts!J2:J,"High")`

The largest daily volume is **2026-11-20** (22 rows). Category totals depend on the generated sample; use the pivot table rather than guessing. Since counts are not risk scores, explain context, severity, asset importance, and whether events are confirmed or benign before drawing conclusions.
