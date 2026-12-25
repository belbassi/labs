# Exercises

## 1. Make the event log readable
- Freeze row 1; turn on a filter; format `timestamp_utc` as date/time.
- Resize columns so headers and values are readable.
- Sort newest to oldest, then restore oldest to newest.

**Check:** all 120 alert rows remain, and the header stays visible while scrolling.

## 2. Add an at-a-glance KPI area
Create a new tab named **Dashboard**. Add labels for Total alerts, Critical, High, and Alerts today. Use formulas referencing the `Alerts` tab.

**Hint:** `COUNTA`, `COUNTIF`, and `COUNTIFS` are enough. Severity labels are in column J; timestamps are in column B.

## 3. Build two pivot tables
On Dashboard (or a separate **Pivots** tab), create: (a) alert count by severity label, and (b) alert count by category and severity. Sort severity in a useful order.

**Check:** the first pivot totals 120.

## 4. Visualize the signals
Create a column/bar chart for alert count by category and a line chart for alert volume by day. Add clear titles and axis labels. Avoid 3-D charts.

## 5. Add analyst-friendly controls
Add a slicer or filter control for `severity_label` and `sensor`. Apply conditional formatting so Critical is visually prominent and Low is muted.

## 6. Compose the dashboard
Arrange KPI cards across the top, category/severity chart on the left, daily trend on the right, and a short “What stands out?” note below. Keep the raw log on its own tab.

**Analyst questions:** Which categories dominate? Which date has the largest alert volume? What changes when you filter to Critical and High?

## Stretch
Use `COUNTIFS` to count High-severity SSH alerts. Add a chart showing severity distribution. Write one sentence explaining why an alert count alone is not the same as incident impact.
