# Direction: turbot/tailpipe-mod-nginx-access-log-detections

## What this product is
A Powerpipe mod, listed on the Powerpipe hub, with detections and a dashboard for Nginx access logs that Tailpipe collects with its Nginx plugin.
- Promised today: the detections in the `access_log_detections` benchmark (SQL injection, cross-site scripting, local file inclusion and remote command execution), the `owasp_top_10_2021` and `mitre_attack_v161` benchmarks that group them, the activity dashboard, and the `database` variable.
- Each detection is one SQL query over Tailpipe's `nginx_access_log` table, and returns the log rows that match.
- A fault: a detection, benchmark or dashboard that an earlier release or the docs promise does not load, fails, or returns wrong rows for log lines it should match or should not match. A feature: a new detection, benchmark, dashboard or variable, however it is worded.
- This repo's code: the mod's `.pp` files, its docs and images, and its CI. The `nginx_access_log` table and its columns are in turbot/tailpipe-plugin-nginx; Powerpipe and Tailpipe are elsewhere.

## Principles
- A detection says what it finds and why it matters, in its title, description and docs, so a person who sees a match knows what to do next.
- A detection matches what it names and as little else as possible: a precise pattern is better than a broad one that floods the results.
- The mod works with the released Powerpipe, Tailpipe and Nginx plugin, never only with a development build.
- Names stay stable: a user's saved command, or link to a benchmark or detection, keeps working.
- The mod keeps the same layout, naming and tags as the other Tailpipe detection mods.

## Not what we're building
- Log collection, or a change to the table's columns: that is the Nginx plugin.
- Alerts, schedules or notifications: Powerpipe and Flowpipe do that.
- Detections for logs other than the Nginx access log: each log source has its own mod.

## Patches we don't want
- A detection made quieter by dropping a case it should match, where the fix is a more precise pattern.
- A renamed benchmark, detection, dashboard or variable that an owner did not ask for.

## Areas
detections, benchmarks, dashboards, variables, docs, CI

## Running issues
- **Adding or removing a top-level benchmark or a variable waits for an owner.** Top-level benchmarks are the ones no
  other benchmark lists as a child: today `access_log_detections`, `owasp_top_10_2021` and `mitre_attack_v161`. A
  variable is a `variable` block, today only `database`. It waits whoever raised the issue, and an owner's go, or taking
  the hold off, lets it run as written. A detection added to, changed in or removed from an existing benchmark passes.
- **Model.** Choose Opus for a new detection or a change to what a detection matches. Choose Sonnet for the rest: docs, titles and descriptions, a fix with a clear cause, and CI.
- **Proof.** Every change shows the `load` check's output. When the issue gives sample log lines, the PR also shows the changed query's rows for them.
