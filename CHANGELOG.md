# Changelog


## v1.5.3 - 2026-12-09
### CHANGED:
- Docs: agents run farm release after a task and the allowed service restarts


## v1.5.2 - 2026-12-06
### CHANGED:
- Docs: farm release now builds; drop the separate farm build step


## v1.5.1 - 2026-11-28
### CHANGED:
- Run farm init from the live CLI release
- Start Tracker's Python units through scripts/live_python.sh


## v1.5.0 - 2026-11-27
### CHANGED:
- Run Tracker from /opt/farm/tracker/current


## v1.4.3 - 2026-11-27
### CHANGED:
- Use the shared Farm sign-in from @noiseflood/auth 0.8.0


## v1.4.2 - 2026-11-27
### CHANGED:
- Reinstall npm dependencies at release when they are stale


## v1.4.1 - 2026-11-27
### CHANGED:
- Update shared authentication to 0.7.0


## v1.4.0 - 2026-11-27
### CHANGED:
- Count sign-in attempts per visitor behind the Cloudflare tunnel


## v1.3.1 - 2026-11-26
### CHANGED:
- Retry the WAL switch when two services open the database together


## v1.3.0 - 2026-11-26
### CHANGED:
- Sign in through Farm (id.noiseflood.farm) instead of a password form


## v1.2.3 - 2026-10-27
### CHANGED:
- Update alias path in farm.json


## v1.2.2 - 2026-10-25
### CHANGED:
- Route Tracker authorization through local Farm transport


## v1.2.1 - 2026-10-24
### CHANGED:
- Update gitignore


## v1.2.0 - 2026-10-24
### CHANGED:
- Document global Farm state ignores and todo initialization


## v1.1.0 - 2026-10-24
### CHANGED:
- Add Tracker web workspace and repository TODO synchronization


## v1.0.1 - 2026-10-22
### CHANGED:
- Identify Tracker authorization requests to Farm edge


## v1.0.0 - 2026-10-22
### CHANGED:
- Version bump

