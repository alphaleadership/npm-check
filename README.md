# npm-scan

Monitors newly published npm package versions and flags publishes that **introduce** a `preinstall`or `postinstall` script. These lifecycle scripts can pose security risks, as they execute automatically during package installation and may be introduced in updates without users noticing.

The tool uses npm's replicate database (`replicate.npmjs.com`) to track changes, then fetches full package metadata from the registry to compare scripts between versions.

## Configuration

The application is configured using environment variables. You can set them in your shell, or by creating a`.env`file in the root of the project.

| Variable              | Description                                                                                                | Default                             |
| --------------------- | ---------------------------------------------------------------------------------------------------------- | ----------------------------------- |
|`NPM_REPLICATE_DB_URL`| The URL of the npm replicate database.                                                                     |`https://replicate.npmjs.com/`   |
|`NPM_CHANGES_URL`     | The URL of the npm`_changes`feed.                                                                        |`https://replicate.npmjs.com/_changes`|
|`NPM_REGISTRY_URL`    | The URL of the npm registry.                                                                               |`https://registry.npmjs.org/`     |
|`MAX_CONCURRENCY`     | The maximum number of packages to process concurrently.                                                    |`10`                              |
|`CHANGES_LIMIT`       | The maximum number of changes to fetch per request.                                                        |`200`                             |
|`POLL_MS`             | The polling interval in milliseconds.                                                                      |`1500`                            |
|`TELEGRAM_BOT_TOKEN`  | Your Telegram bot token.                                                                                   |``                               |
|`TELEGRAM_CHAT_ID`    | The ID of the Telegram chat to send notifications to.                                                      |``                               |
|`DISCORD_WEBHOOK_URL` | The URL of the Discord webhook to send notifications to.                                                   |``                               |
|`GITHUB_TOKEN`        | Your GitHub personal access token with`public_repo`scope. Used for creating issues.                      |``                               |

## Suspicion Score

To reduce noise and focus on the most dangerous changes, each detected script is assigned a **Suspicion Score**. The score is computed from a rule list in `src/lib/suspicion.ts` (regex + points); word-boundary matching is used to avoid false positives (e.g. `whoami` inside `mywhoami`, `env` inside `environment`).

- **Extreme Risk (+12 to +15)**: Piping downloads into a shell (`curl … | sh`), reverse shells (`nc -e`, `bash -i >& /dev/tcp/…`), encoded PowerShell (`-enc`/`iex`).
- **High Risk (+8 to +12)**: `curl`/`wget` (with `-d` payload = exfiltration, +10), hardcoded IPs, suspicious TLDs, LOLBAS binaries (`mshta`, `certutil -urlcache`, `rundll32`, `msbuild`), sensitive files (`/etc/shadow`, `.ssh/`, `.aws/credentials`, `.npmrc`, shell history), cloud secret access, persistence (`crontab`, `systemctl enable`).
- **Medium Risk (+4 to +6)**: Inline interpreters (`node -e`, `python -c`, `perl -e`…), `eval(`/`exec(`, command substitution `$(…)`, `base64 -d`, destructive `rm -rf /`, `chmod +x`.
- **Low Risk (+2 to +3)**: Reconnaissance with word boundaries (`whoami`, `hostname`, `uname`, `id -u`, `ping`, `nslookup`/`dig`).

All lifecycle scripts are compared (`preinstall`, `postinstall`, but also `install`, `prepare`, `prepublishOnly`, `prebuild`, …), and the "previous" version used for the diff is the one **published immediately before** the latest one (by publish date), falling back to the previous semver.

### Local HTML report

Run `npm run report` to regenerate `docs/index.html` from `docs/db.json` (findings table with scores, script content, targeted env vars, issue status).

### Notification Threshold

- **Telegram & Discord**: Receive all alerts regardless of the score.
- **GitHub Issues**: Only triggered if the score is **10 or higher** (extremely suspect).

## Usage

It is recommended to run this application with a process manager like PM2.

1.  Clone the repository.
2.  Install dependencies with`npm install`.
3.  Copy`.env.example`to`.env`and fill in the values.
4.  Start the application with`pm2 startOrReload ecosystem.config.cjs --env production`.
5.  Save the PM2 process list with`pm2 save`.

## Hall of Fame

Malicious packages are screened and reported by myself. This project has led to the following results as of January 20th, 2026:

- **20 packages** have been reported
- **19 packages** has been removed
- **192 ultra suspect packages** have been detected by the suspicion score system

Including at least 6 instances of live malware:

<img width="363" height="150" alt="image" src="https://github.com/user-attachments/assets/f3d6822e-5aac-4600-a7ec-7a2c63112ea8" />

## Author

**Daniel Lockyer** <hi@daniellockyer.com>

[GitHub Sponsors](https://github.com/sponsors/daniellockyer)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
