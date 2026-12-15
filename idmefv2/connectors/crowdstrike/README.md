# CrowdStrike Falcon to IDMEFv2 connector

This connector reads CrowdStrike Falcon detections and sends them to an IDMEFv2 Manager as IDMEFv2 draft-09 messages, over HTTPS as draft-lehmann-idmefv2-https-transport-07 describes.

It has two modes.

- `alerts`, the default, polls the Alerts API v2. Each revision that changes an alert's content becomes one message, which names the previous one in `PredID`.
- `streams` reads `EppDetectionSummaryEvent` events from Event Streams. It reads every event type of the tenant to find them, and its first start reads the retained backlog once. Use `alerts` unless you need the stream.

Delivery is at least once. The connector validates each message against the official draft-09 schema before it sends it. Its cursor does not move past a message until the Manager acknowledges it with a 2xx or the message goes to the dead-letter log. After a crash or a halt, the Manager can receive a message twice, with the same `ID`.

CrowdStrike can update an alert without changing any field the connector maps. The connector sends nothing for such a revision. Set `suppress_noop_updates = false` to send every revision.

## Configuration

Create a CrowdStrike API client with the scope `Alerts: READ` for `alerts` mode, or `Event streams: READ` for `streams` mode. The connector needs no other scope.

Credentials come only from the environment. The connector refuses to start if the configuration file contains a `client_id`, `client_secret` or `password` key.

| Variable | Value |
|---|---|
| `FALCON_CLIENT_ID` | The API client ID. Required. |
| `FALCON_CLIENT_SECRET` | The API client secret. Required. |
| `FALCON_BASE_URL` | The API base URL of the tenant's cloud, for example `https://api.eu-1.crowdstrike.com`. Required. |
| `IDMEFV2_TLS_KEY_PASSWORD` | The password of an encrypted `[idmefv2] key`. |
| `IDMEFV2_PASSWORD` | The Basic authentication password for `[idmefv2] login`. |

Start from [crowdstrike-idmefv2.sample.conf](./crowdstrike-idmefv2.sample.conf), which documents each key. Put each comment on its own line, because `configparser` keeps an inline comment as part of the value. Set at least these keys:

- `[idmefv2] url`, and `cert`, `key` and `ca` for mutual TLS 1.3.
- `[crowdstrike] state_dir`.
- `[crowdstrike] start` in `alerts` mode, for the first run: `now`, or an RFC 3339 UTC time.
- `[crowdstrike] app_id` in `streams` mode. Give each running connector its own.

The connector checks the configuration at startup. If a variable is missing, a value is out of range, a key belongs to the other mode, or the schema rejects a value the converter can emit, it logs CRITICAL and exits with code 1.

No log line contains a secret or a token. From INFO up, a log line names an alert by the first 16 hex digits of the SHA-256 of its `composite_id`. To get that reference, run `printf %s "$composite_id" | sha256sum | cut -c1-16`.

## Running

```sh
export FALCON_CLIENT_ID=... FALCON_CLIENT_SECRET=... FALCON_BASE_URL=https://api.eu-1.crowdstrike.com
python3 -m idmefv2.connectors.crowdstrike -c /etc/idmefv2-crowdstrike.conf
```

SIGTERM and SIGINT stop the connector after it commits the current batch.

| Exit code | Meaning |
|---|---|
| 0 | SIGTERM or SIGINT stopped the connector, or a command finished. |
| 1 | The connector refused to start, or failed. |
| 2 | The command line is wrong. |
| 3 | The connector halted after too many dead letters. See [Dead letters](#dead-letters). |
| 4 | The CrowdStrike API refused the credentials or the scope, with a 401 or a 403. The CRITICAL line names the call. Fix the API client or the `FALCON_*` variables, then start the connector again. |

Under systemd, do not restart after exit codes 3 and 4:

```ini
[Service]
ExecStart=/usr/bin/python3 -m idmefv2.connectors.crowdstrike -c /etc/idmefv2-crowdstrike.conf
EnvironmentFile=/etc/idmefv2-crowdstrike.env
Restart=on-failure
RestartPreventExitStatus=3 4
```

Docker and Kubernetes restart policies cannot exclude an exit code. A container that exits with code 3 or 4 restarts and exits the same way again without sending anything, so stop it until you fix the cause.

## Dead letters

The connector writes a message to `deadletter.jsonl` when the Manager rejects it with a 4xx other than 408 and 429, or when its conversion or its schema validation fails. The cursor then moves on. After a fix, run the connector with `--replay-dead-letters` to send the letters again. It keeps the letters that fail again.

The connector halts when the last `deadletter_window` delivered or dead-lettered records hold `deadletter_limit` dead letters, 25 of 50 by default. A burst of dead letters usually means that the alert format changed. The connector commits nothing of the current batch, writes a halt row in its state and exits with code 3. Every later start exits with code 3 until you clear the halt.

1. Fix the cause, for example by upgrading the connector.
2. Run the connector with `--clear-halt`, with the same configuration and environment.
3. Optionally, run it with `--replay-dead-letters`.
4. Start the connector.

The connector fetches the halted batch again, so the Manager can receive some of its messages twice.

## State directory

`state_dir` holds `state.sqlite`, with the cursor, the last revision of each alert and the halt row. It also holds `deadletter.jsonl` and a `lock` file that stops a second instance. Back up the directory as a whole. Without it, the connector starts again from `start`.

The directory holds tenant data, because each dead letter keeps its raw alert. The connector sets mode 0700 on the directory and 0600 on `deadletter.jsonl`. Keep it out of unencrypted backups, and delete dead letters by hand once you have reviewed them.

One state directory serves one mode. To switch modes, give the connector a new `state_dir`. Do not run both modes on one tenant, because the Manager would receive each detection twice, under two IDs.

To move a cursor by hand, stop the connector and run this command:

```sh
sqlite3 state_dir/state.sqlite "UPDATE cursors SET position = 'VALUE' WHERE scope = 'SCOPE'"
```

In `alerts` mode, `SCOPE` is `alerts` and `VALUE` is the time that the stall ERROR names. In `streams` mode, `SCOPE` is `stream:<partition>` and `VALUE` is the offset before the first one you want, for example after the feed reset its offsets.

## Concerto

To send to Concerto SIEM, set these keys:

```ini
[idmefv2]
url = http://127.0.0.1:4690/
concerto_compat = true

[crowdstrike]
emit_pred_id = false
suppress_noop_updates = true
```

Port 4690 is the HTTP input of Concerto's Logstash. Concerto serves plain HTTP with no client authentication. `concerto_compat = true` accepts that, which does not conform to the TLS 1.3 and mutual authentication of transport-07, and the connector logs a WARNING at startup. Use it only on a trusted network.

Concerto answers 200 when Logstash queues the message, before it stores it. The connector does not send again a message that Concerto loses after that.

Concerto at `a865c37` matches each `PredID` against the analyzed `ID` field. One `PredID` then marks `Obsolete` every stored alert whose `ID` shares a hyphen-separated group with it, not only the predecessor. With `emit_pred_id = false`, Concerto stores each revision as its own document, and the revisions of one alert share `AltNames`, which holds the alert's `composite_id`. The connector logs a WARNING when `concerto_compat` and `emit_pred_id` are both true.

## Limits

- The connector speaks HTTP/1.1 only, where transport-07 recommends HTTP/2. It does not sign messages.
- A stream message has no `Status`. Its `Priority` comes from `event.Severity`, whose scale is not verified.
- If more than 10,000 alert updates share one millisecond, the cursor stalls. The connector then logs an ERROR that gives the cursor value to store by hand, as [State directory](#state-directory) shows.
- A `TODO(verify)` comment in the code marks each fact that no source has settled.

## Tests

```sh
python3 -m pytest idmefv2/connectors/crowdstrike
```
