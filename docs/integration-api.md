# Integration API guide

The integration API lets scripts, CI, other software and AI assistants drive a BACnet Tool Box connection:
connect, discover, read, write, subscribe to COV, decode frames and follow events, analyze captures and live
traffic, and run simulated devices and emulated sites to test against. It is HTTP + JSON under
`/api/v1`, described by an OpenAPI 3.1 document at `/api/v1/openapi.json`, with the same operations offered to
assistants as MCP tools.

- [Starting it](#starting-it)
- [Safety](#safety)
- [Requests and answers](#requests-and-answers)
- [Endpoints](#endpoints)
- [Events](#events)
- [AI assistants (MCP)](#ai-assistants-mcp)
- [Python and CI](#python-and-ci)
- [Troubleshooting](#troubleshooting)

## Starting it

| Where | How | Connection |
|-------|-----|------------|
| The app | API tab → Start API | The window's: what a script connects and discovers shows in the network map, and the tab lists the clients |
| Headless | `bactb serve` | Its own; `--connect` with the usual datalink options, or a client connects over B/IP with `POST /connection` |
| An assistant | `bactb mcp` | Its own, over stdio (no network port) |

```powershell
bactb serve --connect -i 127.0.0.1                     # read only
bactb serve --connect -i 192.168.1.20 --allow-writes   # writes, relinquish and COV, with an audit file
```

`bactb serve` prints the address and a token that is new each start (or uses `BACTB_API_TOKEN`). In the app,
**Copy token** and **Copy address** are on the API tab.

## Safety

The API follows the same rules as the window and the CLI.

- **Off by default.** Nothing listens until you start it. The app's status bar shows it is on, at which level, and
  how many clients there are.
- **This PC only** unless you say otherwise. It listens on 127.0.0.1. Any other address (`--listen`, or an interface
  on the API tab) is served only over TLS. The certificate is yours (`--api-cert`) or made in memory for the run, and
  its fingerprint is printed for clients to pin.
- **A token on every request** (`Authorization: Bearer <token>`). It lives in memory only and is never written to a
  file or a log.
- **Levels**, chosen by whoever starts it. A client can never raise them.

  | Level | Allows | Start with |
  |-------|--------|------------|
  | read (default) | status, networks, connect over B/IP, discover, read, ReadRange, Who-Has, listening for Who-Am-I, inventory, EDE export, soak tests, test sequences that only read, analyzing captures and listening to live sources, decode, events | — |
  | write | also WriteProperty, relinquish, COV subscriptions (also in soak tests and sequences), the compliance check, CreateObject, and setting the clock of or sending a text message to one device | `--allow-writes`, or "Read and write" on the API tab |
  | device control | also DeviceCommunicationControl, ReinitializeDevice, backup, restore, writing a file, tests that write or use DCC, DeleteObject, You-Are, and every broadcast (the time or a text message to every device); each request must carry `"confirm": true` (`?confirm=true` on a DELETE) | `--allow-device-control` |

- **The person at the app decides.** In the app, every write or device-control request opens the usual confirm
  dialog, unless you tick "Allow changes without asking (until the app closes)". If you refuse, the client gets 403.
- **Everything is on record.** Every change a client asks for is written to the log as `API (client): action`, and to
  an audit file of JSON lines: time, client, address, level, action and outcome (ok, refused, failed). That includes
  the ones that were refused or failed. A backup, restore, file write or test gets a second
  line with how its job ended.
  Passwords and the token are never written.
- **Nothing is picked for you.** A client must name the interface. "All interfaces" is refused when the PC has
  several networks, exactly as the window's Connect does.
- **The bus is protected.** Only one request per device is in flight, with at most 8 in total (1 on MS/TP), so a busy
  script cannot flood a trunk.

## Requests and answers

**Names a client can use:**
- Objects: `av:1`, `analog-value,1` or `2:1`.
- Properties: `present-value`, `pv` or `85`.
- Escape them in URLs (`av%3A1`); most HTTP libraries do this for you.

**Values come with their BACnet type:**

```json
{ "property": "present-value", "values": [ { "type": "real", "value": 21.5, "text": "21.5" } ] }
```

- To write, send a JSON number, string, true/false or null in the CLI's text form (`21.5`, `active`, `null`).
- Add `"type"` when the value alone is ambiguous: `{ "value": 3, "type": "enumerated", "priority": 8 }`.

**A BACnet error is data, not an HTTP error.** When a device answers a read with an error, the answer is 200 with
`"error": { "class": "property", "code": "unknown-property" }`.

**Errors** are `{ "status", "error", "bacnet"? }`:

| Status | Meaning |
|--------|---------|
| 400 | Bad input |
| 401 | No token or a wrong one |
| 403 | Above the server's level, or refused by the person at the app |
| 404 | Unknown device or job (discover first) |
| 409 | Not connected, already connected, or busy |
| 502 | The device refused |
| 504 | No answer |

**Long operations** (discover, backup, restore, tests and others) answer 202 with a job.
- Poll `GET /jobs/{id}` until `state` is `succeeded`, `failed` or `cancelled`, or watch `job` events.
- `DELETE /jobs/{id}` cancels a job.

## Endpoints

All paths are under `/api/v1`. The OpenAPI document has the full schemas.

| Method and path | What | Level |
|-----------------|------|-------|
| `GET /status` | Version, level, connection, devices heard | read |
| `GET /networks` | This PC's networks, to name an interface | read |
| `POST /connection` | Connect over B/IP: `{ "interface", "port", "bbmd" }` | read |
| `DELETE /connection` | Disconnect (COV subscriptions are cancelled first) | read |
| `POST /discover` | Who-Is as a job: `{ "seconds", "low", "high", "address", "network" }`; `network` (65535: all) asks the devices behind a router, the one at `address` or any | read |
| `GET /devices`, `GET /devices/{i}` | Devices heard; one device's main properties | read |
| `GET /devices/{i}/objects[?names=false]` | Object list | read |
| `GET /devices/{i}/objects/{obj}/properties[/{prop}][?index=]` | All properties, or one | read |
| `PUT /devices/{i}/objects/{obj}/properties/{prop}` | WriteProperty: `{ "value", "type", "priority", "index" }` | write |
| `DELETE /devices/{i}/objects/{obj}/properties/{prop}?priority=` | Relinquish | write |
| `GET /subscriptions` | The API's own COV subscriptions | read |
| `POST /subscriptions` | Subscribe: `{ "device", "object", "property", "increment", "lifetime", "confirmed" }` | write |
| `DELETE /subscriptions/{id}` | Cancel one | write |
| `POST /devices/{i}/communication-control` | `{ "state": "disable", "minutes": 5, "password", "confirm": true }` | device control |
| `POST /devices/{i}/reinitialize` | `{ "state": "warmstart", "password", "confirm": true }` | device control |
| `GET /devices/{i}/objects/{obj}/properties/{prop}/range` | ReadRange: whole list, or `?position=`, `?sequence=` or `?time=` with `&count=` (negative reads backwards); a trend log's records come one per item | read |
| `POST /who-has` | Who-Has as a job: `{ "object": "av:1" }` or `{ "name": "Zone temp" }`, with `low`, `high`, `seconds`, `address` | read |
| `POST /devices/{i}/time-sync` | TimeSynchronization: `{ "time": "2030-01-02T03:04:05", "utc": false }` (default now) | write |
| `POST /devices/{i}/objects` | CreateObject: `{ "type": "analog-value", "instance", "name", "values": { "units": "degrees-celsius", "present-value": 21.5 } }`; 201 with the new object | write |
| `POST /devices/{i}/text-message` | `{ "message", "urgent", "class": 3 or "text", "confirmed": true }` | write |
| `DELETE /devices/{i}/objects/{obj}?confirm=true` | DeleteObject | device control |
| `POST /time-sync` | The time to every device: `{ "time", "utc", "network", "confirm": true }` | device control |
| `POST /text-message` | A text message to every device: `{ "message", "urgent", "class", "network", "confirm": true }` | device control |
| `POST /who-am-i` | Listen for devices without an instance, as a job: `{ "seconds": 10 }`; nothing is sent | read |
| `POST /you-are` | Give a device heard by `/who-am-i` its instance: `{ "serial", "instance", "confirm": true }`; refused if the instance already answers, then waits for the I-Am | device control |
| `GET /devices/{i}/audit-logs` | The device's Audit Log objects | read |
| `POST /devices/{i}/audit-logs/query` | AuditLogQuery: `{ "log": "al:1", "object", "property", "priority", "operations": ["write"], "successful": true, "start", "count": 100 }`, or by source with `"sourceDevice"` or `"sourceAddress"`; answers `records`, `complete` and `next` | read |
| `POST /audit-notifications/listen` | Listen for audit notifications sent to this computer, as a job: `{ "seconds": 10 }`; each is also an `audit` event | read |
| `GET /devices/{i}/events` | GetEventInformation: objects with an active or unacknowledged event | read |
| `GET /devices/{i}/alarm-summary` | GetAlarmSummary (older devices) | read |
| `POST /devices/{i}/enrollments` | GetEnrollmentSummary: `{ "acknowledgment": "not-acked", "state", "eventType", "priorityLow", "priorityHigh", "notificationClass", "recipientDevice" or "recipientAddress" with "process" }` | read |
| `GET /devices/{i}/enrollments/{obj}` | An Event Enrollment's algorithm, monitored property, state and limits | read |
| `POST /devices/{i}/objects/{obj}/acknowledge` | AcknowledgeAlarm: `{ "transition": "to-offnormal", "source": "night shift" }` (default the first unacknowledged, as the client's name) | write |
| `GET /devices/{i}/notification-classes/{nc}/recipients` | A Notification Class's Recipient_List | read |
| `POST /devices/{i}/notification-classes/{nc}/recipients` | Add this PC: `{ "confirmed": true, "process" }`; removed again on disconnect or when the API stops | write |
| `DELETE /devices/{i}/notification-classes/{nc}/recipients[?process=]` | Remove this PC's entry for one process, or all of them | write |
| `GET /devices/{i}/schedules/{obj}` | A Schedule's week (Monday first), exceptions, default, effective period, present value and value type | read |
| `GET /devices/{i}/calendars/{obj}` | A Calendar's dates, ranges and week-n-day patterns | read |
| `GET /devices/{i}/trend-logs/{obj}/records` | Trend log records: `?count=1000` (at most 100000), `&newest=true` for the latest, `&format=csv` | read |
| `PUT /devices/{i}/schedules/{obj}/weekly` | Replace the week: `{ "weekly": [7 days] }` | write |
| `PUT /devices/{i}/schedules/{obj}/exceptions` | Replace the exceptions: `{ "exceptions": [...] }` | write |
| `PUT /devices/{i}/calendars/{obj}/dates` | Replace the dates: `{ "dates": [...] }` | write |
| `GET /devices/{i}/files` | File objects: name, access, size, type, and whether each is a configuration file | read |
| `GET /devices/{i}/files/{obj}[?format=raw]` | A file's contents as base64, with the text when it is text; `raw` for the octets | read |
| `PUT /devices/{i}/files/{obj}` | Replace a file's contents, as a job: one of `"text"`, `"data"` (base64) or `"records"` (base64 each), with `"confirm": true` | device control |
| `POST /devices/{i}/backup` | Back up, as a job: `{ "password", "confirm": true }`; the result is the backup | device control |
| `POST /devices/{i}/restore` | Restore, as a job: `{ "backup" or "backupJob", "password", "otherDevice", "confirm": true }` | device control |
| `POST /inventory` | Details of every device heard, as a job: `{ "low", "high", "previous" or "previousJob" }`; with an earlier inventory the result lists the `changes` | read |
| `GET /devices/{i}/ede[?project=]` | The point list as an EDE file | read |
| `POST /devices/{i}/compliance` | Compliance check, as a job: `{ "maxObjects", "wait", "pics", "ede" }` (the last two are the text of those files); with `"writeTests"` (and `"testObject"`) or `"dccTest"` (and `"password"`) it needs `"confirm": true` | write; device control with `writeTests` or `dccTest` |
| `POST /devices/{i}/test-sequence` | Test sequence, as a job: `{ "sequence" or "yaml", "variables" }`, with `"confirm": true` when it has write steps | read; write with `waitCov` steps; device control with `write` steps |
| `POST /devices/{i}/soak` | Soak test, as a job: `{ "duration": "10m", "interval": "1s", "points": ["av:1"], "cov": ["av:1"], "minSuccess": 0.99 }` | read; write with `cov` |
| `GET /jobs/{id}/report[?format=]` | A finished job's report. Tests: `junit` (default), `html`, `pdf`; soak also `csv`; inventory: `csv` (default), `xlsx`; analyzer: `html` (default), `pdf` | read |
| `GET /simulators`, `GET /simulators/{id}` | Simulated devices the API runs; one with its last 50 log lines | read |
| `POST /simulators` | Start one: `{ "interface": "127.0.0.1", "port", "instance", "name", "objects": "ai:2,av:1" or "profile" or "emulation", "replay", "faults", "ipFaults", "confirm" }`; 201 | read on 127.0.0.1; device control elsewhere |
| `GET /simulators/{id}/profile` | The profile it runs, with its faults now; never a password or a script | read |
| `PUT /simulators/{id}/faults` | `{ "faults": [...], "ipFaults", "offline", "iamMaxApdu", "iamSegmentation" }` | as it was started |
| `PUT /simulators/{id}/objects/{obj}/properties/{prop}` | Set a value inside it: `{ "value", "type" }` | as it was started |
| `DELETE /simulators/{id}` | Stop it | as it was started |
| `GET /sites`, `GET /sites/{id}` | Emulated sites the API runs; one with its log | read |
| `POST /sites` | Start one: `{ "interface", "site": {site.json}, "profiles": { "name": {profile} }, "confirm" }`; 201 | read on 127.0.0.1; device control elsewhere |
| `PUT /sites/{id}/devices/{i}/objects/{obj}/properties/{prop}` | Set a value inside one of its devices | as it was started |
| `DELETE /sites/{id}` | Stop it | as it was started |
| `GET /analyzers/sources` | This PC's capture interfaces and serial ports, to name a source; opens none | read |
| `POST /analyzers` | Analyze a capture, as a job: `{ "kind": "ip" or "mstp", "file" (base64), "name", "baud" }`; or listen: `{ "kind", "source", "duration": "10m", "name", "baud", "filter" }` | read |
| `GET /analyzers`, `GET /analyzers/{id}` | The last 8 analyses; one with its findings and statistics, so far for a live one | read |
| `GET /analyzers/{id}/transactions` | Its requests with outcome, latency and retries: `?problems=true`, `&server=`, `&offset=`, `&limit=` (default 1000) | read |
| `DELETE /analyzers/{id}` | Stop it if it runs, and forget its results | read |
| `POST /decode` | Decode a frame: `{ "hex": "810a…" }` | read |
| `GET /jobs`, `GET /jobs/{id}`, `DELETE /jobs/{id}` | Jobs | read |
| `GET /events` | Server-Sent Events | read |
| `POST /mcp`, `DELETE /mcp` | MCP for assistants | as the tool |

### Managing devices

Time sync, objects, text messages and new devices follow the same levels as the app's **Device** tab and `bactb`'s
management commands (see the README). For example, at the write level:

```powershell
$h = @{ Authorization = "Bearer $env:BACTB_API_TOKEN" }
$b = "http://127.0.0.1:47880/api/v1"
Invoke-RestMethod "$b/devices/1234/objects" -Method Post -Headers $h -ContentType application/json `
  -Body '{"type":"analog-value","name":"Spare setpoint","values":{"units":"degrees-celsius","present-value":21.5}}'
Invoke-RestMethod "$b/devices/1234/objects/tl:1/properties/log-buffer/range?position=1&count=20" -Headers $h
```

- **Times** are ISO 8601. Without an offset a time is sent as written: local time, or UTC with `"utc": true`. With an
  offset or `Z` it is converted first.
- **Initial values** are an object by property name, or the CLI's text form `"units=degrees-celsius; pv=21.5"`.
  Unit and state names work as in the CLI. The audit file shows them as sent.
- **Broadcasts are separate routes.** `POST /time-sync` and `POST /text-message` reach every device (or one network
  with `"network"`), so they need device control and `"confirm": true`. The per-device routes never broadcast.
- **New devices.** `POST /who-am-i` only listens. It remembers each device by its serial number, which is what
  `POST /you-are` takes. The answer's `answered` says whether the device sent I-Am with its new instance.

### Audit logs

A device with an Audit Log object records who changed what: writes, creates, deletes, DCC, reinitialize and more,
each with its result. These routes only read it, at the read level, like the app's **Audit** tab and `bactb audit`.
(The API's own audit file, which records changes made through the API, is a different thing.)

```powershell
Invoke-RestMethod "$b/devices/1234/audit-logs" -Headers $h
Invoke-RestMethod "$b/devices/1234/audit-logs/query" -Method Post -Headers $h -ContentType application/json `
  -Body '{"object":"av:1","operations":["write"],"successful":true,"count":50}'
```

- **By target or by source.** By default the query asks for changes made to the device queried (`"target"` names
  another device the log covers). Give `"sourceDevice"` or `"sourceAddress"` to ask instead for changes that device or
  address requested; `property` and `priority` are for queries by target.
- **Records** come oldest first, in the Audit tab's columns: `sequence`, `time` (as the device recorded it),
  `operation`, `targetDevice`, `target`, `value`, `previous`, `source`, `result` and `comment`. A refused or failed
  change has `"failed": true`. `text` is the whole record.
- **Paging.** `count` is at most 1000. When `complete` is false, send the same query again with `"start"` set to
  `next`.
- **Notifications.** `POST /audit-notifications/listen` hears audit notifications that devices send to this
  computer. Confirmed ones are acknowledged; nothing else is sent. Only one listen runs at a time.

### Alarms and events

The same as the app's **Alarms** tab. Reading what is in alarm needs only the read level; acknowledging and changing a
Recipient_List need writes.

```powershell
Invoke-RestMethod "$b/devices/1234/events" -Headers $h
Invoke-RestMethod "$b/devices/1234/notification-classes/nc:1/recipients" -Method Post -Headers $h `
  -ContentType application/json -Body '{"confirmed":true}'
Invoke-RestMethod "$b/devices/1234/objects/av:1/acknowledge" -Method Post -Headers $h `
  -ContentType application/json -Body '{"source":"night shift"}'
```

- **Events.** Each object in `GET /events` (the route, not the stream) has its `state`, `notifyType`, the time and
  priority of each transition (`transitions`) and the ones still `unacknowledged`. Devices that do not support
  GetEventInformation may answer `alarm-summary`.
- **Notifications** reach this computer once it is in a Notification Class's Recipient_List. The session listens
  for them all the time it is connected, acknowledges confirmed ones at the protocol level (that is not
  AcknowledgeAlarm) and passes each on as an `event` event. The app's Alarms tab and the API share that one
  listener, so each notification is seen by both.
- **Recipient_List entries.** `POST …/recipients` adds this PC for every day and every transition, with a process id
  of the API's own, so it does not clash with the Alarms tab's entry. The session removes the entries it added when
  it disconnects or the API stops; if that fails (the device is gone) the log says so and you remove them by hand.
  `DELETE` without `process` removes every entry for this PC, including ones added by the app or someone else from
  this PC.
- **Acknowledging** uses the transition's own time stamp from the device, as the standard requires, and records
  `source` in the device and the audit file. 409 means there is nothing to acknowledge, or the object has made a
  newer transition since: read the events again. The device then tells its recipients with an `event` whose
  `notifyType` is `ack-notification`; it has no `fromState`.

### Schedules and trends

The same as the app's **Schedule** and **Trend** tabs. Reading needs the read level; changing a schedule or a
calendar needs writes.

```powershell
Invoke-RestMethod "$b/devices/1234/schedules/sch:1" -Headers $h
Invoke-RestMethod "$b/devices/1234/trend-logs/tl:1/records?count=500&newest=true&format=csv" -Headers $h -OutFile zone.csv
Invoke-RestMethod "$b/devices/1234/calendars/cal:1/dates" -Method Put -Headers $h -ContentType application/json `
  -Body '{"dates":[{"date":"2027-01-01"},{"from":"2027-12-24","to":"2027-12-31"},{"date":"*-07-04"}]}'
```

- **Read, change, write back.** Each `PUT` takes the shape the matching `GET` returns, so a script can read a
  schedule, change one day and send `weekly` back. BACnet has no way to change one entry, so each `PUT` replaces
  the whole list. To add a holiday, read the dates, add one and send them all.
- **The week** is 7 days, Monday first, or named with `"day"` in any order. Each entry is a `time` (`HH:mm`) and a
  `value`.
- **Values** are `null` (relinquish: the schedule falls back to the next entry or its default), a number,
  `true`/`false`, the CLI's text (`active`), or the API's own `{type, value, text}`. They are read as the schedule's
  own type, taken from its entries, its default or its present value; `"valueType"` overrides that.
- **Exceptions** each have one of `date`, `from` and `to`, `weekNDay` or `calendar` (`cal:1`), a `priority` from 1
  (highest) to 16 (the default), and `entries`. An empty list removes them all.
- **Dates** are `yyyy-MM-dd`, or a pattern with `*` for any year, month or day: `*-12-25` is every Christmas Day,
  `*-*-last` the last day of every month; `odd` and `even` work for months and days, and `(Mon)` after the date
  names a day of the week. Dates are read back the same way, so a pattern stays a pattern. `weekNDay` is
  `{ "month", "week", "day" }`: month 1–12 (13 odd, 14 even), week 1–5 (6 is the last 7 days), day 1 (Monday)–7;
  255 means any.
- **Changes are recorded in full.** The app's dialog and the audit file show the old and new contents, so a mistake
  can be put back by hand.
- **Trend logs** are read by ReadRange in chunks, oldest first; with `newest=true` the last `count` records are
  read, when the log reports its Record_Count. Times are the device's local time, as it recorded them, with no offset.
  `format=csv` gives the Trend tab's CSV.

### Files, backup and restore

The same as the app's **Files** tab, `bactb file`, `bactb backup` and `bactb restore`. Listing and reading files need
the read level. The rest need device control and `"confirm": true`.

```powershell
Invoke-RestMethod "$b/devices/1234/files" -Headers $h
$job = Invoke-RestMethod "$b/devices/1234/backup" -Method Post -Headers $h -ContentType application/json -Body '{"confirm":true}'
Invoke-RestMethod "$b/jobs/$($job.id)" -Headers $h     # until state is succeeded; result is the backup
Invoke-RestMethod "$b/devices/1234/restore" -Method Post -Headers $h -ContentType application/json `
  -Body "{`"backupJob`":`"$($job.id)`",`"confirm`":true}"
```

- **A backup only reads, but it is not harmless.** It starts with ReinitializeDevice start-backup, and many devices
  stop their control program until end-backup. That is why it needs device control.
- **The backup** is the JSON that `bactb backup` saves, so the API, the CLI and the app can restore each other's.
  It holds the device's configuration: keep it as private as the device's own. It never holds the password.
- **Restoring** takes the backup itself, or `backupJob`, the id of a finished backup job. The API keeps its last 100
  jobs in memory until it stops, so save any backup you want to keep. The whole backup is checked before anything is
  sent, and one from another device is refused unless you send `"otherDevice": true`.
- **If a write fails** or the job is cancelled, the device is told to abort the restore. What it then runs is up to the
  device. Do not stop the API during a restore: the abort may not reach the device, which then waits for its own
  Backup_Failure_Timeout.
- **Writing a file** replaces all of it. Outside a restore there is no abort, so stopping half way leaves half a file:
  read the file and keep a copy first.
- **One at a time.** Only one backup, one restore and one file write run at once; another gets 409.
- **Passwords** are the device's ReinitializeDevice password, used for that one job.

### Inventory, point lists and tests

The same as `bactb inventory`, `bactb ede export`, `bactb compliance`, `bactb test` and `bactb soak`, for scripts, CI
and assistants. Comparing two inventories is only in the API so far.

```powershell
$json = @{ Method = "Post"; Headers = $h; ContentType = "application/json" }
$night = Invoke-RestMethod "$b/inventory" @json -Body '{}'
# later, when that job has succeeded: what changed since then?
Invoke-RestMethod "$b/inventory" @json -Body "{`"previousJob`":`"$($night.id)`"}"

$test = Invoke-RestMethod "$b/devices/1234/test-sequence" @json -Body '{"sequence":{"name":"Zone","steps":[
  {"read":"ai:1 present-value","expect":{"min":10,"max":35},"within":"2s"}]}}'
Invoke-RestMethod "$b/jobs/$($test.id)" -Headers $h     # until state is succeeded; result.passed is the verdict
Invoke-WebRequest "$b/jobs/$($test.id)/report?format=junit" -Headers $h -OutFile results.xml
```

- **A job that succeeded is not a test that passed.** `state` says whether the run finished; `passed` in its
  `result` says how the device did.
- **Inventory** covers the devices heard on this connection, so discover first. Save the result to compare with it
  later: send it back as `previous`. `previousJob` takes the id of an earlier job instead, while the API still has it.
- **Changes** are `added`, `missing` (not heard), `no-answer` (heard, but its details could not be read) and `changed`,
  with the `field`, `before` and `after`. A field that could not be read is not reported as a change. `low` and `high`
  limit both inventories.
- **The compliance check** changes nothing by itself. It needs the write level because it probes the write services
  with an object that does not exist. `writeTests` commands one value object, never an output unless you name it as
  `testObject`, and relinquishes it. `dccTest` silences the device for a moment.
- **Sequences** are the files `bactb test` runs, as JSON (`sequence`) or as YAML text (`yaml`). `variables` replace the
  sequence's own. A write step with the value `null` relinquishes: end a sequence that commands something with one. The app's dialog and the audit file list what a sequence writes. YAML aliases are not accepted.
- **Soak tests** run for at most 24 hours with at least 0.5 s between rounds, on up to 50 points and 20 COV objects.
  Without `points` they read up to 10 present values. `DELETE /jobs/{id}` ends one early; the job then succeeds with
  its numbers so far and `"stoppedEarly": true`.
- **Other clients** can use the device during a soak test, since each read takes its turn. A compliance check or a
  sequence keeps the device to itself until it ends (on MS/TP, the whole connection).
- **One at a time.** Only one job of each kind runs at once; another gets 409.
- **Save reports** soon: the API keeps its last 100 jobs in memory until it stops.

### Simulated devices and emulated sites

What `bactb sim`, `bactb emulate` and `bactb sim --project` do, run by the API: a CI job or a script gets a device to
test against without starting another program, and nothing is left running when the API stops.

```powershell
$json = @{ Method = "Post"; Headers = $h; ContentType = "application/json" }
$sim = Invoke-RestMethod "$b/simulators" @json -Body '{"interface":"127.0.0.1","port":47809,"instance":4401,"objects":"ai:2,av:2,bo:1"}'
Invoke-RestMethod "$b/discover" @json -Body '{"address":"127.0.0.1:47809","seconds":1}'
Invoke-RestMethod "$b/simulators/$($sim.id)/faults" -Method Put -Headers $h -ContentType application/json `
  -Body '{"faults":["service=read-property every=3 delay=800"]}'
Invoke-RestMethod "$b/simulators/$($sim.id)" -Method Delete -Headers $h
```

- **Where it runs decides the level.** Name the interface, always. On `127.0.0.1` nothing leaves this computer, so the
  read level is enough, whatever else the API allows. Any other interface answers the devices and front ends on that
  network: that needs device control, `"confirm": true` and, in the app, your answer to the dialog. It is refused
  before a socket is opened. Changing and stopping it needs the same level.
- **Ports.** Without `port` it gets a free one, and `address` is where to find it. A named port is shared, as with
  `bactb sim`: it listens there and sends from a port of its own, and both reach it.
- **Who-Is.** It answers with an I-Am to the asker (`"iamToAsker": false` to broadcast), so a directed discover finds
  it where loopback broadcasts do not arrive.
- **Objects.** `objects` counts them by type (default `ai:2,av:2,bi:1,bv:1,msv:1`), `profile` is a simulator
  profile (`bactb sim --save`), and `emulation` is a device profile (`.bacdev.json` from `bactb clone` or `learn`)
  whose replies, errors and timing it copies; `instance` and `name` renumber it, `replay` answers recorded requests
  with their recorded replies, and `noLatency` drops the recorded reply times. At most 5000 objects.
- **Faults** are the rules of `bactb sim --fault` (e.g. `service=read-property object=av:1 error=property:unknown-property`,
  `every=3 delay=800`), plus `ipFaults`, `offline` and the I-Am fields. `PUT …/faults` replaces only the parts you
  send; `"faults": []` removes the rules.
- **Setting a value** changes it inside the device, as its own program would, not over the network. Setting a present
  value stops the object's function (sine, ramp …).
- **Sites** are a `site.json` (routers, the networks behind them, and the devices on each, `"kind": "virtual"` or
  `"mstp"` for a simulated trunk) with each profile it names, sent in the request: the API never reads files. Port 0
  gives each router a free port. Find the devices through a router: `POST /discover` with `"address"` set to a router's
  address and `"network": 65535`. At most 4 sites, 16 routers and 500 devices.
- **Scripts never run.** A profile with `script` or `scriptFile` is refused: a script runs with the tool's rights. Use
  `bactb emulate --allow-scripts` on this computer instead.
- **Passwords.** A simulator's `password` is a stand-in for DCC and ReinitializeDevice tests. It is never shown or saved.
- **Limits.** 16 simulators at once. All of them stop when the API stops; in the app, the API tab lists them with a
  **Stop** button.

### Analyzing captures and live traffic

What `bactb ip` and `bactb mstp` do with `analyze` and `capture`: is this network or trunk healthy, and if not, who is
the cause? Analyzers only listen. They need the read level and no BACnet connection.

```powershell
$json = @{ Method = "Post"; Headers = $h; ContentType = "application/json" }
$file = [Convert]::ToBase64String([IO.File]::ReadAllBytes("$PWD\site.pcapng"))
$a = Invoke-RestMethod "$b/analyzers" @json -Body (@{ kind = "ip"; name = "site.pcapng"; file = $file } | ConvertTo-Json)
(Invoke-RestMethod "$b/analyzers/$($a.id)" -Headers $h).ip.findings     # when the job has succeeded

Invoke-RestMethod "$b/analyzers/sources" -Headers $h
$live = Invoke-RestMethod "$b/analyzers" @json -Body '{"kind":"mstp","source":"COM5","duration":"1h"}'
Invoke-RestMethod "$b/analyzers/$($live.id)" -Headers $h                # at any time
Invoke-RestMethod "$b/jobs/$($live.id)" -Method Delete -Headers $h      # stop now, keep the results
Invoke-WebRequest "$b/jobs/$($live.id)/report?format=pdf" -Headers $h -OutFile trunk.pdf
```

- **The job's id is the analyzer's**, so `/jobs/analyzer-1` and `/analyzers/analyzer-1` are the same analysis.
- **Findings** have a `severity` (`problem`, `warning` or `info`), a `kind` to test for in a script, `who` it is
  about (an address, a device instance, an MS/TP MAC), a `text` that explains it, and a `count`.

  | Traffic | Kinds |
  |---------|-------|
  | `ip` | `duplicate-instance`, `address-conflict`, `duplicate-ip`, `device-moved`, `broadcast-storm`, `who-is-rate`, `duplicate-broadcast`, `routing-loop`, `hop-count`, `router-conflict`, `network-number`, `reject-message`, `router-busy`, `bvlc-nak`, `timeouts`, `segment-nak`, `malformed` |
  | `mstp` | `duplicate-mac`, `lost-token`, `missed-tokens`, `node-errors`, `broken-frames`, `noise`, `poll-replies`, `late-reply`, `unanswered`, `max-master`, `busy-bus`, `coarse-timing` |

- **Read `notes` too.** They say what was assumed or left out: a baud rate that was not given, a file that ends in the
  middle of a packet, packets that were dropped, or no BACnet traffic at all. No findings in an empty capture is not a
  clean bill of health.
- **Captures** are pcapng, pcap or, for MS/TP, the raw serial log (`.bactbraw`) that `bactb mstp capture` can save. The file is in
  the request; the API never reads files. At most 64 MiB, one at a time. Give `baud` for an MS/TP pcapng, or 38400 is
  assumed for its timing.
- **Live BACnet/IP** needs [Npcap](https://npcap.com) (libpcap on Linux). `source` is an interface's name, its IPv4
  address or part of its description; when two match, it is refused rather than picked. A switch only passes this PC's
  own traffic and broadcasts: to see other devices talk to each other, use a span port, hub or TAP. `filter` replaces the
  default `udp portrange 47808-47823`, so give it for other ports.
- **Live MS/TP** is a serial port (opened listen-only), `agent://HOST` for a [remote agent](../deploy/agent/README.md), or
  `sim` for a simulated trunk to try it on. Without `baud`, a serial port's rate is found by listening first. Be sure the
  port is the trunk's: opening a port can disturb other equipment on it.
- **Agents** must be known on the API's PC (connect once with `bactb mstp capture` or the app and check the fingerprint)
  and take the token in `BACTB_AGENT_TOKEN` where the API runs. Or send `fingerprint` (`bactb-agent fingerprint` prints it)
  with `agentToken`. Any other agent is refused before a token is sent, and the API never adds one to the known list.
- **How long.** 10 minutes unless `duration` says otherwise, at most 24 hours. At most 4 live analyzers, each on its own
  source.
- **How it ends.** After its time, or with `DELETE /jobs/{id}`, the job succeeds with its results. If the source fails
  (an adapter is unplugged, an agent goes away) the job fails, and what was heard until then is still there with its
  report. `DELETE /analyzers/{id}` stops it and forgets the results.
- **While it listens**, each new finding is one `finding` event, sent once however often it recurs; the `count` in the
  results keeps growing.
- **What is kept.** The last 8 analyses, in memory until the API stops, each with its first 200000 requests. The packets
  are not kept: to save a capture as well, use `bactb ip capture` or `bactb mstp capture`.

## Events

`GET /events` is a Server-Sent Events stream. Each event looks like this:

```
id: 42
event: cov
data: {"id":42,"type":"cov","timeUtc":"…","data":{"device":1234,"object":"analog-input,1","values":[…]}}
```

- **Event types:** `device` and `router` (heard), `cov` (notifications for subscriptions), `event` (event notifications sent to this computer: `device`, `object`,
`eventType`, `fromState`, `toState`, `notifyType`, `priority`, `ackRequired`, `timeStamp`, `message`, `confirmed`),
`audit` (audit
  notifications heard while `POST /audit-notifications/listen` runs), `finding` (something new found by an analyzer:
  `analyzer`, `kind`, `source` and the `finding`), `connection` (connected, disconnected or lost), `job`
  (progress and results) and `log` (the session's log lines).
- **Keep-alive:** a comment line every 15 s keeps proxies from closing the stream.
- **Slow clients:** a client that falls more than 1000 events behind loses the oldest ones.

## AI assistants (MCP)

Assistants get the same operations as tools, with JSON schemas and hints:

| Kind | Tools |
|------|-------|
| Read-only | `get_status`, `list_networks`, `discover`, `list_devices`, `get_device`, `list_objects`, `read_properties`, `read_property`, `read_range`, `who_has`, `listen_who_am_i`, `list_audit_logs`, `query_audit_log`, `listen_audit_notifications`, `get_events`, `get_alarm_summary`, `list_enrollments`, `get_enrollment`, `list_recipients`, `get_schedule`, `get_calendar`, `get_trend_log`, `list_files`, `read_file`, `take_inventory`, `export_ede`, `run_soak_test` (write level with `cov`), `decode_frame`, `get_job`, `list_subscriptions` |
| Connection and jobs | `connect`, `disconnect`, `cancel_job` |
| Write level | `write_property`, `relinquish`, `subscribe_cov`, `unsubscribe_cov`, `time_sync`, `create_object`, `send_text_message`, `acknowledge_alarm`, `add_recipient`, `remove_recipient`, `set_weekly_schedule`, `set_schedule_exceptions`, `set_calendar_dates`, `run_compliance_check` |
| By what it does | `run_test_sequence`: read, write or device control, depending on its steps |
| Device control | `device_communication_control`, `reinitialize_device`, `delete_object`, `you_are`, `time_sync_all`, `send_text_message_all`, `backup_device`, `write_file`, `restore_device` |
| Simulators (read level on 127.0.0.1, device control elsewhere) | `list_simulators`, `get_simulator`, `start_simulator`, `set_simulator_faults`, `set_simulator_value`, `stop_simulator`, `list_sites`, `get_site`, `start_site`, `set_site_value`, `stop_site` |
| Analyzers (read level; they only listen) | `analyze_capture`, `list_capture_sources`, `start_analyzer`, `list_analyzers`, `get_analyzer`, `get_analyzer_transactions`, `remove_analyzer` |

- **Same rules as any client.** Each tool runs the matching endpoint, so levels, `confirm`, the app's dialog and the
  audit file apply exactly as above. An assistant only sees the tools the level allows.
- **How it appears.** Its name appears in the client list and the audit file as "name (MCP)".
- **Asking first.** The server tells the assistant to ask you before anything that changes a device, and which source
  to listen to before it starts a live analyzer.
- **Large captures.** An assistant has to send a file as base64 text, which suits small ones. For a large one, send it with
  `analyze.py` and let the assistant read the results: `list_analyzers` shows it.

On its own, with a connection to the loopback simulator, in Claude Desktop's `claude_desktop_config.json` or a
similar `mcpServers` block:

```json
{ "mcpServers": { "bactb": { "command": "C:\\Tools\\bactb\\bactb.exe", "args": ["mcp", "--connect", "-i", "127.0.0.1"] } } }
```

To give an assistant the open app's connection, start the API on the app's API tab, press **Copy MCP setup** and
paste the entry into the assistant's settings. It runs `bactb mcp --url http://127.0.0.1:47880/api/v1/` with the
token in `BACTB_API_TOKEN`. The entry holds the token, so keep it private. A new token in the app makes it stop
working.

Assistants that speak MCP over HTTP can use `http://127.0.0.1:47880/api/v1/mcp` with the header
`Authorization: Bearer <token>`.

## Python and CI

[`examples/python`](../examples/python) has a small client using the standard library only (`bactb_api.py`) and
these scripts:

| Script | Does | Needs |
|--------|------|-------|
| `discover_and_read.py` | Finds devices and prints their objects and present values | read |
| `write_and_relinquish.py` | Commands a value at a priority, reads it back, relinquishes | write |
| `watch_cov.py` | Subscribes to COV and prints notifications from the event stream | write |
| `follow_alarms.py` | Adds this PC to a Notification Class, prints its alarms as they come and can acknowledge them | write |
| `trend_to_csv.py` | Saves a trend log's records to a CSV file | read |
| `add_holiday.py` | Adds a date to a calendar, keeping its other dates, and shows the list before and after | write |
| `backup_and_restore.py` | Saves a device's backup to a file, or restores one after showing it and asking | device control |
| `site_check.py` | Compares the site with its saved inventory, and runs compliance, sequence and soak tests with reports; made for a nightly run | read (write for compliance, device control for sequences that write) |
| `simulators.py` | Starts, lists, changes and stops simulated devices and emulated sites (`site` reads site.json and its profiles here and sends them) | read on 127.0.0.1 |
| `analyze.py` | Analyzes a capture, or listens to an interface, serial port or agent and prints findings as they come; saves the report, and `--fail-on` sets the exit code | read |
| `ci_check.py` | Device checks for CI, with JUnit XML | read (write for the command check) |

They read `BACTB_API_URL` (default `http://127.0.0.1:47880/api/v1/`) and `BACTB_API_TOKEN`.

[`examples/ci`](../examples/ci) starts `bactb serve`, has it start a simulated device with `simulators.py`, then runs
`ci_check.py`, and `site_check.py` with a test sequence, the compliance check and a short soak test, all on loopback. It writes `results.xml`, a JUnit and
an HTML report for each test, and the API's audit file.

| File | For |
|------|-----|
| `run-check.ps1` | Windows |
| `run-check.sh` | Linux and macOS |
| `github-actions.yml` | GitHub Actions; copy it to `.github/workflows/` |

The simulator answers Who-Is directly, so it is found on runners and containers where loopback broadcasts do not
arrive. It stops with the API, so a failed step leaves nothing running.

## Troubleshooting

- **404 "has not been heard"**: discover first. Reads and writes go to devices heard on this connection.
- **Discover finds nothing on loopback**: some PCs do not deliver broadcasts to 127.255.255.255. Send the Who-Is to
  the device's address (`"address": "127.0.0.1:47809"`), and start simulators with `--iam-to-asker` (the API's do so
  already).
- **Discover misses a site's devices**: they are behind a router. Send the Who-Is to the router's address with
  `"network": 65535`.
- **A live analyzer hears nothing**: read its `notes`. On BACnet/IP it is usually the wrong interface, a port outside the
  default `filter`, or a switch that does not pass other devices' traffic. On MS/TP check the wiring and the baud rate.
- **`GET /analyzers/sources` has no interfaces**: `npcapProblem` says why, most often that Npcap is not installed or lets
  only administrators capture.
- **A serial port is refused with 409**: another program has it open, perhaps the app's own MS/TP connection.
- **HTTP to `/api/v1/mcp` hangs or the connection drops**: some security software (seen with Norton) rewrites plain
  HTTP whose path ends in `/mcp`. Every other path is fine. Use `bactb mcp --url`, which uses the ordinary
  endpoints, or add an exclusion for the API's port.
- **403 at the right level**: in the app, someone refused the dialog. Look in the log and the audit file.
