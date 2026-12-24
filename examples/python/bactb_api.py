"""A small client for the BACnet Tool Box integration API (bactb serve, or the app's API tab).

Standard library only (Python 3.9+). Copy this file next to your script, or put examples/python on PYTHONPATH.

    from bactb_api import Api
    api = Api("http://127.0.0.1:47880/api/v1/", token)     # token: bactb serve prints it, or BACTB_API_TOKEN
    for device in api.discover(seconds=3):
        print(device["instance"], device["address"])
    print(api.read_value(1234, "av:1", "present-value"))

Every call raises ApiError with the server's status and message when the API refuses or a device does not answer.
"""

from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Iterator, Optional

__all__ = ["Api", "ApiError", "from_environment"]


class ApiError(Exception):
    """An error answer from the API: HTTP status, message, and the device's BACnet error when there was one."""

    def __init__(self, status: int, message: str, bacnet: Optional[dict] = None):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message
        self.bacnet = bacnet


class Api:
    """The API at base_url (ending in /api/v1/), with its bearer token.

    client_name is shown in the app's client list, its log and the audit file (X-Client-Name).
    """

    def __init__(self, base_url: str, token: str, client_name: str = "python", timeout: float = 30.0):
        self.base_url = base_url if base_url.endswith("/") else base_url + "/"
        self._token = token
        self.client_name = client_name
        self.timeout = timeout

    # -- plumbing ---------------------------------------------------------------------------------

    def _open(self, method: str, path: str, body: Any = None, query: Optional[dict] = None, timeout: Optional[float] = None):
        url = urllib.parse.urljoin(self.base_url, path)
        query = {k: v for k, v in (query or {}).items() if v is not None}
        if query:
            url += "?" + urllib.parse.urlencode({k: str(v).lower() if isinstance(v, bool) else v for k, v in query.items()})
        data = None if body is None else json.dumps({k: v for k, v in body.items() if v is not None or k == "value"}).encode()
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Authorization", f"Bearer {self._token}")
        request.add_header("X-Client-Name", self.client_name)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        try:
            return urllib.request.urlopen(request, timeout=timeout or self.timeout)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            try:
                error = json.loads(text)
                raise ApiError(e.code, error.get("error", text), error.get("bacnet")) from None
            except ValueError:
                raise ApiError(e.code, text or e.reason) from None
        except urllib.error.URLError as e:
            raise ApiError(0, f"cannot reach {url}: {e.reason}") from None

    def request(self, method: str, path: str, body: Any = None, query: Optional[dict] = None, timeout: Optional[float] = None) -> Any:
        with self._open(method, path, body, query, timeout) as response:
            text = response.read().decode("utf-8")
        return json.loads(text) if text else None

    def get(self, path: str, **query: Any) -> Any:
        return self.request("GET", path, query=query)

    # -- server and connection ----------------------------------------------------------------------

    def status(self) -> dict:
        """Level (read, write, device-control), whether it is connected, devices heard."""
        return self.get("status")

    def networks(self) -> list:
        return self.get("networks")

    def connect(self, interface: str, port: int = 47808, bbmd: Optional[str] = None) -> dict:
        """Connect over B/IP on the named interface (never guessed for you)."""
        return self.request("POST", "connection", {"datalink": "bip", "interface": interface, "port": port, "bbmd": bbmd})

    def disconnect(self) -> dict:
        return self.request("DELETE", "connection")

    # -- devices and properties -----------------------------------------------------------------------

    def discover(self, seconds: float = 3, low: Optional[int] = None, high: Optional[int] = None, address: Optional[str] = None,
                 network: Optional[int] = None) -> list:
        """Who-Is (to address only, when given) and wait; returns the devices heard. network (65535: all) asks the devices
        behind a router: the one at address, or any."""
        job = self.request("POST", "discover", {"seconds": seconds, "low": low, "high": high, "address": address, "network": network})
        return self.wait(job["id"], seconds + 30)["result"]["devices"]

    def wait(self, job_id: str, timeout: float = 330, on_message: Optional[Callable[[dict], None]] = None) -> dict:
        """Wait for a job; raises ApiError if it failed or was cancelled. on_message gets the job when its message changes."""
        until = time.monotonic() + timeout
        message = None
        while True:
            job = self.get(f"jobs/{urllib.parse.quote(job_id)}")
            if on_message and job.get("message") and job["message"] != message:
                message = job["message"]
                on_message(job)
            if job["state"] != "running":
                if job["state"] != "succeeded":
                    raise ApiError(500, f"job {job_id} {job['state']}: {job.get('error')}")
                return job
            if time.monotonic() > until:
                raise ApiError(504, f"job {job_id} still running after {timeout} s")
            time.sleep(0.2)

    def devices(self) -> list:
        return self.get("devices")

    def device(self, instance: int) -> dict:
        return self.get(f"devices/{instance}")

    def objects(self, instance: int, names: bool = True) -> list:
        return self.get(f"devices/{instance}/objects", names=names)

    def properties(self, instance: int, obj: str) -> list:
        return self.get(f"devices/{instance}/objects/{_seg(obj)}/properties")

    def read(self, instance: int, obj: str, prop: str = "present-value", index: Optional[int] = None) -> dict:
        """One property as {property, values: [{type, value, text}], error?}. A BACnet error comes back as data."""
        return self.get(f"devices/{instance}/objects/{_seg(obj)}/properties/{_seg(prop)}", index=index)

    def read_value(self, instance: int, obj: str, prop: str = "present-value", index: Optional[int] = None) -> Any:
        """The value of a single-valued property; raises ApiError when the device answered with an error."""
        answer = self.read(instance, obj, prop, index)
        if answer.get("error"):
            raise ApiError(502, f"{obj} {prop}: {answer['error']['class']}/{answer['error']['code']}", answer["error"])
        values = answer.get("values") or []
        return values[0]["value"] if len(values) == 1 else [v["value"] for v in values]

    # -- changes (the server must allow them) -------------------------------------------------------------

    def write(self, instance: int, obj: str, prop: str, value: Any, priority: Optional[int] = None,
              type: Optional[str] = None, index: Optional[int] = None) -> dict:
        """WriteProperty. Needs the write level (bactb serve --allow-writes); the person at the app may be asked."""
        return self.request("PUT", f"devices/{instance}/objects/{_seg(obj)}/properties/{_seg(prop)}",
                            {"value": value, "priority": priority, "type": type, "index": index})

    def relinquish(self, instance: int, obj: str, priority: int, prop: str = "present-value", index: Optional[int] = None) -> dict:
        return self.request("DELETE", f"devices/{instance}/objects/{_seg(obj)}/properties/{_seg(prop)}",
                            query={"priority": priority, "index": index})

    def subscribe(self, instance: int, obj: str, prop: Optional[str] = None, lifetime: int = 300,
                  increment: Optional[float] = None, confirmed: bool = False) -> dict:
        """COV subscription (renewed by the server until unsubscribe or disconnect); notifications arrive as 'cov' events."""
        return self.request("POST", "subscriptions", {"device": instance, "object": obj, "property": prop,
                                                      "lifetime": lifetime, "increment": increment, "confirmed": confirmed})

    def unsubscribe(self, subscription_id: int) -> dict:
        return self.request("DELETE", f"subscriptions/{subscription_id}")

    # -- alarms ----------------------------------------------------------------------------------------

    def alarms(self, instance: int) -> list:
        """GetEventInformation: objects with an active or unacknowledged event."""
        return self.get(f"devices/{instance}/events")

    def acknowledge(self, instance: int, obj: str, transition: Optional[str] = None, source: Optional[str] = None) -> dict:
        """AcknowledgeAlarm (write level): the first unacknowledged transition unless one is named."""
        return self.request("POST", f"devices/{instance}/objects/{_seg(obj)}/acknowledge", {"transition": transition, "source": source})

    def recipients(self, instance: int, nc: str) -> list:
        return self.get(f"devices/{instance}/notification-classes/{_seg(nc)}/recipients")

    def add_recipient(self, instance: int, nc: str, confirmed: bool = False, process: Optional[int] = None) -> dict:
        """Add this PC to a Recipient_List (write level); notifications arrive as 'event' events."""
        return self.request("POST", f"devices/{instance}/notification-classes/{_seg(nc)}/recipients", {"confirmed": confirmed, "process": process})

    def remove_recipient(self, instance: int, nc: str, process: Optional[int] = None) -> dict:
        return self.request("DELETE", f"devices/{instance}/notification-classes/{_seg(nc)}/recipients", query={"process": process})

    # -- schedules and trends ----------------------------------------------------------------------------

    def schedule(self, instance: int, obj: str) -> dict:
        """A Schedule: weekly (Monday first), exceptions, default, effectivePeriod, presentValue, valueType."""
        return self.get(f"devices/{instance}/schedules/{_seg(obj)}")

    def set_weekly(self, instance: int, obj: str, weekly: list) -> dict:
        """Replace the week (write level): 7 days, the shape schedule() returns."""
        return self.request("PUT", f"devices/{instance}/schedules/{_seg(obj)}/weekly", {"weekly": weekly})

    def set_exceptions(self, instance: int, obj: str, exceptions: list) -> dict:
        return self.request("PUT", f"devices/{instance}/schedules/{_seg(obj)}/exceptions", {"exceptions": exceptions})

    def calendar(self, instance: int, obj: str) -> dict:
        return self.get(f"devices/{instance}/calendars/{_seg(obj)}")

    def set_calendar_dates(self, instance: int, obj: str, dates: list) -> dict:
        """Replace a calendar's dates (write level): [{"date"} | {"from", "to"} | {"weekNDay"}]."""
        return self.request("PUT", f"devices/{instance}/calendars/{_seg(obj)}/dates", {"dates": dates})

    def trend(self, instance: int, obj: str, count: int = 1000, newest: bool = False) -> dict:
        """Trend log records, oldest first: {object, count, records: [{time, value, text, statusFlags}]}."""
        return self.get(f"devices/{instance}/trend-logs/{_seg(obj)}/records", count=count, newest=newest)

    def trend_csv(self, instance: int, obj: str, count: int = 1000, newest: bool = False, timeout: float = 300) -> str:
        """The same records as the Trend tab's CSV."""
        with self._open("GET", f"devices/{instance}/trend-logs/{_seg(obj)}/records",
                        query={"count": count, "newest": newest, "format": "csv"}, timeout=timeout) as response:
            return response.read().decode("utf-8")

    # -- files, backup and restore (changes need device control) --------------------------------------------

    def files(self, instance: int) -> dict:
        """File objects: {device, backupAndRestore, files: [{object, name, access, size, ...}]}."""
        return self.get(f"devices/{instance}/files")

    def read_file(self, instance: int, obj: str, timeout: float = 300) -> bytes:
        """A file's contents; a record file's records come one per line."""
        with self._open("GET", f"devices/{instance}/files/{_seg(obj)}", query={"format": "raw"}, timeout=timeout) as response:
            return response.read()

    def write_file(self, instance: int, obj: str, data: bytes, timeout: float = 1800) -> None:
        """Replace a stream file's whole contents and wait until it is written."""
        self._job("PUT", f"devices/{instance}/files/{_seg(obj)}",
                  {"data": base64.b64encode(data).decode("ascii"), "confirm": True}, timeout)

    def backup(self, instance: int, password: Optional[str] = None, timeout: float = 1800,
               on_message: Optional[Callable[[dict], None]] = None) -> dict:
        """Back the device up; returns the JSON that `bactb backup` saves, for restore()."""
        return self._job("POST", f"devices/{instance}/backup", {"password": password, "confirm": True}, timeout, on_message)["result"]

    def restore(self, instance: int, backup: dict, password: Optional[str] = None, other_device: bool = False,
                timeout: float = 1800, on_message: Optional[Callable[[dict], None]] = None) -> None:
        """Restore a backup. Refused when it is from another device, unless other_device."""
        self._job("POST", f"devices/{instance}/restore",
                  {"backup": backup, "password": password, "otherDevice": other_device, "confirm": True}, timeout, on_message)

    # -- inventory, point lists and tests --------------------------------------------------------------------

    def inventory(self, previous: Optional[dict] = None, low: Optional[int] = None, high: Optional[int] = None,
                  timeout: float = 1800) -> dict:
        """Details of every device heard (discover first). Returns the finished job: result has taken, devices and, when
        previous (an earlier result) is given, changes: [{instance, change, field, before, after, text}]."""
        return self._job("POST", "inventory", {"previous": previous, "low": low, "high": high}, timeout)

    def ede(self, instance: int, project: Optional[str] = None, timeout: float = 600) -> bytes:
        """The device's point list as an EDE file (semicolon CSV)."""
        with self._open("GET", f"devices/{instance}/ede", query={"project": project}, timeout=timeout) as response:
            return response.read()

    def compliance(self, instance: int, timeout: float = 1800, on_message: Optional[Callable[[dict], None]] = None, **options: Any) -> dict:
        """The compliance check (write level). Returns the finished job: result has passed, the counts and results.

        options are the request's own names: writeTests, dccTest and confirm (device control), testObject, maxObjects, pics, ede …
        """
        return self._job("POST", f"devices/{instance}/compliance", options, timeout, on_message)

    def test_sequence(self, instance: int, sequence: Any, variables: Optional[dict] = None, confirm: bool = False,
                      timeout: float = 1800, on_message: Optional[Callable[[dict], None]] = None) -> dict:
        """Run a sequence, a dict or YAML text. Returns the finished job, as compliance() does.

        Write steps need device control and confirm=True; waitCov steps need the write level.
        """
        return self._job("POST", f"devices/{instance}/test-sequence",
                         {"yaml" if isinstance(sequence, str) else "sequence": sequence, "variables": variables, "confirm": confirm},
                         timeout, on_message)

    def soak(self, instance: int, duration: str = "10m", interval: Optional[str] = None, points: Optional[list] = None,
             cov: Optional[list] = None, min_success: Optional[float] = None, timeout: float = 25 * 3600,
             on_message: Optional[Callable[[dict], None]] = None) -> dict:
        """Read the device over and over, for at most 24h. Returns the finished job: result has passed, successRate,
        p99Ms and more. cov (objects to subscribe to) needs the write level. cancel() ends it and keeps the numbers."""
        return self._job("POST", f"devices/{instance}/soak",
                         {"duration": duration, "interval": interval, "points": points, "cov": cov, "minSuccess": min_success},
                         timeout, on_message)

    def report(self, job_id: str, format: Optional[str] = None) -> bytes:
        """A finished job's report. Tests: junit, html, pdf; soak also csv; inventory: csv, xlsx; an analyzer: html,
        pdf. Save it soon: the API keeps its last 100 jobs, and 8 analyses."""
        with self._open("GET", f"jobs/{_seg(job_id)}/report", query={"format": format}) as response:
            return response.read()

    def job(self, job_id: str) -> dict:
        """A job as it is now: state (running, succeeded, failed, cancelled), message, result, error."""
        return self.get(f"jobs/{_seg(job_id)}")

    def cancel(self, job_id: str) -> dict:
        return self.request("DELETE", f"jobs/{_seg(job_id)}")

    def _job(self, method: str, path: str, body: dict, timeout: float, on_message: Optional[Callable[[dict], None]] = None) -> dict:
        # The request itself may wait for the person at the app to answer the confirm dialog.
        job = self.request(method, path, body, timeout=max(self.timeout, 300))
        return self.wait(job["id"], timeout, on_message)

    # -- simulated devices and emulated sites -------------------------------------------------------------

    def simulators(self) -> list:
        return self.get("simulators")

    def simulator(self, sim_id: str) -> dict:
        """One simulator, with its last 50 log lines."""
        return self.get(f"simulators/{_seg(sim_id)}")

    def start_simulator(self, interface: str = "127.0.0.1", confirm: bool = False, **options: Any) -> dict:
        """A simulated device the API runs until it stops. Options as POST /simulators: port, instance, name, objects
        ("ai:2,av:1"), profile, emulation (a .bacdev.json as a dict), replay, faults, ipFaults … On 127.0.0.1 the read level
        is enough; any other interface answers that network and needs device control and confirm."""
        return self.request("POST", "simulators", {"interface": interface, "confirm": confirm, **options}, timeout=max(self.timeout, 300))

    def set_simulator_faults(self, sim_id: str, confirm: bool = False, **faults: Any) -> dict:
        """faults (list of rules, [] for none), ipFaults, offline, iamMaxApdu, iamSegmentation."""
        return self.request("PUT", f"simulators/{_seg(sim_id)}/faults", {"confirm": confirm, **faults}, timeout=max(self.timeout, 300))

    def set_simulator_value(self, sim_id: str, obj: str, prop: str, value: Any, confirm: bool = False) -> dict:
        """Set a property inside the simulator, as its own program would."""
        return self.request("PUT", f"simulators/{_seg(sim_id)}/objects/{_seg(obj)}/properties/{_seg(prop)}",
                            {"value": value, "confirm": confirm}, timeout=max(self.timeout, 300))

    def stop_simulator(self, sim_id: str, confirm: bool = False) -> dict:
        return self.request("DELETE", f"simulators/{_seg(sim_id)}", query={"confirm": "true" if confirm else None}, timeout=max(self.timeout, 300))

    def sites(self) -> list:
        return self.get("sites")

    def site(self, site_id: str) -> dict:
        return self.get(f"sites/{_seg(site_id)}")

    def start_site(self, site: dict, profiles: dict, interface: str = "127.0.0.1", confirm: bool = False) -> dict:
        """A whole emulated site: site.json as a dict, and each device profile it names as a dict under that name."""
        return self.request("POST", "sites", {"interface": interface, "site": site, "profiles": profiles, "confirm": confirm},
                            timeout=max(self.timeout, 300))

    def set_site_value(self, site_id: str, device: int, obj: str, prop: str, value: Any, confirm: bool = False) -> dict:
        return self.request("PUT", f"sites/{_seg(site_id)}/devices/{device}/objects/{_seg(obj)}/properties/{_seg(prop)}",
                            {"value": value, "confirm": confirm}, timeout=max(self.timeout, 300))

    def stop_site(self, site_id: str, confirm: bool = False) -> dict:
        return self.request("DELETE", f"sites/{_seg(site_id)}", query={"confirm": "true" if confirm else None}, timeout=max(self.timeout, 300))

    # -- analyzers (they only listen) ------------------------------------------------------------------

    def capture_sources(self) -> dict:
        """What the API's computer can listen to: npcap (or npcapProblem), interfaces and serialPorts. Opens nothing."""
        return self.get("analyzers/sources")

    def analyze(self, kind: str, capture: bytes, name: Optional[str] = None, baud: Optional[int] = None, timeout: float = 600,
                on_message: Optional[Callable[[dict], None]] = None) -> dict:
        """Analyze a capture's contents: kind "ip" or "mstp"; pcapng, pcap or (mstp) .bactbraw, at most 64 MiB.
        Returns the analysis: id (for report() and analyzer_transactions()), notes, and ip or mstp with the findings."""
        return self._job("POST", "analyzers", {"kind": kind, "file": base64.b64encode(capture).decode("ascii"), "name": name, "baud": baud},
                         timeout, on_message)["result"]

    def start_analyzer(self, kind: str, source: str, duration: str = "10m", **options: Any) -> dict:
        """Listen to a live source and return its job at once; the job's id is the analyzer's. source: a capture interface
        (ip), or a serial port, "agent://HOST" or "sim" (mstp). options: name, baud, filter, agentToken, fingerprint.
        New findings are 'finding' events. analyzer() works while it listens; cancel() ends it and keeps the results."""
        return self.request("POST", "analyzers", {"kind": kind, "source": source, "duration": duration, **options}, timeout=max(self.timeout, 60))

    def analyzers(self) -> list:
        """The last 8 analyses, without their results."""
        return self.get("analyzers")

    def analyzer(self, analyzer_id: str) -> dict:
        return self.get(f"analyzers/{_seg(analyzer_id)}")

    def analyzer_transactions(self, analyzer_id: str, problems: bool = False, server: Optional[str] = None,
                              offset: int = 0, limit: int = 1000) -> dict:
        """{total, offset, items: [{timeUtc, client, server, service, outcome, latencyMs, retries}]}; problems: only those
        that failed, went unanswered or were retried."""
        return self.get(f"analyzers/{_seg(analyzer_id)}/transactions", problems=problems, server=server, offset=offset, limit=limit)

    def remove_analyzer(self, analyzer_id: str) -> dict:
        """Stop it if it runs, and forget its results."""
        return self.request("DELETE", f"analyzers/{_seg(analyzer_id)}")

    # -- events ----------------------------------------------------------------------------------------

    def events(self, seconds: Optional[float] = None, on_open: Optional[Callable[[], None]] = None) -> Iterator[dict]:
        """Server-Sent Events as dicts {id, type, timeUtc, data}: device, router, cov, event, audit, finding, connection, job, log.

        Stops after `seconds` (checked when an event or the 15 s keep-alive arrives), or runs until you break.
        on_open is called once the stream is open, when nothing sent after it can be missed.
        """
        until = None if seconds is None else time.monotonic() + seconds
        with self._open("GET", "events", timeout=30) as stream:
            if on_open:
                on_open()
            data = []
            for raw in stream:
                line = raw.decode("utf-8").rstrip("\r\n")
                if line.startswith("data:"):
                    data.append(line[5:].strip())
                elif line == "" and data:
                    yield json.loads("\n".join(data))
                    data = []
                if until is not None and time.monotonic() > until:
                    return


def _seg(text: str) -> str:
    return urllib.parse.quote(str(text), safe="")


def from_environment(client_name: str = "python") -> Api:
    """The API named by BACTB_API_URL (default http://127.0.0.1:47880/api/v1/) with the token in BACTB_API_TOKEN."""
    token = os.environ.get("BACTB_API_TOKEN")
    if not token:
        raise SystemExit("Set BACTB_API_TOKEN to the API's token (bactb serve prints it; the app's API tab has Copy token).")
    return Api(os.environ.get("BACTB_API_URL", "http://127.0.0.1:47880/api/v1/"), token, client_name)
