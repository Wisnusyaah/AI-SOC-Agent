"""CrowdStrike Falcon EDR client, with the Falcon HTTP API faked."""

from datetime import datetime, timezone

import pytest

from src.api.edr import DetectionType, Platform
from src.core.config import EDRConfig, SamiConfig
from src.core.errors import IntegrationError
from src.integrations.edr.falcon import falcon_http
from src.integrations.edr.falcon import falcon_client
from src.integrations.edr.falcon.falcon_client import FalconEDRClient
from src.integrations.edr.falcon.falcon_http import FalconHttpClient


class _Response:
    def __init__(self, status=200, body=None, text=""):
        self.status_code = status
        self._body = body if body is not None else {}
        self.text = text or str(self._body)

    def json(self):
        return self._body


class _FakeFalcon:
    """Routes requests.post / requests.request to canned Falcon responses."""

    def __init__(self):
        self.calls = []  # (method, path, params, json)
        self.token_requests = 0
        self.routes = {}  # (method, path) -> response or callable
        self.auth_status = 201

    def route(self, method, path, response):
        self.routes[(method, path)] = response

    def post(self, url, data=None, timeout=None, verify=None):
        assert url.endswith("/oauth2/token")
        self.token_requests += 1
        if self.auth_status != 201:
            return _Response(self.auth_status, text="access denied")
        assert data == {"client_id": "cid", "client_secret": "sec"}
        return _Response(201, {"access_token": f"token-{self.token_requests}", "expires_in": 1800})

    def request(self, method, url, headers=None, params=None, json=None, timeout=None, verify=None):
        path = url.split("crowdstrike.com", 1)[1]
        self.calls.append((method, path, params, json, headers["Authorization"]))
        handler = self.routes.get((method, path))
        if handler is None:
            return _Response(404, text=f"no route {method} {path}")
        return handler(params, json) if callable(handler) else handler


@pytest.fixture
def fake(monkeypatch):
    fake = _FakeFalcon()
    monkeypatch.setattr(falcon_http.requests, "post", fake.post)
    monkeypatch.setattr(falcon_http.requests, "request", fake.request)
    return fake


@pytest.fixture
def client():
    return FalconEDRClient(FalconHttpClient("https://api.crowdstrike.com", "cid", "sec"))


DEVICE = {
    "device_id": "dev-001",
    "hostname": "FIN-WS-042",
    "platform_name": "Windows",
    "last_seen": "2026-11-19T02:20:00Z",
    "last_login_user": "jdoe",
    "status": "normal",
}

ALERT = {
    "composite_id": "cid:ind:aid:1001",
    "created_timestamp": "2026-11-19T02:14:09Z",
    "severity": 80,
    "severity_name": "High",
    "name": "Suspicious PowerShell",
    "description": "Encoded command",
    "tactic": "Execution",
    "technique": "PowerShell",
    "filename": "powershell.exe",
    "filepath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "cmdline": "powershell.exe -enc AAAA",
    "sha256": "abc123",
    "user_name": "jdoe",
    "local_process_id": 4242,
    "device": {"device_id": "dev-001", "hostname": "FIN-WS-042"},
}


# -- auth ------------------------------------------------------------------
def test_authenticates_once_and_reuses_the_token(fake, client):
    fake.route("GET", "/devices/entities/devices/v2", _Response(200, {"resources": [DEVICE]}))
    client.get_endpoint_summary("dev-001")
    client.get_endpoint_summary("dev-001")
    assert fake.token_requests == 1
    assert {call[4] for call in fake.calls} == {"Bearer token-1"}


def test_expired_token_is_refreshed_once_on_401(fake, client):
    responses = iter([_Response(401, text="expired"), _Response(200, {"resources": [DEVICE]})])
    fake.route("GET", "/devices/entities/devices/v2", lambda p, j: next(responses))
    endpoint = client.get_endpoint_summary("dev-001")
    assert endpoint.hostname == "FIN-WS-042"
    assert fake.token_requests == 2
    assert [call[4] for call in fake.calls] == ["Bearer token-1", "Bearer token-2"]


def test_bad_credentials_raise_a_clear_error(fake, client):
    fake.auth_status = 403
    with pytest.raises(IntegrationError, match="Falcon auth failed"):
        client.list_endpoints()


def test_http_errors_include_status_and_path(fake, client):
    fake.route("GET", "/devices/queries/devices/v1", _Response(500, text="boom"))
    with pytest.raises(IntegrationError, match="500"):
        client.list_endpoints()


def test_from_config_requires_the_client_secret():
    cfg = SamiConfig(edr=EDRConfig(edr_type="falcon", base_url="https://api.crowdstrike.com", api_key="cid"))
    with pytest.raises(IntegrationError, match="client_secret"):
        FalconEDRClient.from_config(cfg)


def test_from_config_rejects_other_edr_types():
    cfg = SamiConfig(
        edr=EDRConfig(
            edr_type="velociraptor",
            base_url="https://x",
            api_key="k",
            additional_params={"client_secret": "s"},
        )
    )
    with pytest.raises(IntegrationError, match="not supported"):
        FalconEDRClient.from_config(cfg)


def test_from_config_builds_a_client():
    cfg = SamiConfig(
        edr=EDRConfig(
            edr_type="falcon",
            base_url="https://api.eu-1.crowdstrike.com/",
            api_key="cid",
            additional_params={"client_secret": "sec"},
            verify_ssl=False,
        )
    )
    built = FalconEDRClient.from_config(cfg)
    assert built._http.base_url == "https://api.eu-1.crowdstrike.com"
    assert built._http.client_id == "cid"
    assert built._http.verify_ssl is False
    assert built.ngsiem_repository == "base_sensor"


def test_from_config_reads_the_ngsiem_repository():
    cfg = SamiConfig(
        edr=EDRConfig(
            edr_type="falcon",
            base_url="https://api.crowdstrike.com",
            api_key="cid",
            additional_params={"client_secret": "sec", "ngsiem_repository": "custom_repo"},
        )
    )
    assert FalconEDRClient.from_config(cfg).ngsiem_repository == "custom_repo"


# -- hosts -----------------------------------------------------------------
def test_endpoint_summary_maps_falcon_fields(fake, client):
    fake.route("GET", "/devices/entities/devices/v2", _Response(200, {"resources": [DEVICE]}))
    endpoint = client.get_endpoint_summary("dev-001")
    assert endpoint.id == "dev-001"
    assert endpoint.platform is Platform.WINDOWS
    assert endpoint.primary_user == "jdoe"
    assert endpoint.is_isolated is False
    assert endpoint.last_seen.year == 2026
    assert fake.calls[0][:2] == ("GET", "/devices/entities/devices/v2")
    assert fake.calls[0][2] == {"ids": ["dev-001"]}  # ids travel in the query string


def test_contained_hosts_are_reported_as_isolated(fake, client):
    fake.route(
        "GET",
        "/devices/entities/devices/v2",
        _Response(200, {"resources": [{**DEVICE, "status": "contained"}]}),
    )
    assert client.get_endpoint_summary("dev-001").is_isolated is True


def test_unknown_host_raises(fake, client):
    fake.route("GET", "/devices/entities/devices/v2", _Response(200, {"resources": []}))
    with pytest.raises(IntegrationError, match="not found"):
        client.get_endpoint_summary("nope")


def test_list_endpoints_queries_ids_then_fetches_details(fake, client):
    fake.route("GET", "/devices/queries/devices/v1", _Response(200, {"resources": ["dev-001"]}))
    fake.route("GET", "/devices/entities/devices/v2", _Response(200, {"resources": [DEVICE]}))
    endpoints = client.list_endpoints(limit=10)
    assert [e.hostname for e in endpoints] == ["FIN-WS-042"]
    assert fake.calls[0][2]["limit"] == 10


def test_list_endpoints_with_no_hosts_skips_the_detail_call(fake, client):
    fake.route("GET", "/devices/queries/devices/v1", _Response(200, {"resources": []}))
    assert client.list_endpoints() == []
    assert [call[0:2] for call in fake.calls] == [("GET", "/devices/queries/devices/v1")]


# -- detections ------------------------------------------------------------
def test_detection_details_map_process_and_hash(fake, client):
    fake.route("POST", "/alerts/entities/alerts/v2", _Response(200, {"resources": [ALERT]}))
    detection = client.get_detection_details("cid:ind:aid:1001")
    assert detection.id == "cid:ind:aid:1001"
    assert detection.endpoint_id == "dev-001"
    assert detection.severity == "High"
    assert detection.file_hash == "abc123"
    assert detection.detection_type is DetectionType.SUSPICIOUS_ACTIVITY
    assert detection.process.pid == 4242
    assert detection.process.command_line == "powershell.exe -enc AAAA"
    assert "Suspicious PowerShell" in detection.description
    assert "Execution" in detection.description
    assert fake.calls[0][3] == {"composite_ids": ["cid:ind:aid:1001"]}


def test_malware_tactic_is_classified_as_malware(fake, client):
    fake.route(
        "POST",
        "/alerts/entities/alerts/v2",
        _Response(200, {"resources": [{**ALERT, "tactic": "Malware"}]}),
    )
    assert client.get_detection_details("x").detection_type is DetectionType.MALWARE


def test_detection_without_a_process_has_no_process(fake, client):
    bare = {k: v for k, v in ALERT.items() if k not in ("filename", "cmdline")}
    fake.route("POST", "/alerts/entities/alerts/v2", _Response(200, {"resources": [bare]}))
    assert client.get_detection_details("x").process is None


def test_unknown_detection_raises(fake, client):
    fake.route("POST", "/alerts/entities/alerts/v2", _Response(200, {"resources": []}))
    with pytest.raises(IntegrationError, match="not found"):
        client.get_detection_details("nope")


def test_list_detections_filters_by_endpoint_and_sorts_newest_first(fake, client):
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": ["cid:ind:aid:1001"]}))
    fake.route("POST", "/alerts/entities/alerts/v2", _Response(200, {"resources": [ALERT]}))
    detections = client.list_detections(endpoint_id="dev-001", limit=5)
    assert len(detections) == 1
    params = fake.calls[0][2]
    assert params["filter"] == "product:'epp'+device.device_id:'dev-001'"
    assert params["sort"] == "created_timestamp|desc"
    assert params["limit"] == 5


def test_alerts_are_limited_to_endpoint_detections_by_default(fake, client):
    """The Alerts API also returns third-party (network) alerts and automated leads, which have no host."""
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": []}))
    assert client.list_detections() == []
    assert fake.calls[0][2]["filter"] == "product:'epp'"


def test_only_open_adds_the_status_filter(fake, client):
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": []}))
    client.list_detections(only_open=True)
    assert fake.calls[0][2]["filter"] == "product:'epp'+status:'new'"
    client.list_detections(endpoint_id="dev-001", only_open=True)
    assert fake.calls[1][2]["filter"] == "product:'epp'+status:'new'+device.device_id:'dev-001'"


def test_the_alert_filter_can_be_changed_or_turned_off(fake):
    wide = FalconEDRClient(FalconHttpClient("https://api.crowdstrike.com", "cid", "sec"), alert_filter="")
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": []}))
    wide.list_detections()
    assert "filter" not in fake.calls[0][2]
    wide.list_detections(only_open=True)
    assert fake.calls[1][2]["filter"] == "status:'new'"
    custom = FalconEDRClient(
        FalconHttpClient("https://api.crowdstrike.com", "cid", "sec"), alert_filter="product:'epp'+severity:>=70"
    )
    custom.list_detections()
    assert fake.calls[2][2]["filter"] == "product:'epp'+severity:>=70"


def test_from_config_reads_the_alert_filter():
    def build(params):
        return FalconEDRClient.from_config(SamiConfig(edr=EDRConfig(
            edr_type="falcon", base_url="https://api.us-2.crowdstrike.com", api_key="cid",
            additional_params={"client_secret": "s", **params})))

    assert build({}).alert_filter == "product:'epp'"
    assert build({"alert_filter": "product:'idp'"}).alert_filter == "product:'idp'"
    assert build({"alert_filter": ""}).alert_filter == ""


@pytest.mark.parametrize("bad", ["x' OR '1", "a+b", "dev 001", "id,other", "a'b", ""])
def test_a_device_id_that_could_alter_the_query_is_rejected(fake, client, bad):
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": []}))
    if bad == "":
        client.list_detections(endpoint_id=bad)  # empty means "no host filter"
        assert "device.device_id" not in fake.calls[0][2]["filter"]
        return
    with pytest.raises(IntegrationError, match="valid Falcon device id"):
        client.list_detections(endpoint_id=bad)
    assert fake.calls == []


# -- read-only ---------------------------------------------------------------
def test_the_client_has_no_call_that_changes_anything():
    for name in ("isolate_endpoint", "release_endpoint_isolation", "kill_process_on_endpoint", "collect_forensic_artifacts"):
        assert not hasattr(FalconEDRClient, name), f"{name} must not exist on a read-only client"


def test_reading_alerts_and_hosts_only_uses_read_endpoints(fake, client):
    fake.route("GET", "/devices/entities/devices/v2", _Response(200, {"resources": [DEVICE]}))
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": ["cid:ind:aid:1001"]}))
    fake.route("POST", "/alerts/entities/alerts/v2", _Response(200, {"resources": [ALERT]}))
    assert client.get_endpoint_summary("dev-001").hostname == "FIN-WS-042"
    assert len(client.list_detections(limit=5)) == 1
    paths = {call[1] for call in fake.calls}
    assert not any("devices-actions" in p or "real-time-response" in p for p in paths)


def test_a_long_host_list_is_fetched_in_batches_of_100(fake, client):
    seen = []

    def handler(params, body):
        seen.append(list(params["ids"]))
        return _Response(200, {"resources": [{**DEVICE, "device_id": i} for i in params["ids"]]})

    fake.route("GET", "/devices/entities/devices/v2", handler)
    fake.route("GET", "/devices/queries/devices/v1", _Response(200, {"resources": [f"id-{i}" for i in range(250)]}))
    endpoints = client.list_endpoints(limit=500)
    assert [len(batch) for batch in seen] == [100, 100, 50]
    assert len(endpoints) == 250 and endpoints[0].id == "id-0" and endpoints[-1].id == "id-249"


def test_ngsiem_search_creates_polls_and_returns_bounded_results(fake, client, monkeypatch):
    query = 'aid="dev-001" AND event_simpleName="ProcessRollup2"'
    monkeypatch.setattr(
        falcon_client,
        "_now",
        lambda: datetime(2026, 11, 19, 14, 14, 9, tzinfo=timezone.utc),
    )
    job_path = "/humio/api/v1/repositories/base_sensor/queryjobs/job-123"
    fake.route("POST", "/humio/api/v1/repositories/base_sensor/queryjobs", _Response(200, {"id": "job-123"}))
    fake.route(
        "GET",
        job_path,
        _Response(200, {
            "done": True,
            "events": [{"aid": "dev-001", "event": index} for index in range(110)],
            "metaData": {"eventCount": 110, "costs": {"staticCost": 1.5}, "warnings": []},
        }),
    )

    result = client.search_ngsiem(
        query,
        "2026-11-12T14:14:09Z",
        "2026-11-19T14:14:09Z",
    )

    assert result["success"] is True
    assert result["event_count"] == 110 and len(result["events"]) == 100
    assert result["costs"] == {"staticCost": 1.5}
    assert fake.calls[0][:4] == (
        "POST",
        "/humio/api/v1/repositories/base_sensor/queryjobs",
        None,
        {
            "queryString": f'{query} | head(100)',
            "start": "604800s",
            "end": "0s",
            "timeZone": "UTC",
            "isLive": False,
            "allowEventSkipping": True,
        },
    )
    assert fake.calls[1][0:4] == (
        "GET",
        job_path,
        {"paginationLimit": 100, "paginationOffset": 0},
        None,
    )


@pytest.mark.parametrize(
    "query,start,end",
    [
        ("", "2026-11-18T14:14:09Z", "2026-11-19T14:14:09Z"),
        ("aid=*", "2026-11-18T14:14:09Z", "2026-11-19T14:14:09Z"),
        ('aid="dev-001" OR aid="*"', "2026-11-18T14:14:09Z", "2026-11-19T14:14:09Z"),
        ('aid="dev-001"', "invalid", "2026-11-19T14:14:09Z"),
        ('aid="dev-001"', "2026-11-19T14:14:09Z", "2026-11-18T14:14:09Z"),
        ('aid="dev-001"', "2026-11-11T14:14:09Z", "2026-11-19T14:14:09Z"),
    ],
)
def test_ngsiem_search_rejects_invalid_or_unbounded_inputs(fake, client, query, start, end):
    with pytest.raises(IntegrationError, match="NGSIEM"):
        client.search_ngsiem(query, start, end)
    assert fake.calls == []


def test_ngsiem_search_rejects_an_unsafe_repository(fake):
    unsafe = FalconEDRClient(
        FalconHttpClient("https://api.crowdstrike.com", "cid", "sec"),
        ngsiem_repository="../base_sensor",
    )
    with pytest.raises(IntegrationError, match="repository"):
        unsafe.search_ngsiem("aid=*", "2026-11-18T00:00:00Z", "2026-11-19T00:00:00Z")
    assert fake.calls == []


def test_ngsiem_search_rejects_unscoped_or_unbounded_cql(fake, client):
    with pytest.raises(IntegrationError, match="must start with"):
        client.search_ngsiem(
            "aid=* | head(100)",
            "2026-11-18T00:00:00Z",
            "2026-11-19T00:00:00Z",
        )
    assert fake.calls == []


def test_ngsiem_search_timeout_stops_the_query_job(fake, client, monkeypatch):
        from src.integrations.edr.falcon import falcon_client

        monkeypatch.setattr(falcon_client, "_NGSIEM_QUERY_TIMEOUT_SECONDS", 0)
        fake.route("POST", "/humio/api/v1/repositories/base_sensor/queryjobs", _Response(200, {"id": "job-123"}))
        fake.route("DELETE", "/humio/api/v1/repositories/base_sensor/queryjobs/job-123", _Response(200, {}))

        with pytest.raises(IntegrationError, match="did not finish within"):
            client.search_ngsiem(
                'aid="dev-001" | head(100)',
                "2026-11-18T00:00:00Z",
                "2026-11-19T00:00:00Z",
            )
        assert [call[:2] for call in fake.calls] == [
            ("POST", "/humio/api/v1/repositories/base_sensor/queryjobs"),
            ("DELETE", "/humio/api/v1/repositories/base_sensor/queryjobs/job-123"),
        ]


def test_list_detections_keeps_the_query_order_even_if_falcon_scrambles_the_details(fake, client):
    """Seen against a live tenant: the entities call does not echo the IDs in the order sent."""
    ids = ["a-newest", "b-middle", "c-oldest"]
    alerts = {i: {**ALERT, "composite_id": i} for i in ids}
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": ids}))
    fake.route(
        "POST", "/alerts/entities/alerts/v2",
        _Response(200, {"resources": [alerts["c-oldest"], alerts["a-newest"], alerts["b-middle"]]}),
    )
    assert [d.id for d in client.list_detections(limit=3)] == ids


def test_an_id_the_details_call_did_not_return_is_skipped_not_fatal(fake, client):
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": ["a", "gone", "b"]}))
    fake.route(
        "POST", "/alerts/entities/alerts/v2",
        _Response(200, {"resources": [{**ALERT, "composite_id": "b"}, {**ALERT, "composite_id": "a"}]}),
    )
    assert [d.id for d in client.list_detections()] == ["a", "b"]


def test_list_detections_is_sorted_newest_first_even_when_falcon_is_not(fake, client):
    """Seen on a live tenant: the open endpoint alerts did not come back in time order."""
    def at(i, day):
        return {**ALERT, "composite_id": i, "created_timestamp": f"2026-11-{day:02d}T10:00:00Z"}

    ids = ["old", "newest", "middle"]
    fake.route("GET", "/alerts/queries/alerts/v2", _Response(200, {"resources": ids}))
    fake.route("POST", "/alerts/entities/alerts/v2",
               _Response(200, {"resources": [at("middle", 10), at("old", 1), at("newest", 20)]}))
    assert [d.id for d in client.list_detections()] == ["newest", "middle", "old"]


def test_alerts_are_fetched_by_id_in_one_call_per_thousand(client, monkeypatch):
    sent = []

    def post(path, json):
        sent.append(len(json["composite_ids"]))
        return {"resources": [{"composite_id": i} for i in json["composite_ids"]]}

    monkeypatch.setattr(client._http, "post", post)
    assert len(client.get_detections_by_ids([f"x{n}" for n in range(1001)])) == 1001
    assert client.get_detections_by_ids([]) == []
    assert sent == [1000, 1]
