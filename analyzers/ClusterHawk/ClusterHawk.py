#!/usr/bin/env python3
# encoding: utf-8

import ipaddress
import time

import requests
from cortexutils.analyzer import Analyzer

ATTEMPTS = 5

# Cluster ids that name no trained cluster.
SENTINEL_NAMES = {-1: "Fits no cluster", -2: "Honeypot", -3: "Never analyzed"}

def is_public(ip):
    """Whether ClusterHawk takes the address: publicly routable, as its API checks it."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not (address.is_multicast or address.is_reserved)


def retry_seconds(value):
    try:
        return max(1, int(value))
    except (TypeError, ValueError):
        return 5


def error_text(response):
    """The API's error envelope as one line, with the request id support asks for."""
    try:
        error = response.json()["error"]
        message = error["message"]
    except (KeyError, TypeError, ValueError):
        error, message = {}, response.reason
    details = error.get("details") or {}
    text = "ClusterHawk answered HTTP {}: {}".format(response.status_code, message)
    fields = [
        "{}: {}".format(e.get("field"), e.get("message"))
        for e in details.get("errors") or []
    ]
    if fields:
        text += " ({})".format("; ".join(fields))
    if details.get("request_id"):
        text = "{}. Request id: {}".format(text.rstrip("."), details["request_id"])
    return text


def cluster_text(cluster, names):
    if cluster is None:
        return "Not recorded"
    name = names.get(str(cluster))
    if name:
        return "{} (cluster {})".format(name, cluster)
    return SENTINEL_NAMES.get(cluster, "Cluster {}".format(cluster))


def confidence_text(confidence):
    return "-" if confidence is None else "{:.1f}%".format(confidence * 100)


def kind_case(row):
    """The row's kind, with an out_of_distribution row narrowed to its cause when one is told."""
    kind = row.get("kind")
    if kind != "out_of_distribution":
        return kind
    codes = (row.get("degraded_reasons") or []) + (
        (row.get("explanation") or {}).get("caveats") or []
    )
    causes = ("not_placed", "like_noise_hosts", "spread_scores")
    return next((c for c in causes if c in codes), kind)


def reasons_to_note(row):
    """The row's degraded reasons, without those that only describe how a placed host was read
    when the row names no cluster."""
    reasons = row.get("degraded_reasons") or []
    cluster = row.get("predicted_cluster")
    if row.get("kind") == "no_input_features":
        return []
    if isinstance(cluster, int) and cluster >= 0:
        return reasons
    return [r for r in reasons if r not in ("oov", "missing_excess")]


class ClusterHawkAnalyzer(Analyzer):
    def __init__(self):
        Analyzer.__init__(self)
        api_key = self.get_param("config.api_key", None, "Missing ClusterHawk API key")
        self.model_name = self.get_param(
            "config.model_name", None, "Missing ClusterHawk model name"
        )
        base_url = self.get_param("config.base_url", "https://clusterhawk.chawkr.com")
        self.api_url = base_url.rstrip("/") + "/api/v1/public"
        self.job_name = self.get_param("config.job_name", "Cortex Analysis")
        self.timeout = self.get_param("config.timeout", 30)
        self.poll_interval = self.get_param("config.poll_interval", 10)
        self.session = requests.Session()
        self.session.headers["X-API-Key"] = api_key

    def request(self, method, path, **kwargs):
        """Send a request, and send it again after a 429 or a 503, or after a network error on a
        read. A submit that fails on the network is not sent again, since the job may already
        exist. Any other error ends the analysis with the API's message."""
        response = None
        for attempt in range(ATTEMPTS):
            try:
                response = self.session.request(
                    method, self.api_url + path, timeout=60, **kwargs
                )
            except (requests.ConnectionError, requests.Timeout):
                response = None
                if method != "GET":
                    break
                time.sleep(2**attempt)
                continue
            retry_after = response.headers.get("Retry-After")
            if response.status_code in (429, 503):
                time.sleep(retry_seconds(retry_after))
                continue
            if response.status_code >= 400:
                self.error(error_text(response))
            return response.json()
        if response is None:
            self.error("Could not reach ClusterHawk at {}".format(self.api_url))
        self.error(error_text(response))

    def wait_for(self, job_id):
        deadline = time.time() + self.timeout * 60
        while True:
            status = self.request("GET", "/jobs/{}/status".format(job_id))
            state = status.get("status")
            if state == "completed":
                return status
            if status.get("completed_at"):
                reason = status.get("error_message") or status.get("status_message")
                self.error(
                    "ClusterHawk job {} ended with status {}{}".format(
                        job_id, state, ": {}".format(reason) if reason else ""
                    )
                )
            if time.time() >= deadline:
                self.error(
                    "ClusterHawk job {} is still {} after {} minutes. It keeps running, and its "
                    "results will be in ClusterHawk when it completes.".format(
                        job_id, state, self.timeout
                    )
                )
            time.sleep(self.poll_interval)

    def build_report(self, ip, job_id, status, results):
        block = (results.get("results") or {}).get("prediction") or {}
        row = next(iter(block.get("predictions") or []), None)
        if row is None:
            self.error("ClusterHawk job {} completed without a row for {}".format(job_id, ip))

        names = block.get("cluster_current_names") or {}
        cluster = row.get("predicted_cluster")
        case = kind_case(row)
        descriptions = block.get("cluster_descriptions") or {}
        described = (descriptions.get("clusters") or {}).get(str(cluster))
        explanation = row.get("explanation") or {}
        return {
            "job_id": job_id,
            "model_name": status.get("model_name") or self.model_name,
            "pipeline_type": results.get("pipeline_type"),
            "completed_at": results.get("completed_at"),
            "kind_case": case,
            "cluster_text": (
                "Not placed"
                if row.get("predicted_cluster", "missing") is None
                else cluster_text(cluster, names)
            ),
            "cluster_tag": (
                None
                if cluster is None
                else names.get(str(cluster)) or SENTINEL_NAMES.get(cluster) or str(cluster)
            ),
            "confidence_text": confidence_text(row.get("confidence")),
            "candidates": [
                {
                    "cluster_text": cluster_text(c.get("cluster_id"), names),
                    "confidence_text": confidence_text(c.get("confidence")),
                }
                for c in row.get("candidates") or []
            ],
            "cluster_description": (
                dict(described, training_date=descriptions.get("training_date"))
                if described
                else None
            ),
            "notes": reasons_to_note(row),
            "model_marks": block.get("model_marks") or {},
            "signals": [
                {
                    "cluster_text": cluster_text(c.get("cluster_id"), names),
                    "toward": c.get("toward") or [],
                    "away": c.get("away") or [],
                }
                for c in explanation.get("candidates") or []
                if c.get("toward") or c.get("away")
            ],
            "prediction": row,
        }

    def summary(self, raw):
        if raw["cluster_tag"] is None:
            return {"taxonomies": []}
        tag = self.build_taxonomy("info", "ClusterHawk", "Cluster", raw["cluster_tag"])
        return {"taxonomies": [tag]}

    def artifacts(self, raw):
        # The report holds the cluster's values beside the host's; extracting them would
        # attach other hosts' data to this observable.
        return []

    def run(self):
        if self.data_type != "ip":
            self.notSupported()
        ip = self.get_data().strip()
        if not is_public(ip):
            self.error(
                "{} is not a public IP address; ClusterHawk places public addresses".format(ip)
            )
        try:
            job = self.request(
                "POST",
                "/predict",
                json={
                    "model_name": self.model_name,
                    "ip_addresses": [ip],
                    "job_name": "{} - {}".format(self.job_name, int(time.time())),
                },
            )
            job_id = job["job_id"]
            status = self.wait_for(job_id)
            results = self.request("GET", "/jobs/{}/results".format(job_id))
            report = self.build_report(ip, job_id, status, results)
        except (AttributeError, KeyError, TypeError, ValueError) as e:
            self.error("Unexpected answer from ClusterHawk: {!r}".format(e))
        self.report(report)


if __name__ == "__main__":
    ClusterHawkAnalyzer().run()
