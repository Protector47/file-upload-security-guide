from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

EX = Path(__file__).resolve().parent.parent / "examples"


def test_bucket_policy_denies_non_tls():
    policy = json.loads((EX / "s3" / "quarantine-bucket-policy.json").read_text())
    sids = {s["Sid"]: s for s in policy["Statement"]}
    assert sids["DenyNonTls"]["Condition"]["Bool"]["aws:SecureTransport"] == "false"
    assert all(s["Effect"] == "Deny" for s in policy["Statement"])


def test_presigned_post_policy_binds_key_type_and_size():
    policy = json.loads((EX / "s3" / "presigned-post-policy.json").read_text())
    conds = policy["conditions"]
    lists = [c for c in conds if isinstance(c, list)]
    assert any(c[0] == "eq" and c[1] == "$key" for c in lists)
    assert any(c[0] == "eq" and c[1] == "$Content-Type" for c in lists)
    assert any(c[0] == "content-length-range" and c[1] >= 1 for c in lists)
    assert not any(c[0] == "starts-with" for c in lists)


def test_imagemagick_policy_denies_by_default():
    root = ET.parse(EX / "imagemagick" / "policy.xml").getroot()
    policies = [p.attrib for p in root.iter("policy")]
    assert {"domain": "delegate", "rights": "none", "pattern": "*"} in policies
    assert {"domain": "coder", "rights": "none", "pattern": "*"} in policies
    assert {"domain": "path", "rights": "none", "pattern": "@*"} in policies
    names = {p.get("name") for p in policies if p.get("domain") == "resource"}
    assert {"memory", "width", "height", "area", "time"} <= names


def test_imagemagick_deny_comes_before_allow():
    root = ET.parse(EX / "imagemagick" / "policy.xml").getroot()
    coder = [p.attrib for p in root.iter("policy") if p.get("domain") == "coder"]
    assert coder[0]["rights"] == "none"


def test_converter_worker_is_locked_down():
    docs = list(yaml.safe_load_all((EX / "kubernetes" / "converter-worker.yaml").read_text()))
    job = next(d for d in docs if d["kind"] == "Job")
    pod = job["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True
    container = pod["containers"][0]
    sc = container["securityContext"]
    assert sc["readOnlyRootFilesystem"] is True
    assert sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"]["drop"] == ["ALL"]
    assert "@sha256:" in container["image"]
    assert container["resources"]["limits"]["memory"]
    assert all("sizeLimit" in v["emptyDir"] for v in pod["volumes"])


def test_converter_egress_is_restricted():
    docs = list(yaml.safe_load_all((EX / "kubernetes" / "converter-worker.yaml").read_text()))
    netpol = next(d for d in docs if d["kind"] == "NetworkPolicy")
    assert "Egress" in netpol["spec"]["policyTypes"]
    for rule in netpol["spec"]["egress"]:
        assert "to" in rule and rule["to"], "egress rules must name a destination"
        assert not any("ipBlock" in t for t in rule["to"])


def test_nginx_content_host_headers():
    conf = (EX / "nginx" / "upload-download.conf").read_text()
    assert "nosniff" in conf
    assert "sandbox" in conf
    assert "default_type application/octet-stream" in conf
    assert "client_max_body_size 11m" in conf
