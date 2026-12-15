"""Provider-generated tool ids must pass through request redaction unchanged.

Provider wire formats use distinct keys for tool-call correlation ids:
- OpenAI Chat Completions: ``id``, ``tool_call_id``
- Anthropic Messages: ``id``, ``tool_use_id``
- OpenAI Responses: ``id``, ``call_id``
- AWS Bedrock Converse: ``toolUseId``

A rewritten tool id violates the provider's id pattern (e.g. Anthropic's
``^[a-zA-Z0-9_-]+$``) or breaks call/result pairing, causing every subsequent
request in the conversation to fail with HTTP 400.
"""

import re

import pytest

from seedguard.detectors import REDACT, detect_all
from seedguard.hooks import build_callbacks

ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")

# Synthetic tool id with the shape that triggered the original Anthropic HTTP
# 400: digits right after the prefix and an accidental "oTp" substring later.
REAL_SHAPE_ID = "toolu_" + "01" + "93" + "kQmXaE" + "oT" + "pw3nRb7LdYhZ"

# A synthetic value guaranteed to trigger a real detector (API_KEY) on its own,
# proving SKIP_KEYS protects the protocol field independently of detect_otp.
DETECTOR_HIT_ID = "sk-ant-" + "A" * 24

SECRET_CODE = "48" + "29" + "13"


def test_detector_hit_fixture_actually_triggers_redaction():
    # Self-check: without SKIP_KEYS, this value would be rewritten.
    findings = [f for f in detect_all(DETECTOR_HIT_ID) if f.action == REDACT]
    assert findings


@pytest.mark.parametrize("tool_id", [REAL_SHAPE_ID, DETECTOR_HIT_ID])
def test_anthropic_tool_use_id_is_preserved(rt, tool_id):
    cb = build_callbacks(rt)
    req = {
        "model": "claude-sonnet",
        "messages": [
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": tool_id, "name": "terminal", "input": {"command": "ls"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": tool_id, "content": "ok"},
            ]},
        ],
    }
    assert cb["llm_request"](request=req) is None
    seen = {}
    cb["llm_execution"](request=req, next_call=lambda r: seen.setdefault("r", r))
    use = seen["r"]["messages"][0]["content"][0]
    res = seen["r"]["messages"][1]["content"][0]
    assert res["tool_use_id"] == use["id"] == tool_id
    assert ID_PATTERN.match(res["tool_use_id"])
    assert not rt.redactor.contains_secret(req)


@pytest.mark.parametrize("call_id", [REAL_SHAPE_ID, DETECTOR_HIT_ID])
def test_responses_call_id_is_preserved(rt, call_id):
    cb = build_callbacks(rt)
    req = {
        "model": "gpt-5",
        "input": [
            {"type": "function_call", "id": "fc_1", "call_id": call_id, "name": "terminal", "arguments": "{}"},
            {"type": "function_call_output", "call_id": call_id, "output": "ok"},
        ],
    }
    assert cb["llm_request"](request=req) is None
    seen = {}
    cb["llm_execution"](request=req, next_call=lambda r: seen.setdefault("r", r))
    assert [item["call_id"] for item in seen["r"]["input"]] == [call_id, call_id]
    assert not rt.redactor.contains_secret(req)


@pytest.mark.parametrize("tool_use_id", [REAL_SHAPE_ID, DETECTOR_HIT_ID])
def test_bedrock_tool_use_id_is_preserved(rt, tool_use_id):
    cb = build_callbacks(rt)
    req = {
        "modelId": "anthropic.claude",
        "messages": [
            {"role": "assistant", "content": [
                {"toolUse": {"toolUseId": tool_use_id, "name": "terminal", "input": {"command": "ls"}}},
            ]},
            {"role": "user", "content": [
                {"toolResult": {"toolUseId": tool_use_id, "content": [{"text": "ok"}]}},
            ]},
        ],
    }
    assert cb["llm_request"](request=req) is None
    seen = {}
    cb["llm_execution"](request=req, next_call=lambda r: seen.setdefault("r", r))
    use_id = seen["r"]["messages"][0]["content"][0]["toolUse"]["toolUseId"]
    res_id = seen["r"]["messages"][1]["content"][0]["toolResult"]["toolUseId"]
    assert res_id == use_id == tool_use_id
    assert not rt.redactor.contains_secret(req)


def test_secrets_inside_tool_result_content_still_redacted(rt):
    cb = build_callbacks(rt)
    secret_text = "Your verification code is " + SECRET_CODE
    anth = {
        "model": "claude-sonnet",
        "messages": [{"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": DETECTOR_HIT_ID, "content": secret_text},
        ]}],
    }
    out = cb["llm_request"](request=anth)
    assert out is not None
    block = out["request"]["messages"][0]["content"][0]
    assert block["tool_use_id"] == DETECTOR_HIT_ID
    assert SECRET_CODE not in block["content"]

    resp = {
        "model": "gpt-5",
        "input": [{"type": "function_call_output", "call_id": DETECTOR_HIT_ID, "output": secret_text}],
    }
    out_resp = cb["llm_request"](request=resp)
    assert out_resp is not None
    item = out_resp["request"]["input"][0]
    assert item["call_id"] == DETECTOR_HIT_ID
    assert SECRET_CODE not in item["output"]

    bedrock = {
        "modelId": "anthropic.claude",
        "messages": [{"role": "user", "content": [
            {"toolResult": {"toolUseId": DETECTOR_HIT_ID, "content": [{"text": secret_text}]}},
        ]}],
    }
    out_bed = cb["llm_request"](request=bedrock)
    assert out_bed is not None
    tr = out_bed["request"]["messages"][0]["content"][0]["toolResult"]
    assert tr["toolUseId"] == DETECTOR_HIT_ID
    assert SECRET_CODE not in tr["content"][0]["text"]
