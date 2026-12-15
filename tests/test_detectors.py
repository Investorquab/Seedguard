import json
import os

import pytest

from seedguard import detectors as d
from seedguard.detectors import REDACT, WARN, detect_all

from .vectors import EVM_KEY, SEED_12, SEED_12_BAD, SEED_24, TX_HASH, WIF, XPRV


def kinds(text, **kw):
    return [(f.kind, f.action) for f in detect_all(text, **kw)]


# -- BIP39 -------------------------------------------------------------------

def test_wordlist_is_canonical():
    words = d.bip39_words()
    assert len(words) == 2048
    assert words["abandon"] == 0 and words["zoo"] == 2047


def test_checksum_vectors():
    assert d.bip39_checksum_ok(SEED_12.split())
    assert d.bip39_checksum_ok(SEED_24.split())
    assert not d.bip39_checksum_ok(SEED_12_BAD.split())


def test_seed_in_sentence():
    text = f"hey my wallet words are {SEED_12} pls check balance"
    fs = detect_all(text)
    assert [(f.kind, f.confidence) for f in fs] == [("SEED", "high")]
    assert fs[0].value == SEED_12


def test_seed_numbered_multiline():
    numbered = "\n".join(f"{i + 1}. {w}" for i, w in enumerate(SEED_24.split()))
    fs = detect_all(numbered)
    assert [f.kind for f in fs] == ["SEED"]
    assert fs[0].value.startswith("abandon") and fs[0].value.endswith("art")


def test_seed_comma_separated_uppercase():
    fs = detect_all(SEED_12.upper().replace(" ", ", "))
    assert [f.kind for f in fs] == ["SEED"]


def test_seed_bad_checksum_exact_length_still_redacted():
    fs = detect_all(SEED_12_BAD)
    assert [(f.kind, f.confidence, f.action) for f in fs] == [("SEED", "medium", REDACT)]


def test_normal_prose_not_seed():
    prose = ("Can you help me write a short story about a brave knight who must cross a dark forest "
             "to find a lost child before winter arrives in the old village by the river")
    assert [f for f in detect_all(prose) if f.kind == "SEED"] == []


# -- hex keys ----------------------------------------------------------------

def test_evm_key_with_context():
    assert kinds(f"PRIVATE_KEY={EVM_KEY}")[0] == ("ENV_SECRET", REDACT) or \
        kinds(f"PRIVATE_KEY={EVM_KEY}")[0] == ("EVM_KEY", REDACT)
    assert kinds(f"here is my private key {EVM_KEY}") == [("EVM_KEY", REDACT)]


def test_tx_hash_untouched():
    assert kinds(f"tx hash {TX_HASH} confirmed") == []
    assert kinds(f"see {TX_HASH}") == []  # 0x + no context = probably a hash


def test_bare_hex_no_context_warns():
    bare = EVM_KEY[2:]
    assert kinds(f"value: {bare}") == [("HEX_KEY", WARN)]
    assert kinds(f"sha256 {bare}") == []


# -- bitcoin / solana --------------------------------------------------------

def test_wif_and_xprv():
    assert kinds(f"import {WIF} into electrum") == [("WIF", REDACT)]
    assert kinds(XPRV) == [("XPRV", REDACT)]
    broken = WIF[:-1] + ("j" if WIF[-1] != "j" else "k")
    assert kinds(broken) == []


def test_solana_base58_secret():
    raw = os.urandom(64)
    key = d.b58encode(raw)
    assert kinds(f"solana key {key}") == [("SOL_KEY", REDACT)]
    assert kinds(f"my phantom private key is {key}") == [("SOL_KEY", REDACT)]


def test_solana_signature_not_redacted():
    sig = d.b58encode(os.urandom(64))  # tx signatures are 64-byte base58 too
    assert kinds(f"tx signature {sig} confirmed") == []
    assert kinds(f"https://solscan.io/tx/{sig}") == []
    assert kinds(f"result: {sig}") == [("SOL_KEY", WARN)]  # no context -> warn only


def test_near_secret_key():
    sk = "ed25519:" + d.b58encode(os.urandom(64))
    pk = "ed25519:" + d.b58encode(os.urandom(32))
    fs = detect_all(f"near credentials {sk}")
    assert [(f.kind, f.value) for f in fs] == [("NEAR_KEY", sk)]
    assert kinds(f"public key {pk}") == []


def test_solana_address_not_flagged():
    addr = d.b58encode(os.urandom(32))
    assert kinds(f"send to {addr}") == []


def test_solana_keypair_json():
    arr = json.dumps(list(os.urandom(64)))
    assert kinds(f"id.json: {arr}") == [("SOL_KEYPAIR", REDACT)]


# -- PEM / API keys / env ----------------------------------------------------

def test_pem():
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"
    assert kinds(pem) == [("PEM_KEY", REDACT)]
    escaped = pem.replace("\n", "\\n")  # as it appears inside JSON strings
    assert kinds(escaped) == [("PEM_KEY", REDACT)]


@pytest.mark.parametrize("key,detail", [
    ("sk-ant-api03-" + "a" * 40, "anthropic"),
    ("sk-or-v1-" + "ab" * 32, "openrouter"),
    ("sk-proj-" + "Z" * 40, "openai"),
    ("ghp_" + "x" * 36, "github"),
    ("AKIA" + "ABCDEFGHIJKLMNOP", "aws"),
    ("123456789:AA" + "b" * 33, "telegram-bot"),
    ("AIza" + "c" * 35, "google"),
])
def test_api_keys(key, detail):
    fs = detect_all(f"use {key} please")
    assert [(f.kind, f.detail) for f in fs] == [("API_KEY", detail)]


def test_env_file():
    env = 'OPENAI_MODEL=gpt-4\nDB_PASSWORD="hunter2hunter2"\nexport STRIPE_SECRET=abcdefgh12345\nKEY_PATH=/home/me/key.pem\nMAX_TOKENS=4096\n'
    fs = detect_all(env)
    assert [(f.kind, f.detail, f.value) for f in fs] == [
        ("ENV_SECRET", "DB_PASSWORD", "hunter2hunter2"),
        ("ENV_SECRET", "STRIPE_SECRET", "abcdefgh12345"),
    ]


def test_json_config():
    fs = detect_all('{"private_key": "super-secret-value-123", "public_key": "abcdefghijk"}')
    assert [(f.detail, f.value) for f in fs] == [("private_key", "super-secret-value-123")]


# -- OTP ---------------------------------------------------------------------

def test_otp():
    assert kinds("Your verification code is 482913. It expires in 10 minutes.") == [("OTP", REDACT)]
    assert kinds("Use 2FA code: 7712") == [("OTP", REDACT)]
    assert kinds("HTTP status code 404 on port 8080") == []
    assert kinds("I was born in 1994 and have 3 cats") == []


def test_otp_can_be_disabled():
    assert kinds("Your verification code is 482913.", enabled=["seed"]) == []


OTP_CODE = "48" + "29" + "13"


def test_otp_ignores_digits_inside_longer_tokens():
    # A provider tool id with digits and an accidental "oTp", ids and hashes
    # that end in digits, and digits followed by letters are not codes, even
    # with "otp" or "2fa" nearby.
    tool_id = "toolu_" + "01" + "93" + "kQmXaE" + "oT" + "pw3nRb7LdYhZ"
    assert kinds(tool_id) == []
    assert kinds("toolu_" + "01" + "QmX" + OTP_CODE + "KbZ" + "oT" + "pw3nR") == []  # upper case both sides
    assert kinds("resp_" + "0b" + "2fa" + "9c1e7d" + "48" + "21") == []  # id that ends in digits
    assert kinds("3198bc9c-6672-2fab-d995-9c1e" + "74" + "82" + "91" + "38") == []  # UUID that ends in digits
    assert kinds("Check otp handling in commit 23fa" + "56" + "78" + "90" + "abcdef") == []
    assert kinds("Check otp for " + OTP_CODE + "abc done") == []
    assert kinds("Check otp for " + OTP_CODE + "Z done") == []
    assert kinds("Check otp for abcdef" + OTP_CODE + " done") == []
    # A digit run longer than eight characters is not a code in any script, and
    # neither is a run shorter than four.
    assert kinds("verification " + "".join(str(i % 10) for i in range(9))) == []
    assert kinds("verification " + "".join(chr(0xFF10 + i % 10) for i in range(12))) == []
    assert kinds("verification 9" + "14") == []


def test_otp_token_prefix_limit_is_six_characters():
    # Five characters before the digits still separate them, six do not.
    assert kinds("otp abcde" + OTP_CODE) == [("OTP", REDACT)]
    assert kinds("otp abcdef" + OTP_CODE) == []
    assert kinds("otp ABCDEF" + OTP_CODE) == []
    assert kinds("otp abc_e" + OTP_CODE) == [("OTP", REDACT)]
    assert kinds("otp abc_ef" + OTP_CODE) == []
    # The prefix is any ASCII letter, not only hex digits.
    assert kinds("otp ghijkl" + OTP_CODE) == []
    assert kinds("otp call_xyzwvu" + OTP_CODE) == []
    # Non-ASCII letters never count: six Cyrillic letters before, or Japanese after.
    assert kinds("otp " + "\u0436" * 6 + OTP_CODE) == [("OTP", REDACT)]
    assert kinds("otp " + OTP_CODE + "\u3067\u3059") == [("OTP", REDACT)]


OTP_REAL_SHAPES = {
    "plain": "Your verification code is {c}.",
    "colon": "otp: {c}",
    "html": "<p>Your OTP is <b>{c}</b></p>",
    "suffix_context": "Enter {c} as your 2FA code.",
    "glued_prefix": "OTP{c}",
    "underscore_prefix": "otp_{c}",
    "underscore_markdown": "Your code is _{c}_",
    "percent_encoded_newline": "code is%0A{c}",
    "quoted_printable": "otp=3D{c}",
    "ansi_bold": "otp \x1b[1m{c}\x1b[0m",
    "ansi_bold_escaped": "otp \\u001b[1m{c}",
}


@pytest.mark.parametrize("name", sorted(OTP_REAL_SHAPES))
def test_standalone_otp_is_still_redacted(name):
    assert kinds(OTP_REAL_SHAPES[name].format(c=OTP_CODE)) == [("OTP", REDACT)]


def test_otp_after_a_json_escape_is_still_redacted():
    # Tool results arrive as JSON text: a code on its own line follows "\n", and
    # json.dumps writes a non-ASCII separator as \uXXXX ending in a hex letter.
    body = "Hi,\n\nYour verification code is:\n\n" + OTP_CODE + "\n\nIt expires in 10 minutes."
    text = json.dumps({"body": body})
    assert "\\n" + OTP_CODE in text  # the code really follows an escape
    assert kinds(text) == [("OTP", REDACT)]
    assert kinds(json.dumps(json.dumps(body))) == [("OTP", REDACT)]  # escaped twice
    assert kinds(json.dumps("otp:\t" + OTP_CODE)) == [("OTP", REDACT)]
    assert kinds(json.dumps("otp\r\n" + OTP_CODE)) == [("OTP", REDACT)]
    for sep in ("\u200b", "\u202f", "\u201c", "\uff1a"):
        escaped = json.dumps("Your verification code is" + sep + OTP_CODE)
        assert "\\u" in escaped
        assert [f.value for f in detect_all(escaped)] == [OTP_CODE]  # exactly the code


# -- idempotency -------------------------------------------------------------

def test_placeholders_never_rematched():
    text = "PRIVATE_KEY=[[sg:EVM_KEY_abc123]] and [[sg:SEED_00ff00]]"
    assert detect_all(text) == []
