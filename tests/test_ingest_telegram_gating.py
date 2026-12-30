#!/usr/bin/env python3
"""
Unit tests for Telegram alert liquidity gating in ingest_pair_created.py.
"""

import os
import sys
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

try:
    import requests  # noqa: F401
except ImportError:
    sys.modules["requests"] = MagicMock()

import ingest_pair_created as ipc
from solidity_auditor.tools.fetch_and_audit import init_db

WBNB = "0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c"


def _setup_db():
    conn = init_db(":memory:")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS token_queue (
            address TEXT PRIMARY KEY,
            symbol TEXT,
            market_cap_usd REAL,
            liquidity_usd REAL,
            source TEXT,
            discovered_at TEXT,
            status TEXT
        )
    """)
    conn.commit()
    with patch.object(ipc, "get_total_pairs", return_value=0):
        ipc.init_ingest_state(conn)
    ipc.update_ingest_state(conn, 0)
    return conn


def test_pre_lp_proxy_does_not_alert_or_consume_cap(monkeypatch):
    conn = _setup_db()
    monkeypatch.setenv("TELEGRAM_PUBLIC_CHANNEL", "@signetbsc")

    pairs = [
        # index 0: $0 Pre-LP EIP-1167 proxy (should be skipped for Telegram)
        ("0xpair0", "0xtoken0_7777", 0.0, {"isProxy": True, "type": "EIP-1167", "implementation": "0ximpl"}),
        # index 1: >= $5,000 EIP-1167 proxy (should alert as Proxy Detected)
        ("0xpair1", "0xtoken1_proxy", 12500.0, {"isProxy": True, "type": "EIP-1167", "implementation": "0ximpl"}),
        # index 2: >= $5,000 non-proxy (should alert as High-Liquidity Launch)
        ("0xpair2", "0xtoken2_liq", 75000.0, {"isProxy": False}),
    ]

    sent_messages = []
    proxy_lookups = []

    def fake_resolve_proxy(token):
        proxy_lookups.append(token)
        for _, tok, _, pinfo in pairs:
            if tok == token:
                return pinfo
        return {"isProxy": False}

    def fake_est_liq(t0, t1, r0, r1):
        for _, tok, liq, _ in pairs:
            if tok == t1:
                return liq
        return 0.0

    with patch.object(ipc, "rpc_call", return_value="0x100"), \
         patch.object(ipc, "get_total_pairs", return_value=len(pairs)), \
         patch.object(ipc, "get_pair_at_index", side_effect=lambda i, block_tag=None: pairs[i][0]), \
         patch.object(ipc, "get_pair_tokens", side_effect=lambda p, block_tag=None: (WBNB, next(t for pa, t, _, _ in pairs if pa == p))), \
         patch.object(ipc, "get_pair_reserves", return_value=(0, 0)), \
         patch.object(ipc, "estimate_liquidity_usd", side_effect=fake_est_liq), \
         patch.object(ipc, "resolve_proxy", side_effect=fake_resolve_proxy), \
         patch.object(ipc, "post_telegram_message", side_effect=lambda ch, msg: sent_messages.append((ch, msg))), \
         patch.object(ipc.time, "sleep", return_value=None):
        processed, dupes = ipc.process_new_pairs(conn, auto_audit=False)

    assert processed == 3
    assert dupes == 0
    # Pre-LP token should not even trigger resolve_proxy
    assert proxy_lookups == ["0xtoken1_proxy", "0xtoken2_liq"]
    assert len(sent_messages) == 2
    assert "EIP-1167 Proxy Detected" in sent_messages[0][1]
    assert "0xtoken1_proxy" in sent_messages[0][1]
    assert "$12,500" in sent_messages[0][1]
    assert "High-Liquidity Launch" in sent_messages[1][1]
    assert "0xtoken2_liq" in sent_messages[1][1]
    assert "$75,000" in sent_messages[1][1]
