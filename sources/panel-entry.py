#!/usr/bin/env python3
"""Restricted panel entry point. Root-owned code; request cannot choose paths."""
import json
from pathlib import Path
import bridge

bridge.STATE = Path('/root/wiralink-vpn/state')
bridge.POLICY = Path('/root/wiralink-vpn/policy.json')
try:
    print(json.dumps(bridge.main()))
except Exception:
    print(json.dumps({'status': 'needs_reconciliation', 'code': 'REMOTE_STATE_UNCONFIRMED'}))
