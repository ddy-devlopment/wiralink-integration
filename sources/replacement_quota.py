"""Accounting component for an eligible VMess account on a rebuilt node.

Caller supplies authenticated archive records and an independently retrieved
panel checkpoint. A successful check is not permission to publish a client.
"""
import json
import os
import tempfile
import uuid
from pathlib import Path

from quota_accounting import checkpoint_identity, validate_checkpoint
from quota_reconciliation import state_fingerprint


def verify_replacement_quota(entitlement_id, account, *, archived, panel,
                             limit_bytes, vendor_limit, vendor_usage, exhausted=False):
    period = account.get('quotaPeriodId')
    if (account.get('protocol') != 'vmess' or account.get('access') not in ('active', 'resume')
            or not isinstance(period, str) or not period.strip()):
        raise ValueError('REPLACEMENT_QUOTA_BINDING_UNCONFIRMED')
    identity = checkpoint_identity(entitlement_id, account)
    for checkpoint in (archived, panel):
        validate_checkpoint(checkpoint, identity=identity, period_id=period)
        if checkpoint['status'] != 'confirmed':
            raise ValueError('REPLACEMENT_QUOTA_UNCONFIRMED')
    # The vendor file is only a projection. Never bill its extra bytes or
    # change either authoritative checkpoint. Cap forgiveness at 0.1% / 1 MiB.
    used = archived['usedBytes']
    if (type(limit_bytes) is not int or type(vendor_limit) is not int or limit_bytes <= 0
            or limit_bytes != vendor_limit or type(vendor_usage) is not int
            or not 0 <= vendor_usage - used <= min(limit_bytes // 1000, 1024**2)
            or (vendor_usage >= limit_bytes and not (exhausted and vendor_usage == used))):
        raise ValueError('REPLACEMENT_QUOTA_USAGE_OR_LIMIT_CONFLICT')
    # Equal usage alone does not prove equal baselines for the next sample.
    if archived != panel:
        raise ValueError('REPLACEMENT_QUOTA_CHECKPOINT_DIVERGED')
    return {'periodId': period, 'limitBytes': limit_bytes, 'usedBytes': used}


def stage_checkpoint(state, entitlement_id, account, *, archived_raw, expected_fingerprint, **terms):
    """Install original bytes in a protected Linux state directory, without enabling access.

    Caller holds the node flock, has verified an empty target namespace, fenced
    writers and fetched current terms from the panel. Never overwrite an existing
    ledger (even on retry); uncertain dispatch goes through receipt lookup.
    """
    if str(uuid.UUID(entitlement_id)) != entitlement_id or type(archived_raw) is not bytes or len(archived_raw) > 65536:
        raise ValueError('REPLACEMENT_QUOTA_BINDING_UNCONFIRMED')
    if state_fingerprint(archived_raw) != expected_fingerprint:
        raise ValueError('REPLACEMENT_QUOTA_CHECKPOINT_DIVERGED')
    archived = json.loads(archived_raw)
    result = verify_replacement_quota(entitlement_id, account, archived=archived, **terms)
    dest = Path(state) / ('quota-' + entitlement_id + '.json')
    with tempfile.NamedTemporaryFile(dir=state, prefix='.replacement-', delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(archived_raw)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            stream.close()
            temp.unlink()
            raise
    try:
        # A hard link publishes a complete file exclusively, including against a
        # competing publisher. An existing dangling symlink also blocks publication.
        os.link(temp, dest)
    finally:
        temp.unlink()
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if state_fingerprint(dest.read_bytes()) != expected_fingerprint:
        raise ValueError('REPLACEMENT_QUOTA_READBACK_FAILED')
    return dict(result, quotaStateFingerprint=expected_fingerprint)
