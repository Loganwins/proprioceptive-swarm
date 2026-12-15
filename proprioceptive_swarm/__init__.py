"""proprioceptive_swarm — client SDK for the lens-swarm consensus API.

The package contains NO inference logic by design: all computation is
server-side. Without a valid API key obtained via signup(), the client
raises SwarmNotAuthorized on every call. Nothing works offline.

0.1.13 binds the export envelope to the signed chain: verify_export() now rejects a
changed outer client_id, an injected or altered chain_unparseable_at, selector windows
that contradict the signed event timestamps, and head_index/head_sha claims inconsistent
with the walk (adversarial-audit 2026-11-27 item 5).

0.1.12 hardens the audit-found defects: typed-error health(), pre-wire
validation of huge-int states and export timestamps (no OverflowError, no silent
truncation), sequence/order/count checks in verify_export(), and API-key stripping on
any HTTPS->HTTP downgrade (same host included).

0.1.9 exposes the LIVE swarm control plane (production edge >= 1.8.7):
agents_register/agents_list/agents_gate/agents_remove manage up to 500
agents per account, and judge() runs the positional de-bias consensus
judge (lens-swarm-judge-1.0) over your agents' votes. Gates and judge
calls share the account quota; register/list/remove are free.
"""
from .client import Swarm, SwarmNotAuthorized, SwarmError

__version__ = "0.1.13"
__all__ = ["Swarm", "SwarmNotAuthorized", "SwarmError"]
