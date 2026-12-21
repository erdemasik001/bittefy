import bittensor as bt
sub = bt.Subtensor("finney")
C = bt.constants.Commitments if hasattr(bt, "constants") else None
from bittensor._generated import constants as gc, storage as gs
for name in ("MaxFields","InitialDeposit","FieldDeposit"):
    print(name, sub.constant(getattr(gc.Commitments, name)))
print("MaxSpace", sub.query(gs.Commitments.MaxSpace, []))
print("spec_version", sub.spec_version)
# Data enum definition from runtime metadata
s = sub._client._substrate if hasattr(sub, "_client") else None
print(type(s))
