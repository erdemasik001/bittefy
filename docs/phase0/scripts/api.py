import inspect, bittensor as bt
print("AsyncSubtensor" in dir(bt), "Subtensor" in dir(bt))
S = bt.Subtensor
print("Subtensor public:", [n for n in dir(S) if not n.startswith('_')])
print("init sig:", inspect.signature(S.__init__))
for attr in ("identity","subnets","at","query"):
    a = getattr(S, attr, None); print(attr, type(a), a)
