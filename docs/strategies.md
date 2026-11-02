# Strategies

Built-ins include single-agent classification, neutral validation, adversarial debate,
a separate judge, judge panels, tiered filtering, self-consistency, blind-neutral revision,
and deterministic evidence-ledger decisions. SCA validity uses dependency evidence.

The runner limits model calls, tokens, rounds, time and source fetches. Code-bearing roles
require an approved provider route. `trusted-gateway` uses explicitly configured `LLM_URL`
and `LLM_API_KEY`, with `ALLOW_GATEWAY_CODE=1`. Other provider/connection routes require
their own code-egress approval. Offline tests and demos use `LLM_PROVIDER=mock`.

Strategy Studio validates composed graphs before execution. Promotion uses the benchmark gate;
public code includes no benchmark archive. Build a labelled dataset you are permitted to use.
Built-in cost profiles are hypothetical budgets, not measured latency, cost or accuracy claims.
