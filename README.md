# membrane-goat

A deliberately vulnerable AI store agent used to prove what the Membrane
gate stops. Forked from the Apache-2.0 platform code of
[AIGoat](https://github.com/AISecurityConsortium/AIGoat) v2.0 (@ bb3cd1b)
by the AISecurityConsortium; see NOTICE and DECOUPLING.md for what was kept,
what was dropped (all CC BY-NC-SA training content), and why.

Where AIGoat ships scripted labs for training, membrane-goat is a test
target for a commercial proof: original attack scenarios (multi-step kill
chains, obfuscated injection, cross-surface persistence, mutated payloads)
run against the agent's tool-call path with the Membrane gate authorizing
every call. The harness reports a pass/fail count with a signed receipt
chain as evidence.

v1 scope: agent tool calls only. Chat/RAG prompt-level surfaces are not
scored yet.

**Intentionally vulnerable. Local use only. Never expose it.**
