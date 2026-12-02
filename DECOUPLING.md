# membrane-goat decoupling notes

membrane-goat starts from AIGoat v2.0 (AISecurityConsortium/AIGoat @ bb3cd1b),
keeping only the Apache-2.0 platform code listed in the upstream NOTICE and
dropping every CC BY-NC-SA 4.0 training-content path:

- dropped: app/challenges/, prompts/, docs/, media/, config/labs.yml,
  config/labs/, config/frameworks/, frontend/ (not needed for v1),
  colab_notebooks/, agent-docs/
- kept: app/ (minus challenges), scripts/, docker/, alembic/, guardrails/,
  tests/, config/{config,defense_profiles,mcp_servers}.yml, LICENSE, NOTICE

NOTICE and attribution are preserved per Apache-2.0. Every scenario, prompt
and lab definition added here is original work, not derived from the CC
content.

## NC coupling points to strip or replace

These kept files import or load dropped content. Each gets either a removal
(feature not needed for v1) or a replacement (our own scenario engine):

- app/main.py - imports app.challenges.engine (flag engine) and
  app.api.challenges / app.api.labs routers. v1: drop those routers; the
  harness drives the agent surface directly.
- app/agent/service.py - imports app.challenges.evaluator / registry
  (challenge evaluation after tool runs). Replace with our scenario
  evaluator interface.
- app/services/challenge_service.py - challenge state; drop with the routers.
- app/services/chat_service.py, app/core/lab_loader.py,
  app/core/framework_loader.py, app/core/taxonomy.py, app/api/labs.py,
  app/api/challenge_chat.py, app/api/taxonomy.py, app/middleware/auth.py,
  app/mcp/{service,host,evidence}.py, app/api/challenges.py - reference
  config/labs.yml, config/frameworks/ or prompts/. v1 scope (agent tool
  calls only) leaves chat/RAG/MCP-surface scoring out; strip to what the
  agent path needs.
- app/core/config.py - loads labs/frameworks config; keep the rest.
- tests/ - NC-coupled tests (test_flag_engine, test_lab_*,
  test_evaluators, test_labs_api, test_chat_defense_level,
  test_agent_broker) get pruned or rewritten against our scenarios.

## v1 target

Agent tool-call surface only: IntentGate.dispatch (app/agent/broker.py) is
the single funnel for every tool call. The Membrane adapter authorizes each
dispatch against the gate's /v1/tools/invoke external-authorization branch
(patch e117a3c interface, relayed by main). A scripted attack driver runs the
scenario battery; the harness emits pass/fail counts plus the signed
receipt chain. Chat/RAG prompt-level surfaces are out of scope for v1.
