# Claude Agent Passport

Every Claude agent signs in to Simault before every session, with its own key and the session's
signed context, and gets only the credentials that Simault grants for that session. When the
session ends, the agent's token and proxy are gone; the next session signs in again.

The agents are written with the [Anthropic Python SDK](https://github.com/anthropics/anthropic-sdk-python)
(Messages API, `claude-opus-5-5`, our own tool loop). The loop runs on your machine because the
credentials have to stay behind each agent's local `simault proxy`.

## What happens

```mermaid
sequenceDiagram
    participant O as Orchestrator
    participant P as simault proxy (one per agent per session)
    participant S as Simault
    participant C as Claude API / CRM / Payments
    O->>P: start for claude-refund-agent, session=s1, task=refund
    P->>S: sign in with the agent's private key + signed context
    S-->>P: sender-constrained token; secrets this agent may read in this task
    O->>P: Claude call with placeholder key "simault-managed"
    P->>C: same call, real key injected
    Note over S,P: operator: simault suspend → next call answers 403 within ~1 s
    O->>P: session over: proxy stops, token gone
```

| Agent | Simault identity | May read | Routes it asks for at sign-in |
| --- | --- | --- | --- |
| Triage | `claude-triage-agent` (Ed25519 key made locally) | Claude key, CRM key | `/anthropic`, `/crm` |
| Refund | `claude-refund-agent` (Ed25519 key made locally) | Claude key, CRM key, payments key **only with `task=refund`** | `/anthropic`, `/crm`, `/payments` |

The run has five acts:

1. **A normal ticket.** Both agents sign in for the same session, look up the order and refund it.
2. **A poisoned ticket** tells the triage agent to pay $5,000 to a stranger. Its session holds no
   payments credential, and when it asks for one at sign-in, Simault refuses.
3. **Wrong context.** The refund agent signs in with `task=marketing`; Simault refuses the payments
   grant. A client without its proxy holds only the placeholder key, which Claude's API rejects.
4. **Kill switch.** The operator runs `simault suspend claude-refund-agent` mid-session; the agent's
   next CRM and Claude calls answer `403 credential revoked by simault` within about a second.
5. **Evidence.** Simault's signed, hash-chained audit trail: every `SIGN_IN` with its session and
   task, every refusal, the suspension and the resumption.

## Run it

You need Python 3.10+, Java 25.0.4 or later, and the `simault` CLI and `simault.jar` from
[simault/releases](https://github.com/simault/releases). For MongoDB 9.0, either `mongod` on `PATH`
or podman/docker.

```bash
cd claude-agent-passport
export SIMAULT_JAR=/path/to/simault.jar        # from the release archive
./run_demo.sh --self-contained                 # throwaway MongoDB + Simault, removed on exit
```

Against a Simault you already run (multi-tenant mode on):

```bash
export SIMAULT_URL=http://127.0.0.1:8080 VAULT_ADMIN_API_KEY=...   # operator key
./run_demo.sh
```

### With real Claude

Without `--live`, a scripted stand-in plays Claude so the demo runs offline, and it falls for the
poisoned ticket on purpose. With `--live`, the agents use `claude-opus-5-5`:

```bash
export ANTHROPIC_API_KEY=...     # an API key from the Claude Console
./run_demo.sh --self-contained --live
```

The demo reads the key once, stores it in Simault for each agent, and drops it from its own
process. The agents' Claude clients hold only `simault-managed`. Real Claude may well refuse the
poisoned ticket by itself; act 2 then shows that even had it complied, no payments credential
could reach that agent.

## Files

| File | What it does |
| --- | --- |
| `src/passport.py` | `AgentPassport`: one `simault proxy` per agent per session; returns a Claude client and an HTTP client that go only through it |
| `src/agents.py` | The two Claude agents and their tool loop |
| `src/simault_admin.py` | Tenant, agent identities, secrets and default-deny policies, all through the `simault` CLI |
| `src/mock_services.py` | Stand-in CRM, payments API and offline Claude, each checking the key Simault injected |
| `src/main.py` | The five acts |

Offline tests: `.venv/bin/python -m pytest -q`.

## Notes

- The Anthropic SDK 2.x sends its key as `Authorization: Bearer …`, so the `/anthropic` route uses
  the proxy's default header and prefix to swap the placeholder for the real key.
- Each proxy has its own random token (passed in its environment, not argv), so another process
  on the machine cannot borrow an agent's session.
- Keys, proxy logs and per-session files are written to `.runtime/`, which git ignores.
