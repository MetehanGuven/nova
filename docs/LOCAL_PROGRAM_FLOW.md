# Owned local program flow

In chat, choose “Yerel program araştırması”. Nova starts separate ephemeral Mac loopback document and target servers, creates a project, reads the real document and proposes a bounded plan. Approve in that conversation.

Only the owned fixture executes in this release. Ordinary program sources retain SSRF restrictions; pasted scope text never grants authority. Missing/conflicting scope or absent explicit observe.response permission needs clarification. Execution re-fetches the document and binds its hash, approval and policy to the project/session. Three read-only controlled Chrome page observations use the existing ExperimentRunner gates. Installed Chrome is required; unavailable tools fail rather than simulate success. Kali loopback and Burp 8080 are not the host fixture.

The task is RUNNING until observations/report are persisted. Results return to the same message and survive restart. Old proposals are non-actionable; interrupted research is reported without automatic execution. Reports live beside the configured SQLite DB in reports/, with source and bounded artifact/observation hashes. Anonymous 2xx alone is not a vulnerability.

Opt-in live test: NOVA_TEST_OWNED_BROWSER=1 .venv/bin/python -m pytest bugbounty_ai/tests/test_local_program_flow_41.py -q. It owns its ephemeral servers/Chrome profile and disposable DB/control; it neither uses Kali nor stops user tools.
