# Guest HTTP send authority (v17)

Implemented after `06b3569`; real Burp data-plane acceptance is still blocked by
the existing Kali `127.0.0.1:8080` listener refusing connections. It is not Ready.

## Protocol and source integration

- `BurpControlledExecutor` retains ExperimentRunner/Gates 0–6 and attaches the
  current `NetworkRequestGuard`. The remote transport requires an explicitly
  scoped guest job directory and private host interface. Defaults cannot opt in.
- `GuestSendAuthority` binds TLS only to an explicit private/loopback address.
  The existing VMware credential boundary delivers a pinned server certificate
  and random per-job HMAC key to private guest files. No engine launch token,
  user credential or key is stored in SQLite. Secrets are not frontend state.
- A persistent permit binds request, experiment, group, leg, job and host epoch.
  The supervisor commits STARTING before launching the guest. A fresh supervisor
  check binds Linux boot ID, PID and start ticks before signed activation.
- The guest creates/fsyncs an exclusive attempt marker before contacting host.
  It connects to Burp without sending HTTP bytes, then authenticates to host over
  pinned TLS. Host verifies the HMAC and recorded worker identity. Immediately
  before HTTP write the guest checks decision freshness and its cancel marker.
- One `BEGIN IMMEDIATE` transaction checks current RUNNING session/job, policy
  lifecycle/hash/project binding, permission, approval, clearance, URL/method,
  budgets and exact emergency flags; reserves PROGRAM/SESSION/wire CALL budget,
  consumes the permit and appends audit. It rechecks before commit. Audit failure
  rolls back the reservation and prevents a GO. The guest accepts a decision only
  within 500 ms of beginning consumption (Linux BOOTTIME includes suspend).
- Each leg has a separate job/permit. Replay, concurrent replay, old host epoch,
  stale worker, revoked approval, unreachable host and malformed decisions deny
  HTTP write. A consumed/lost reply is never retried. New broker startup revokes
  unconsumed old-epoch permits; it never refunds consumed permits.
- STOP persists CANCEL_REQUESTED before remote cancellation attempts. Cancellation
  failure is recorded as unconfirmed. Only scoped owned jobs are signalled.
  Signed worker results distinguish NOT_SENT, UNKNOWN and RESPONSE_RECEIVED;
  response from Burp alone is not proof of target delivery or a verified finding.

### Safe equivalents and trust boundary

Client-certificate mTLS was replaced with pinned TLS plus job-specific HMAC,
bootstrapped through the existing authenticated VMware boundary. This uses the
available Python/OpenSSL runtime without downloading dependencies and authenticates
both directions. Guest identity is corroborated by trusted supervisor metadata;
this is not remote attestation against a compromised guest user/root or host.
Other processes running under the same guest user can read that user's private
files; separate adversarial-user isolation is not claimed.

The existing envelope format remains unchanged. Adding a group hash into every
envelope would create a circular digest because the group already hashes its
envelopes. Group/leg/job binding lives in the persistent ledger and authenticated
sidecar. An envelope hash is integrity data, never execution authority.

Only bounded GET/HEAD through the controlled HTTP proxy path is supported.
Automatic redirects, reconnect/retry, scan REST and HTTPS CONNECT remain disabled
because their additional requests cannot use this per-request channel. Manual
Burp traffic/extensions are outside Nova's control; Burp itself must not originate
additional automatic requests for acceptance.

## Remaining race

Host commit, guest freshness check, first socket byte and Burp forwarding are
different operations. STOP after GO can race the first byte; neither a 500 ms
limit nor cancellation makes this atomic. The test intentionally injects STOP
after consumption and observes **1 target hit**, with consume preceding STOP in
audit. Already sent packets cannot be withdrawn. UNKNOWN does not auto-resume.

## Acceptance evidence

`test_guest_send_authority_45.py` uses real TLS, an owned forwarding proxy and
real target sockets, but injects Linux worker identity on macOS. Gates/SQLite are
real; policy changes/errors are controlled injections. Target counts:

| Scenario | Target hits | Decision |
|---|---:|---|
| Allowed; replay; concurrent replay | 1 each | One consumption; further attempts denied |
| Forbidden scope/method; approval/policy loss; budget/state/emergency; identity/error/channel loss | 0 each | Denied before HTTP write |
| Decision expires or consumed reply is lost | 0 | Permit spent; no retry |
| Redirect | 1 original, 0 outside | No redirect follow |
| Two legs with STOP between | 1 first, 0 second | Fresh state denies next leg |
| Target closes without response | 1 | UNKNOWN; no retry |
| STOP after GO | 1 | Residual timing race demonstrated |

Actual Kali test `test_real_guest_owned_fixture_identity_without_target_traffic`
deploys only to a new `/tmp/nova-*` root, starts an owned supervised loopback
fixture, verifies actual Linux identity, reads **0 target hits**, and verifies
TERMINATED after cancellation. It is **not** a real Burp send test.

The eight opt-in real Burp counter scenarios are implemented in
`test_guest_burp_live_45.py` and have not run through Burp while its listener is
unavailable. Their target counts are **unmeasured**, not inferred from local tests.
When the existing listener is ready, run with `NOVA_TEST_REAL_GUEST_BURP=1` and an
explicit `NOVA_AUTHORITY_BIND_HOST` for VMware's private host interface. All DB,
control, fixture/job paths are disposable; no user database/emergency flags are
used. Do not start, stop or reconfigure the user's Burp to satisfy this test.

Packaged chat still uses Browser for campaigns. The new remote Burp transport is
not exposed as Ready or as a completed packaged chat capability. The next gates
are actual Kali/Burp receipts and then explicit packaged routing/acceptance.
