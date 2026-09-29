# Guest HTTP send authority (v17)

Implemented after `06b3569`; real Kali/Burp receipts and isolated packaged chat
were measured after `bfdfa33`. After `bce21e0`, normal chat supports a bounded
source-approved, operator-owned Kali-loopback HTTP observation without a fixture
or acceptance marker. External campaigns remain unavailable.
Read-only inspection found the existing Java/Burp listener ready; the historical
connection refusal cause was not established. Burp was not restarted or configured.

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
  check binds Linux boot ID, PID and start ticks before signed activation. Activation
  is copied to a private pending file and renamed only after successful delivery.
  TLS setup is bounded to 5s; subsequent consume I/O remains 2s. The 500ms
  consume-to-write window starts after TLS setup, and is unchanged.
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

The eight opt-in real Kali/Burp scenarios in `test_guest_burp_live_45.py`
passed through the existing listener: allowed=1, replay total=1, scope=0,
method=0, consumed response loss=0, two-leg STOP=1/0, redirect original=1,
missing guest result=1/UNKNOWN/no retry. A further redirect run used a second
actual Kali receiver: original=1, outside=0. Policy/STOP/loss injections are
controlled; VMware/Linux worker identity, TLS, existing Burp and receiver sockets
are real. Emergency/host restart/identity/error permutations above remain local
TLS tests, not independently remeasured real-Burp evidence.

All DB/control/job/fixture paths are disposable. `KaliBurpLab` rejects profiles
outside a marker-validated temporary acceptance directory before guest access.
The packaged Settings acceptance action prepares a host program document and
an owned Kali loopback receiver. Its source proposal and project approval use
the same production task API, Gates and live authority transport. One bounded
GET produced 1 receiver hit, 1 observation and 0 verified findings in the same
chat; acceptance report completion additionally requires the actual receiver receipt.
Fixture cancellation completes before publishing task completion. The final
package's jobs are COMPLETED/TERMINATED, with one consumed permit and clearance
and a valid audit chain. Full app/backend restart restored the report without
new permits or execution. Acceptance is not external-target authorization.

The earlier acceptance app was a separately signed isolated copy. In the next
normal-routing stage, the installed app was updated after packaged acceptance
with a preserved previous bundle; the user profile was not opened for tests. No user DB/emergency flags or Burp/user
processes were changed. GitGuardian remains open/unverified.

## Normal local chat routing

The production route never starts a target or depends on `KaliBurpLab`, a
profile marker, or a receiver counter. An explicit Kali bounded-research intent
selects controlled Burp only for a single source-defined literal HTTP
127.0.0.1:port target (>=1024, not 8080), after project-bound source review and
operator ownership/permission attestation. Unsupported explicit tool/environment
combinations fail rather than selecting another tool. Only the selected local
source URL is readable; redirects to other local documents are rejected.

Each normal proposal mints its own policy version before source/ownership
approval; subsequent proposals with identical source content cannot overwrite
an old campaign namespace or revoked version. The active policy persists a
unique nonsecret guest job namespace. Both the
worker and STOP reconstruction use this scoped supervisor; new campaign workers
never reuse a fixture or user job directory. Artifact deployment finishes before
request envelope creation; expiry is not extended or retried. Gates and live
one-use authority govern each write. The report requires one authenticated
RESPONSE_RECEIVED permit and one observation, and explicitly states it has no
independent target receipt. A response is not a verified vulnerability.

Actual normal HTTP-chat tests (disposable DB without a marker) measured an
independently owned Kali receiver through existing Burp: approved/replayed chat
proposal total=1, forbidden scope=0, STOP before dispatch=0. Scope/STOP are
controlled injections; all receiver traffic is real. A separately profiled
packaged app used the normal source/onay/task route, with no lab API calls:
HTTP200, receiver=1, same-chat report, one consumed permit/clearance, valid audit.
Its external harness alone cancelled its owned receiver. No user DB/control
flags or Burp processes/configuration were changed.
