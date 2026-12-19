# CLAUDE.md, working instructions for vouchryx

Process and invariants only. **No status**: status goes stale and a stale
instruction file is worse than none. For where the code is, read the tests and
`README.md`'s Limits section.

## Read before you change anything

1. `README.md`, and specifically Limits. Three of the entries there are
   properties somebody will otherwise assume this service has.
2. **agent-passport SPEC**, sections 2, 5 and 6.2. This service exists because
   section 2 disclaims proof-of-possession and freshness; section 5 defines the
   delegation chain this maps onto; 6.2 registers the `vouchryx` row.
3. **RFC 8693** (token exchange) and **RFC 9449** (DPoP). When the code and an
   RFC disagree, the RFC wins and the code is the bug.
4. `~/Development/agent-identity-plan-2026-08-25.md`, block A. This repository
   is A1. A2 through A5 are not built and this file must not imply they are.

## What this is

A token-exchange service. It turns a subject token and an actor token into a
short-lived JWT whose `act` claim nests the delegation chain and whose `cnf.jkt`
binds it to a key the caller proved possession of.

It is defensive. It exists so an organisation can prove and end its own agents'
authority. Never describe it, in code, docs or commit messages, as tooling for
acting against anyone else.

## Invariants

`@decided 2026-12-18`: every design this file once called open to reversal
(invariants 18, 22, 23, and 25 to 39) is confirmed as the 1.0 contract. A change
to any of them after 1.0 needs a major version; `COMPATIBILITY.md` lists what
is frozen. Where an invariant says "confirmed for 1.0", that is this decision.

1. **The permitted algorithms come from the KEY TYPE, never from the token
   header.** The header is written by whoever presents the token. Without this,
   the public key from our own JWKS becomes an HMAC secret and every token
   verifies. There is ONE allowlist, `jose.allowed`, and every verification path
   passes through it. *(gate: `scripts/the-algorithm-comes-from-the-key.sh`,
   which holds the SHAPE; tests hold the behaviour)*

2. **A token is verified with the key it names and no other.** Never by trying
   each key in the set: that makes one leaked key a skeleton key for every
   issuer this service trusts. *(test:
   `TestATokenIsVerifiedWithTheKeyItNamesAndNoOther`, which exists because a
   planted mutant survived the first version of this suite)*

3. **The chain grows at the end and keeps its root.** RFC 8693 nests `act`
   current-first; SPEC section 5 orders `on_behalf_of` root-first; and the two
   are not one list reversed, because the RFC keeps the subject OUT of `act`
   while the estate puts the root INTO the chain. `exchange.Chain` is the join.
   Getting either half wrong produces a token that verifies perfectly and
   asserts the opposite of what happened. *(test:
   `TestTheOutermostActorIsTheImmediateOneAndNotTheRoot`,
   `TestTheEstateChainCarriesTheSubjectAndTheRfcsActDoesNot`)*

4. **A proof is signed by the key it carries.** Otherwise anybody staples a
   victim's public key to their own proof and is issued a token bound to a key
   they do not hold, and the binding is decorative. *(test:
   `TestAProofSignedByAKeyOtherThanTheOneItCarriesIsRefused`)*

5. **A refusal says nothing about which check failed, and says everything to
   the record.** Told which of eight failed, an attacker walks them one at a
   time. The detail goes to the event stream, where an operator reads it and an
   attacker does not.

   **Both halves need holding, and only one of them was.** Until 2026-08-26 the
   `deny` closure hardcoded an empty subject, and `emit` drops a subjectless
   event, correctly, because SPEC 6.1 forbids inventing one. So one hundred
   percent of `delegation_denied` events were discarded and this invariant's
   second sentence was false for every refusal this service had ever made. The
   attacker half was tested. The operator half was not, which is why it was the
   half that broke.

   A refusal raised before a subject token verified still has no subject and
   still drops: that is SPEC 6.1 and it is correct. The subject is now the
   first argument to `deny`, so `deny("", ...)` is visible at the call site as
   a refusal that reaches nobody, rather than being a fact about a closure.
   *(test: `TestARefusalDoesNotSayWhichCheckFailed` for the first half,
   `TestARefusalAfterTheSubjectIsKnownReachesTheRecord` for the second)*

   **Two exceptions, and only two.** A widened scope returns `invalid_scope`
   rather than `invalid_grant` (`denyScope`, api.go), because RFC 8693 leaves
   `scope` to the authorization server and the two OAuth codes name different
   problems. An audience outside `VOUCHRYX_ALLOWED_AUDIENCES` returns
   `invalid_target` (`denyTarget`, api.go; invariant 22), because it names a
   target the server will not issue for, not a credential. Every other
   credential check, every other `deny`, still returns `invalid_grant` (the
   token handler's other codes, `invalid_request`, `unsupported_grant_type`
   and `server_error`, and `/v1/revoke`'s own codes, are not part of these
   exceptions because they are not credential checks).
   *(test: `TestAWidenedScopeGetsADifferentOAuthCodeThanEveryOtherRefusal`
   pins both codes in one test, so the two never drift towards each other;
   `TestAnAudienceOffTheAllowListIsRefusedWithInvalidTarget` pins the second)*

6. **A revocation carries an actor and a reason, and the record of it outlives
   the list entry.** One with neither is an outage somebody has to reconstruct
   from timing, and so is one whose record expired with the entry: with
   `VOUCHRYX_AUDIT_PATH` set, every revoke, ban, lift and agent removal is a
   line of the audit journal, which is never compacted (invariant 39). *(test:
   `TestARevocationWithNoActorOrNoReasonIsRefused`,
   `TestEveryOperatorActionIsInTheJournalAfterAKill`)*

7. **Revoking is not banning.** A subject revocation covers tokens issued at or
   before its moment, never after, so an operator who revokes in order to
   re-issue does not have to wait out a lifetime. At-or-before rather than
   strictly before, because the second a revocation happens in is the second an
   incident happens in. For a token from ANOTHER issuer the moment it is
   judged by is its `iat` less the 60 seconds of skew this service accepts
   (invariant 14), so such a token minted within 60 seconds after a subject
   revocation is refused too, and a re-issue through that issuer works from
   the 61st second; this service's own tokens work from the next second as
   before. *(test: `TestAReissueAfterARevocationWorks`,
   `TestATokenMintedInTheSameSecondIsCaught`,
   `TestAForeignTokenIssuedWithinTheSkewAfterARevocationIsRefused`,
   `TestAnOwnTokenIssuedAfterARevocationIsExchangedAtOnce`)*

8. **A missing or malformed configuration aborts the process.** A service that
   came up trusting nothing would issue nothing and look healthy; one that came
   up trusting a default would issue everything. *(test:
   `TestAnIncompleteConfigRefusesToStartAndSaysWhatIsMissing`)*

9. **The published set carries no private member.** `jose.FromPublic` takes a
   public key, so the check is in the type rather than in a filter: a filter can
   be forgotten. *(test: `TestAPrivateKeyNeverReachesTheJwkSet`,
   `TestThePublishedSetCarriesNoPrivateKey`)*

10. **Severity is fixed per event type here.** A severity a call site chooses
    drifts between call sites, and every downstream count of "how many high
    events" then measures who wrote the call rather than what happened. Same
    discipline as tokenfuse's own crate.

12. **What this repository contributes to a running stack is declared HERE and
    proved by running.** `components.json` at the root, two buckets: everything
    under `checked` is asserted against this repository by
    `internal/manifest`, everything under `declared` is a statement nobody can
    verify and carries its own `why`.

    **Why here rather than in estate-gates.** That repository already holds a
    declaration, the `runs` field, and its own invariant 18 states plainly that
    nothing reads a repository to confirm it. It cannot: the only thing that
    knows which binaries a repository builds is the repository, so a component
    that was FORGOTTEN is invisible from outside by construction. This one was
    installable by nothing for nineteen hours on 2026-08-26 for exactly that
    reason. And the checks that separate this service from wardryx one repo
    over, which starts happily with an empty environment and installs a
    built-in `devkey` admin key, are only observable by STARTING the binary
    with a variable removed. estate-gates has no Go toolchain; this repository
    already runs `go test ./... -race` on every push.

    **A `declared` entry with no `why` is a claim wearing the costume of a
    decision**, and is refused. The health path is the worked example: this
    service serves `/healthz`, stack-up polls `/.well-known/jwks.json`, and the
    second is the better probe rather than a mistake, because `/healthz`
    answers the moment the process is up while the key set answering proves the
    service can do the one thing it exists for. Declared with that reason, so a
    cross-repo check reads a decision instead of a disagreement.
    *(tests in `internal/manifest`, four planted faults each caught by name: a
    binary built and undeclared, a variable read and undeclared, a declared
    listen default that disagrees with `config.DefaultAddr`, and a required
    variable declared optional. The last one SURVIVED the first version of the
    suite, which checked only that required variables are required and never
    the converse, and declaring a required variable optional is the direction
    that hurts: a launcher reads it, leaves the variable out, and the plane
    never comes up.)*

## Tier

**T3** for anything touching `jose`, `dpop`, `exchange`, `config` or the token
path in `api`: these are authorization decisions where a wrong answer is silent.
That means mutation testing of the product code, not only tests that pass.

Plant the fault, run the suite, and require a named test to catch it. Ten were
planted when this repository was written and one survived; that survivor is
invariant 2. Record which test caught which mutant in the report.

## Dependencies

**One**, `agent-stack-go`, for the shared event envelope. The JOSE work is
standard library on purpose, and not out of principle: what this needs is two
hundred lines, and the security-critical part is the REFUSING, which a library
would do on our behalf and which this repository would then be trusting rather
than making. trailryx wrote its own P-384 verifier for the same reason.

Adding a second runtime dependency is a decision to argue in the pull request,
not a convenience.

## What must never be added without a conversation

- **An introspection endpoint.** It puts this service on the request path of
  every enforcement point at once. Verification is a library (plan item A2).
- **A TTL longer than the cap.** A long-lived delegation token is the thing this
  service exists to avoid.
- **Any path that reads a private key into something serialisable.**
- **A fallback to the file key while no working key is certified** (invariant 27).
- **A second place that signs a token**, outside `internal/signer` (invariant 27).
- **A working key used before its statement verifies** (invariant 28).

11. **A refusal that reaches nobody is not a refusal, it is a silence.** This
    package's doc has promised since it was written that a refusal's detail
    "goes to the event stream, where an operator can read it and an attacker
    cannot". Measured 2026-08-26 against a running instance: after a refused
    exchange the events file was zero bytes and the service log said nothing.
    The attacker half held. The operator half was false for eleven of the
    fifteen ways out.

    Five `deny` sites pass an empty subject, which `emit` drops on purpose and
    still does: SPEC 6.1 will not have a non-agent `agent_id`, and inventing one
    would put a fiction in an agent's history. Six further paths never reached
    `deny` at all, two of them 500s, so an operator whose issuer was failing
    outright had nothing to read anywhere.

    **The answer was a second channel, not a looser first one.** `refuse` is now
    the only thing in this package that writes a non-success response. It always
    logs, it needs no identity to do so, and the event is still emitted only when
    there is an agent to file it under. The RESPONSE is unchanged and stays an
    oracle-free OAuth code: which check failed is a diagnosis for whoever runs
    the service and a map for whoever was refused.

    The log reason is deliberately NOT the OAuth code. `unsupported_grant_type`
    is both a legitimate RFC 6749 code and a plausible reason string, and the
    test that asserts the reason never reaches the caller tripped on that
    coincidence before the two were separated.

    **The 2026-09-17 review's F5 sharpens this for the EVENT half
    specifically; the log half stays unconditional either way.** A
    mid-exchange `deny` is filed in the event stream under whichever
    identity is both available and agent-shaped when the refusal fires,
    never one assumed from the shape of the request. A subject token naming
    no `sub` at all, or one whose own `act` chain cannot be read, files
    under nothing: the first names nobody to file under, and the second is
    shaped like a hand-off without ever producing a holder to file under, a
    holder can only be read FROM that chain. From there, and where the
    chain could be read, a refusal files under the chain's holder: empty
    and so dropped on an ordinary first hop, the last actor on the hand-off
    path, kept when that is agent-shaped (the chain accepts `user://`
    entries and the guard is lowercase-only). From the actor's `sub` being
    read onward it is the actor's `sub`, kept when that is an agent://,
    dropped otherwise by the same SPEC 6.1 guard: `actor_token_is_a_delegation` against an actor
    whose own `sub` is a `user://` is filed nowhere but the log, exactly
    like a `user://` subject ever was.
    *(gate: `scripts/every-refusal-reaches-the-operator.sh`, which DISCOVERS
    every `writeJSON` in the HTTP surface and requires every non-success one to
    sit inside `refuse`. A status held in a variable counts as not-a-success,
    because what it will be at run time cannot be read there. Three cases in
    `gates-have-teeth.sh`. Test: `TestEveryRefusalReachesTheOperator` proves
    the log half unconditionally, five kinds, the first three each red
    before the change with an empty log and the two from #27 red because
    the exchange still answered 200. Scenario: `features/delegation.feature`)*

13. **A bound token is exchanged only by its holder, and the key the result is
    bound to is never the presenter's choice.** `@decided 2026-09-17`: this
    service supports the hand-off, a token it issued coming back as the
    `subject_token` of a new exchange so the delegation grows a hop, with the
    operator adding this service's own issuer to `VOUCHRYX_TRUSTED_ISSUERS`
    explicitly, never by default. On that path the presenter is the HOLDER: an
    input carrying `cnf.jkt` must match the proof's key (`subject_key_mismatch`),
    the delegate's own credential must carry `cnf.jkt` and the result binds to
    it (`actor_credential_unbound` otherwise, since a delegator that minted a
    token naming the delegate but bound to its own key would be wearing the
    delegate's name), and a first hop with a bound actor credential is
    presented by that credential's holder (`actor_key_mismatch`). An actor
    credential carrying `act` is a delegation token, not a credential
    (`actor_token_is_a_delegation`). Until 2026-09-17 `verifyInput` compared
    nothing with the proof, so a lifted bound token presented with a fresh
    proof from another key came back bound to the thief's key. The response
    shape was unchanged for unbound inputs, which was every deployment then
    (invariant 31 later refused an unbound actor credential; invariant 15 adds a `scope` claim a subject held, and `delegation_issued`
    gains `cnf_source`, which SPEC 6.1 tells consumers to ignore when unknown).
    A refused hand-off attempt with a lifted token is filed under the HOLDER
    named in the token's chain, the victim, because that is whose history it
    belongs to; the event's `presented` thumbprint is the thief's key.
    *(tests: `TestAHolderHandsItsAuthorityOnAndTheResultIsBoundToTheDelegate`,
    `TestAStolenBoundTokenIsNotReboundToTheThiefsKey`,
    `TestADelegatorCannotMintATokenNamingADelegateButBoundToItsOwnKey`,
    `TestABoundActorCredentialIsExchangedOnlyByItsHolder`,
    `TestADelegationTokenIsNotAnActorCredential`,
    `TestHandOffsSweepEveryDepthToTheCap`; all red first against a68795d;
    mutants: each check dropped in turn and the result bound to the proof key
    always, each caught by its test. Scenarios: `features/delegation.feature`)*

14. **A revoked token issues nothing, and a subject revocation names a party
    wherever it stands in the chain.** The list every enforcement point polls
    was not consulted by the door that issues, so until 2026-09-17 a revoked
    token could be exchanged into a fresh one the list did not name. The
    exchange now asks `List.RevokedAny` about the incoming token's `jti` and
    every party in its chain, root first (`subject_revoked`); an input with no
    `jti` or `iat` is asked about with the empty id and the epoch, which is
    fail closed against subject entries. Invariant 7 is unchanged: a fresh
    delegation issued after the revocation moment is not covered.

    **A token from another issuer is asked about as of `min(iat, now)` less
    the skew; one of this service's own as of `min(iat, now)`.**
    `@decided 2026-12-18`: for a token whose issuer is not this service, the
    list and the pending removals are asked with `min(iat, now) - 60 s`,
    the same 60 seconds as the bound on a future date, failing closed; this
    service's own tokens (its issuer, its clock) take no offset; and the
    accepted cost is that a foreign token re-issued within 60 seconds after a
    subject revocation is refused until that minute has passed.
    `@claude 2026-12-18`, the reasoning and the details: an identity provider
    whose clock runs ahead mints `iat` in the future, so the moment it really
    minted a token can be up to the accepted skew before the `iat` it wrote.
    Asked with the `iat`, or with `min(iat, now)` alone, a token minted
    shortly before a revocation by such a provider escaped it from the second
    after the revocation on, and so did the delegation exchanged from it,
    silently. `api.askedIssuedAt` is the one place the exchange computes it,
    for the subject and the actor token; Cross App Access takes `xaa.MaxSkew`
    off its assertion's `iat` the same way (every assertion there is
    foreign). An input whose `iat` or `nbf` sits more than 60 seconds ahead of
    this clock (`InputMaxSkew`, the bound of `internal/agents.MaxSkew` and
    `internal/xaa.MaxSkew`), or is present and cannot be read as a
    NumericDate, is refused with `invalid_grant`, reason
    `subject_not_yet_valid` or `actor_not_yet_valid` through `refuse`
    (invariants 5 and 11); one exactly 60 seconds ahead is not. Every grant
    reads a NumericDate through `internal/numericdate`, which takes only a
    finite number of seconds from 1970 to the end of year 9999 and compares
    whole seconds, because a huge value once wrapped negative on the way
    through `time.Unix` and passed the bound. Cross App Access and the agent
    grant's workload assertion hold `nbf` to the same rule
    (`assertion_not_yet_valid`, `ErrNotYetValid`) and refuse an unreadable
    date apart from a future one (`assertion_bad_numeric_date`,
    `ErrBadNumericDate`).
    *(tests: `TestARevokedTokenIsNotLaunderedByExchange`,
    `TestRevokingAnAgentInsideTheChainStopsTheHandOffButNotAReissue`,
    `TestRevokedAnyMatchesAPartyAtAnyPosition`,
    `TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation`,
    `TestAnInputTokenFromTheFutureIsRefused`, `TestAnInputNotYetValidIsRefused`,
    `TestAnInputDatedUpToTheSkewAheadIsStillExchanged`,
    `TestAForeignTokenIssuedWithinTheSkewAfterARevocationIsRefused`,
    `TestAnOwnTokenIssuedAfterARevocationIsExchangedAtOnce`,
    `TestAPendingRemovalIsAskedAboutWithTheClampedIat`,
    `TestAnInputIsJudgedAtTheExchangesOneReadingOfTheClock`,
    `TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation`,
    `TestAForeignIdJagIssuedWithinTheSkewAfterARevocationIsRefused`,
    `TestAnIdJagNotYetValidIsRefused` (`internal/api`),
    `TestAWorkloadTokenNotYetValidIsRefused` (`internal/agents`),
    `TestOnlyADateInRangeIsRead` (`internal/numericdate`); the clock tests
    red first, the clamp alone against 6c6be03 and the moving clock, the
    hostile dates and the pending path against 9e5a8e7, which held only for
    the second of the revocation. Mutants: the lookup dropped, and the list
    asked about the root alone, each caught; the clock rule's twenty-seven in
    `scripts/clock-mutants.sh`, C1 to C27 (the clamp and the skew dropped,
    halved, or applied to this service's own tokens, the bound dropped, made
    inclusive and made zero, `iat` or `nbf` not read and an unreadable date
    accepted, the reader taking any number, `verifyInput` reading the clock
    again, the pending removals asked with another `iat`, each refusal logged
    under another reason, and the same for Cross App Access and the workload
    assertion), each planted alone and required to fail its named test on an
    assertion, run by CI on every pull request. Scenarios:
    `features/delegation.feature`)*

15. **Scope follows the token.** An exchange that asks for no `scope` issues a
    token carrying the subject's own `scope` claim; asking for more than the
    subject holds is refused as before (invariant of #V2). Until 2026-09-17 an
    omitted request dropped the claim, so a `read` subject exchanged into a
    token with no scope at all, which widens what the subject held to whatever
    a consumer reads absence as.
    *(test: `TestAnExchangeWithoutAScopeRequestInheritsTheSubjectsScope`, red
    first; mutant: inheritance dropped, caught. Scenario:
    `features/delegation.feature`)*

16. **A malformed but non-empty value is not a well-formed one, at startup
    and at the proof check.** Five narrow gaps closed by the 2026-09-17
    review, each one silent rather than loud:

    `VOUCHRYX_TTL_SECONDS` was multiplied into a `time.Duration` before the
    cap comparison, so a value past roughly 9.2e9 wrapped negative in that
    multiplication and passed the cap check that ran after it:
    `VOUCHRYX_TTL_SECONDS=9223372037` started a service with an effective
    TTL of about `-2562047h`, every token already expired the instant it was
    issued. The comparison now runs on the unmultiplied seconds.

    A trusted JWKS entry with a `kid` but no `kty` passed `loadTrusted`
    because only non-emptiness and `kid` were checked, so the service
    started trusting a key that verifies nothing. `loadTrusted` now refuses a
    key with an empty `Kty`, naming the issuer and the kid; an off-curve
    point or a bad coordinate is still left to the library's own refusal at
    verification time, fail closed, on purpose (a full key validator here
    would be an `agent-stack-go` surface addition).

    `loadKey` accepted any EC curve, so a P-384 or P-521 signing key started
    a service that says ES256 while its published JWKS carries a
    disagreeing `crv`. `SignES256` refusing a mismatched key is
    `agent-stack-go`'s own fix, in the library; this repository refuses at
    STARTUP under this invariant regardless of which library version it
    pins, naming the curve found, for both PEM forms this service reads.

    The DPoP `htu` a proof is checked against was built from `r.Host` and
    `r.TLS`, the request's own socket, rather than from `VOUCHRYX_ISSUER`, so
    behind a TLS terminator or any reverse proxy this service saw `http` and
    an internal host, and an honest proof, minted for the public URL the
    client actually called, was refused with `bad_dpop_proof`. The expected
    `htu` (`api.expectedHTU`) is now the configured issuer, trimmed of a
    trailing slash, plus the request path; `VOUCHRYX_ISSUER` is validated as
    an absolute `http` or `https` URL with a host and no query, fragment or
    userinfo, because it is now what a proof is checked against as well as
    what `iss` names (userinfo added in a second pass: `url.Parse` keeps it
    rather than refusing it, and no real client's proof would ever carry it
    in a `htu`, so it would refuse every exchange at run time instead of
    refusing once at startup).

    A fifth gap, found in a second pass: `POST /v1/revoke`'s own
    `expires_in_seconds` had the identical multiply-before-compare shape,
    separately, in `revokeHandler`. `expires_in_seconds=20211507185753197`
    multiplied into a `time.Duration` wraps to about 512ns, which is neither
    `<= 0` nor `> MaxTTL`, so the entry's `Expires` landed in the same second
    it was created while the response still said `200 {"revoked":true}`: the
    answer said revoked and nothing was, by the time anyone could poll for
    it. Compared BEFORE the multiplication now, the same shape as the TTL
    fix above; unset (`0`) still defaults to `MaxTTL`, unchanged.
    *(tests: `TestATTLThatOverflowsTimeDurationIsRefusedByTheCapBeforeWrapping`,
    `TestATrustedKeyWithNoKtyIsRefused`, `TestASigningKeyNotOnP256IsRefused`,
    `TestAnIssuerThatIsNotAnAbsoluteURLIsRefused` (`internal/config`),
    `TestAnHonestProofBehindATLSTerminatorIsAccepted`,
    `TestAProofMintedForTheSocketURLRatherThanTheIssuerIsRefused`,
    `TestATrailingSlashOnTheIssuerStillYieldsTheSameExpectedHtu`,
    `TestARevocationTTLOverflowIsRefusedRatherThanSilentlyIneffective`
    (`internal/api`); mutants: the TTL comparison moved back above the
    multiplication (both the config and the revoke-handler copy), the `Kty`
    check dropped, the curve check dropped, the userinfo check dropped, the
    fragment half of the query-or-fragment check dropped on its own, the
    `htu` builder reverted to `r.Host`/`r.TLS`, each caught. Scenarios:
    `features/delegation.feature`)*

17. **A revocation outlives the process that recorded it.** With
    `VOUCHRYX_REVOCATIONS_PATH` set, `POST /v1/revoke` answers 200 only after the entry
    is on disk; a restart restores every entry that can still match a token; a record
    the service cannot read, or one naming nobody, refuses the start, except a
    half-written LAST line, which no caller was ever told about and which is discarded
    and logged. The list takes the entry BEFORE the disk does, so a revocation the disk
    refused is in force in this process while the caller gets 503
    (`revocation_not_durable`) and the event says `durable: false`; after one failed
    write the store refuses every later one until the next compaction succeeds (below),
    so a torn line is always the last.
    Unset, the service says at startup that a restart forgets.

    **Compacted while running, and a compaction never loses a write a caller was
    told about nor brings back a lifted ban.** `@claude 2026-12-18`: the design
    is this repository's, confirmed for 1.0. The watcher's pass
    (`cmd/vouchryx` `logAgentReloads`) asks `api.Server.CompactStore`, which compacts
    once the lines appended since the last rewrite reach the larger of 1,000
    and twice the live entries, or the file reaches the larger of 4 MiB and
    twice what the last rewrite left, or the store has refused a write
    (`revoke.Store.Due`); a closed store is never due and never compacted. The
    file is rewritten from memory (`revoke.List.Snapshot`: every active entry,
    the ban flag only on a subject's standing ban, and every ban memory holds
    whose own line it does not write, decided by what memory holds and never
    by the clock, because a reader prunes the list outside `storeMu` at its own
    clock) through the same temporary, sync, rename and directory sync, and the
    append handle is reopened on the new file; a reopen that fails, or a
    directory that cannot be synced, leaves the store refusing writes rather
    than appending to a file no restart reads or a crash could undo. A revocation is list then disk and a lift is disk then list,
    so each (list, store) pair, a removal's included (invariant 35), and each
    compaction hold one lock (`Server.storeMu`, `internal/api/store.go`): a
    snapshot taken inside a lift's pair would rewrite the file with the ban and
    without the lift, and one taken inside a revocation's pair would leave the
    revocation in a file the rename replaced. A compaction that succeeds writes
    every entry memory holds, the ones the disk refused included, so it clears
    the refusal: the store takes writes again at the next pass instead of
    answering 503 until a restart, and the removals the store had refused leave
    the enrolled record's pending list. A compaction that fails before its
    rename leaves the old file and the store as they were. The temporaries are
    named after the store (`.<file>.compact-*`) and a start removes the ones a
    crash left.
    *(tests: `TestTheStoreIsCompactedWhileRunningAndKeepsEveryLiveEntry`,
    `TestAWriteAfterACompactionReachesTheFileThePathNames`,
    `TestAStoreThatRefusedAWriteRecoversAtTheNextCompaction`,
    `TestACompactionThatFailsLeavesTheOldFileAndSaysSo` (a sweep failing each
    step in turn), `TestAFailedCompactionDoesNotRecoverABrokenStore`,
    `TestACompactionCutShortAtEveryByteLeavesTheOldFile`,
    `TestTheStartSweepsOnlyThisStoresTemporaries`,
    `TestACompactionIsDueAfterEnoughLinesOrBytesOrAFailedWrite`,
    `TestTheSnapshotIsWhatAReopenRestores`,
    `TestASnapshotKeepsABanWhoseEntryAReaderPrunedFirst`,
    `TestAClosedStoreIsNeverCompactedEvenWhenBroken`,
    `TestALargeLiveSetIsNotDueAgainRightAfterItsCompaction` (`internal/revoke`);
    `TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack`,
    `TestARevocationDuringACompactionIsNotLostByIt`,
    `TestARevocationRacingACompactionSurvivesARestart` (two hundred writers),
    `TestACompactionMakesWhatTheStoreRefusedDurable`,
    `TestAStoreIsCompactedOnlyWhenDue` (`internal/api`);
    `TestAPassCompactsADueStoreAndSaysSo` (`cmd/vouchryx`); mutants:
    `scripts/store-mutants.sh`, run by CI on every pull request. Scenarios:
    `features/delegation.feature`)*

    *(tests: `TestARevocationSurvivesARealRestart` (the real binary, SIGKILL, red on the
    unfixed code), `TestARevocationTheDiskRefusedAnswers503AndStaysInForce`,
    `TestADurableRevocationIsOnTheStoreWhenItIsAnswered`,
    `TestTheRecordSaysWhetherARevocationIsDurable`, and the nine store tests in
    `internal/revoke/store_test.go`, one of them a sweep that cuts the file at every
    byte; mutants: the restore loop dropped, the append skipped, expired entries
    kept, every unreadable line read as torn, a 200 on a refused write, the list
    entry taken only after the disk, the broken flag never set, an entry naming
    nobody accepted: each caught by its test; a dropped fsync survives every test
    and is held by reading. Scenarios: `features/delegation.feature`)*

18. **A jwt-bearer redemption (Cross App Access, `internal/xaa`) is checked in
    one fixed order, and every refusal is oracle-free.** `@claude 2026-09-24`, a
    decision taken under delegated authority and confirmed for 1.0:
    this service is the estate's resource authorization server for an ID-JAG
    (draft-ietf-oauth-identity-assertion-authz-grant-04), because it already
    holds an issuer, a published JWKS, trusted issuers verified with the key
    their `kid` names (invariant 2), and the revocation list. The order:
    `client_secret_basic` against `VOUCHRYX_CLIENTS` (a digest compared in
    constant time, `unauthorized_client` to every call while unset); an
    optional DPoP proof, checked with the same verifier and `htu` rule as the
    token-exchange grant, mandatory under `VOUCHRYX_XAA_REQUIRE_DPOP=true`;
    the assertion's issuer found by its own `iss` and verified with the key
    its `kid` names, the same trusted-issuer table the exchange grant reads;
    its header `typ`, exactly `oauth-id-jag+jwt`; its `aud`, exactly
    `VOUCHRYX_ISSUER` and naming ONE audience only, a string or a
    single-element array, never an array naming this service alongside
    another resource authorization server; its `client_id`, equal to the
    authenticated client; `exp`, `iat`, `jti` and `sub` present (a draft-04
    REQUIRED claim; without this check an absent or empty `sub` reaches the
    subject mapping below as `""`, which maps every sub-less assertion from
    the same issuer onto one shared phantom principal), `iat` not more than
    60 seconds in the future, `exp` not past, `exp` at most one hour after
    `iat`; the resource, in `VOUCHRYX_RESOURCES` and equal
    to the request's own `resource` parameter when both are given; the
    mapped subject's and the client's own agent identity, not revoked
    (`RevokedAny`, invariant 14's rule, applied here) and not banned; and,
    last, once the token is signed and before it is answered, the `jti` not
    seen before for that issuer (a bounded in-memory cache, pruned at `exp`,
    each identity provider holding at most 10,000 entries of its 50,000,
    `assertion_replay_issuer_full` in the log, the same bounds and type as
    invariant 34's peer cache). `xaa.VerifyIDJAG` spends nothing; the grant
    spends with `ReplayCache.Spend`, so a refusal after the assertion verified
    (a resource off the set, a revoked or banned party, a signing that failed)
    leaves the client its assertion to present again once the cause is fixed,
    and only an authenticated client presenting an assertion naming it can
    spend one. `@claude 2026-12-19`: moved from before the resource check,
    where every refused redemption burned the assertion. The cost, accepted:
    an authenticated client may present one live ID-JAG again after a
    refusal, up to its hour, which concerns only itself. Every non-success
    answer is `invalid_client` (with a `WWW-Authenticate: Basic` header),
    `invalid_grant`, `invalid_target`, `unauthorized_client` or
    `invalid_request`, never which check failed; the detail goes to the log
    unconditionally, and to the event stream once a client has
    authenticated, exactly the two-channel shape invariant 11 already holds
    for the exchange grant.

    **The subject mapping is injective, and that took a second pass.** Two
    distinct IdP subjects must never map to the same `user://` principal, or
    one could act as, and be revoked as, the other. The safe-looking sub
    `x-41` embeds raw, and the unsafe sub `A` hex-encodes to `41` (its one
    ASCII byte), so both landed on `user://host/x-41` until anything already
    starting with `x-` was also routed through the escape branch: a verbatim
    path never begins with `x-` and an escaped one always does, by
    construction of which branch produced it, which is what makes the two
    branches' outputs disjoint rather than merely usually so.
    *(tests: `TestAnIdJagFromATrustedIdpBecomesAnAccessTokenForItsResource`,
    `TestAnIdJagForAnotherAudienceIsRefused`,
    `TestAnAudienceThatIsOnlyAPrefixMatchIsRefused`,
    `TestAnIdJagAddressedToTwoAudiencesIsRefused`,
    `TestAnIdJagPresentedByAnotherClientIsRefused`,
    `TestAnIdJagWithTheWrongTypIsRefused`, `TestAReplayedIdJagIsRefused`,
    `TestAnIdJagLivingLongerThanAnHourIsRefused`,
    `TestAnIdJagMissingExpIatOrJtiIsRefused`,
    `TestAnIdJagWithNoSubjectIsRefused`,
    `TestAnIdJagWithIatTooFarInTheFutureIsRefused`,
    `TestAResourceOutsideTheConfiguredSetIsRefused`,
    `TestARevokedUserGetsNoAccessToken`, `TestARevokedAgentGetsNoAccessToken`,
    `TestWithNoClientsConfiguredTheGrantRefusesEveryCall`,
    `TestAWrongClientSecretIsRefused` (both the `internal/xaa` and the
    `internal/api` one), `TestADPoPProofBindsTheAccessToken`,
    `TestRequireDPoPRefusesARequestWithoutAProof`,
    `TestAnOversizedAssertionIsRefused`,
    `TestAnAssertionWithHugeClaimsWithinTheBodyCapDoesNotPanic`,
    `TestHostileAssertionsAreRefusedNeverPanic`,
    `TestTwoIdpSubjectsNeverMapToOnePrincipal` (the `x-41`/`A` pair and a
    2,000-draw seeded sweep asserting no two distinct inputs share an
    output),
    `TestARefusedResourceDoesNotSpendTheIdJag`,
    `TestARefusalForABannedPartyDoesNotSpendTheIdJag`,
    `TestASigningThatFailedDoesNotSpendTheIdJag`,
    `TestManyPresentationsOfOneIdJagAtOnceIssueOneToken` (`internal/api`) and
    `TestVerifyingAnIdJagDoesNotSpendIt` (`internal/xaa`), the first two red
    first; the spend's own mutants are X1 to X4 of
    `scripts/scope-quota-mutants.sh`, run by CI on every pull request; mutants: `typ` unchecked, `aud` compared by prefix rather than
    exactly, `aud` array accepted when it merely CONTAINS the issuer rather
    than naming only it, `client_id` unchecked, `sub` unchecked, the replay
    cache skipped, the resource set skipped, the revocation check skipped,
    `VOUCHRYX_XAA_REQUIRE_DPOP` ignored, the one-hour lifetime cap removed,
    the `x-`-prefix escape condition dropped from `MapSubject` (reopens the
    `x-41`/`A` collision), each caught by a named test; the client secret
    compared on the raw string rather than its digest is caught only by the
    HAPPY-PATH test, not by `TestAWrongClientSecretIsRefused`, because a
    comparison that is simply wrong in that direction refuses every secret,
    correct or not, and a test that only tries a wrong one cannot tell that
    apart from working. Scenarios: `features/xaa.feature`)*

19. **No refresh token is ever issued on this path, its TTL is capped at five
    minutes independently of `VOUCHRYX_TTL_SECONDS`, and its audience is
    always the resource selected, never a value the request supplies on its
    own.** The guardrail set with this grant, because a long-lived or a self-selected-audience
    credential minted from a delegated assertion is the shape this whole
    grant exists to avoid. The token is signed through the same path the
    exchange uses (ES256, `internal/config`'s signing key), carries an `act`
    naming only the client's own agent identity, and its lifetime is
    `min(VOUCHRYX_TTL_SECONDS, 300s)`, so a longer exchange TTL never reaches
    this grant. *(tests: `TestNoRefreshTokenIsIssued`,
    `TestTheIssuedTokenIsCappedAtFiveMinutesRegardlessOfTheConfiguredTTL`
    (configures a one-hour TTL specifically, because the default TTL already
    equals the cap and could not otherwise tell a missing cap from a working
    one); mutant: a refresh token added to the response, caught by
    `TestNoRefreshTokenIsIssued`. Scenarios: `features/xaa.feature`)*

20. **A Cross App Access client's secret is held only as a digest, and the
    grant is closed by construction while none is configured.**
    `VOUCHRYX_CLIENTS` lines are `client_id|agent://td/path|sha256:<64 hex>`;
    the plaintext secret is never written to this process's memory past the
    one comparison that authenticates a request, and the comparison is
    constant-time. A malformed line, a non-agent identity, a malformed
    digest, or a duplicate `client_id` refuses the START, the same
    "malformed is not well-formed" discipline invariant 16 already holds for
    `VOUCHRYX_TTL_SECONDS`: a client table this process cannot fully read may
    be hiding a client an operator believes is configured correctly.
    `VOUCHRYX_RESOURCES` is required the moment `VOUCHRYX_CLIENTS` names at
    least one client, refused otherwise, because a grant with clients but no
    resource to issue for would verify an assertion and then have nothing to
    name as its `aud`. `VOUCHRYX_XAA_REQUIRE_DPOP` accepts only `"true"` or
    `"false"`, any other value refuses the start.
    *(tests: `TestAWellFormedClientTableParses`, `TestAWrongClientSecretIsRefused`,
    `TestAMalformedClientsLineIsRefused`, `TestAMalformedClientsLineRefusesToStart`,
    `TestAClientsLineNamingANonAgentIdentityIsRefused`,
    `TestAClientsLineWithABadDigestIsRefused`,
    `TestADuplicateClientIdRefusesTheWholeTable`,
    `TestAuthenticateOnANilTableNeverPanics`,
    `TestWithNoClientsConfiguredXAAClientsIsNil`,
    `TestWithNoClientsConfiguredTheGrantRefusesEveryCall`,
    `TestClientsConfiguredWithNoResourcesRefusesToStart`,
    `TestAWellFormedClientsAndResourcesConfigComesUp`,
    `TestANonAbsoluteResourceRefusesToStart`,
    `TestABadRequireDPoPValueRefusesToStart`,
    `TestRequireDPoPTrueAndFalseAndUnsetAreAllAccepted`; mutant: the secret
    compared on the raw string instead of its digest, a survivor against
    `TestAWrongClientSecretIsRefused` alone and caught only by the happy-path
    test, named again here because it is the same mutant invariant 18 names,
    against the config-parsing half rather than the request-handling half.
    Scenarios: `features/xaa.feature`)*

21. **The public revocation list says what is revoked, and never who revoked it
    or why.** `@decided 2026-10-04`: `GET /v1/revocations` stays unauthenticated,
    because the enforcement points that poll it (tokenfuse's gateway, and any
    consumer of agent-stack-go's `delegation.ParseSnapshot`) carry no key for
    it, but its answer is the dedicated type `revoke.PublicEntry` (`jti`,
    `subject`, `issued_before`, `expires`, beside the list's `as_of`) and no
    longer the whole `revoke.Entry`. `actor` and `reason` are free text written
    by whoever holds a revoke key, and an incident's reason names people,
    systems and tickets that are not the business of anybody who can reach the
    port. They stay where the operator reads them: the in-memory entry, the
    `VOUCHRYX_REVOCATIONS_PATH` store line, and the `delegation_revoked` event;
    invariant 6 still requires both on every revocation. A dedicated public
    type rather than `json:"-"` on `revoke.Entry`, because `Entry` is also the
    store's line format and a hidden tag there would stop recording who revoked
    what. Every field a consumer reads keeps its name and type (a rename is a
    consumer that silently stops matching), and an empty list is still `[]`,
    since both consumers refuse a body with no array. Adding a member to the
    public form is a decision, not a convenience: the strict decode in the
    test below fails on it until the question "does a verifier need this?" has
    been answered in the same diff. The signed form, `GET /v1/revocations.jws`
    (invariant 37), carries exactly these members per entry plus `iss` beside
    `as_of`, because agent-stack-go's `VerifyRevocationList` refuses any other
    member, so the same question is asked of it, together with the order the
    sites are upgraded in: a peer on an older version refuses the whole signed
    list that carries a member it does not know.
    *(tests: `TestThePublicRevocationListCarriesNeitherActorNorReason`,
    `TestThePublicRevocationListKeepsEveryFieldAVerifierReads`,
    `TestAHostileReasonNeverAppearsInThePublicList` (and, for the conversion on
    its own, `TestThePublicFormDropsTheAuditHalfAndIsNeverNil` in
    `internal/revoke`), all red first against 71a9a7e (the last one as a
    build failure, `undefined: Public`), and
    `TestTheOperatorsRecordStillSaysWhoRevokedAndWhy`, which passes before and
    after by design, because it guards the other direction: a fix that blanked
    actor and reason at ingestion would pass the first three and destroy the
    audit trail. Mutants: actor and reason added
    to the public type, `expires` dropped, an empty list served as `null`,
    `issued_before` renamed, actor and reason stripped before `Add`, the
    handler reverted to the whole entry, each caught by a named test.
    Scenarios: `features/delegation.feature`)*

22. **The audience a token is issued for comes from an allow-list.**
    `@decided 2026-10-17`: a token exchange issues a token for the audience
    the caller asks for only when the operator has listed it in
    `VOUCHRYX_ALLOWED_AUDIENCES`, a comma-separated list of absolute URLs read
    with the grammar and the exact matcher of `VOUCHRYX_RESOURCES`. Unset, the
    list is this service's own issuer and nothing else, which is what a request
    with no `audience` already got. A request for any other audience is refused
    with `invalid_target` and no token, and the refusal is recorded as
    `delegation_denied` with reason `audience_not_allowed`, filed under the
    actor that asked. The list is the whole set: a configured list does not
    gain the issuer implicitly. A trusted issuer configured with an empty
    audience refuses the start, naming the issuer, because an empty audience
    accepts a token minted for any audience; the matcher agrees, matching
    nothing against an empty expectation. `@claude 2026-10-17`, the design
    details (the unset default, the whole-set rule, `invalid_target` as the
    code) are this repository's reading of the decision, confirmed for 1.0.
    *(tests: `TestWithNoAllowListOnlyTheIssuerIsIssuable`,
    `TestAnAudienceOffTheAllowListIsRefusedWithInvalidTarget`,
    `TestTheAllowListMatchesExactlyAndNotByPrefix`,
    `TestAnAllowedAudienceIsIssuedAsRequested`,
    `TestAnEmptyTrustedAudienceMatchesNothing` (`internal/api`);
    `TestAMalformedAllowListRefusesToStart`,
    `TestTheAllowListIsParsedWithTheResourceGrammar`,
    `TestAnIssuerWithAnEmptyAudienceIsRefusedAndNamedAtStartup`
    (`internal/config`); `TestAnEmptyAudienceInTrustedIssuersRefusesTheBinaryNamingTheIssuer`
    (`internal/manifest`, the built binary). Scenarios: `features/delegation.feature`)*

23. **An agent's own credential comes from one grant, closed until an agent is
    enrolled, and each agent proves itself one way.** `@decided 2026-10-18`:
    every agent gets its own short-lived credential from this service, verified
    offline at every door, bootstrapped by an enrolment key or, inside a
    cluster, by the service-account token the platform already rotates. The
    grant is `client_credentials` (RFC 6749 4.4) on `POST /v1/token`, and it
    answers `unauthorized_client` to every call while `VOUCHRYX_AGENTS` is
    unset. The order is fixed (`tokenClientCredentials`, `internal/api/
    agents.go`): the agent authenticates by exactly one of its enrolment key
    (`client_secret_basic`, the id and secret form-urlencoded first as RFC 6749
    2.3.1 says, because the client id is an `agent://` URI; the key's SHA-256
    compared in constant time with the registry's digest) or a workload token
    (an RFC 7523 2.2 client assertion from a `VOUCHRYX_WORKLOAD_ISSUERS`
    issuer, verified with the key its `kid` names, the algorithm from the key
    type, exactly one audience, `sub`, `iat` and `exp` present, at most an hour
    of life, mapped to the one agent bound to its `iss` and `sub`); every
    failure there is `invalid_client` and reaches the log only. Then a DPoP
    proof is REQUIRED; then the ban (invariant 25); then one audience from
    `VOUCHRYX_ALLOWED_AUDIENCES` (invariant 22's list and matcher, this
    service's issuer when none is asked). The enrolment key is never logged,
    recorded or answered. A registry line this service cannot read in full,
    a duplicate agent, a workload bound to two agents, or an agent bound to an
    issuer `VOUCHRYX_WORKLOAD_ISSUERS` does not configure refuses the start,
    and so does a workload issuer with an empty audience.
    `VOUCHRYX_TRUSTED_ISSUERS` is required unless `VOUCHRYX_AGENTS` enrols an
    agent, because a service for agents alone has no human identity provider
    to trust. A workload token has no replay check, on purpose: a kubelet hands
    a pod the same token for most of its life, possession of it is the
    credential, and each request is made fresh by the DPoP proof.
    `@claude 2026-10-18`, the details (the order, the encoding rule, no replay
    check on the assertion, the conditional trusted issuers) are this
    repository's reading of the decision, confirmed for 1.0.
    *(tests: `TestAnEnrolledAgentGetsAShortLivedBoundAccessToken`,
    `TestWithNoAgentsConfiguredTheClientCredentialsGrantRefusesEveryCall`,
    `TestAWrongEnrolmentKeyGetsNoAgentToken`, `TestNoProofMeansNoAgentToken`,
    `TestAWorkloadTokenGetsTheAgentItIsBoundToItsToken`,
    `TestAWorkloadTokenForAnUnboundServiceAccountGetsNothing`,
    `TestAnAgentUsesExactlyItsOwnCredentialKind`,
    `TestTheEnrolmentKeyNeverReachesTheLogTheRecordOrTheResponse`,
    `TestEveryAgentGrantRefusalReachesTheOperator` (`internal/api`);
    `TestAWellFormedAgentTableParses`, `TestAMalformedAgentsLineIsRefused`,
    `TestAWrongEnrolmentKeyAuthenticatesNobody`,
    `TestAWorkloadTokenIsVerifiedAgainstItsIssuer`,
    `TestAHostileOrWrongWorkloadTokenIsRefused` (`internal/agents`);
    `TestAWellFormedAgentsAndWorkloadIssuersConfigComesUp`,
    `TestWithNoAgentsConfiguredTheRegistryIsNil`,
    `TestAMalformedAgentsLineRefusesToStart`,
    `TestAnAgentBoundToAnUnconfiguredWorkloadIssuerRefusesToStart`,
    `TestAWorkloadIssuerWithAnEmptyAudienceIsRefused`,
    `TestTrustedIssuersAreOptionalOnlyWhenAgentsAreConfigured`
    (`internal/config`); all red first. Scenarios:
    `features/agent-credentials.feature`)*

24. **The agent token's shape is a contract, because the doors verify it
    offline.** The header is `typ: at+jwt` (RFC 9068), `alg: ES256` and this
    service's `kid`; the claims are `iss`, `sub` and `client_id` (both the
    agent), one `aud` (a string), `iat`, `exp` at most five minutes later
    whatever `VOUCHRYX_TTL_SECONDS` says (a shorter one is honoured), `jti`,
    `cnf.jkt` (the key that signed the proof), `unit`, `org` and `auth_src`
    (`enrolment-key` or `workload:<iss>`); no `act`, no refresh token,
    `token_type: DPoP`. A change to any of these is a change to what tokenfuse
    and every other verifier reads, not a refactor. On a token exchange, the
    delegation carries `unit` and `org` only from an actor token this service
    minted (its own issuer and the `at+jwt` header), never from an identity
    provider's token, which may claim either. The header's `typ` is set by
    `signer.JWS` (invariant 27), which writes `at+jwt` where the library's
    `SignES256` writes `JWT`; the tests verify every token it mints with the
    library's own `VerifyToken`.
    *(tests: `TestAnEnrolledAgentGetsAShortLivedBoundAccessToken` asserts every
    claim and header member by name, `TestAnAgentTokenLivesFiveMinutesWhateverTheConfiguredTTL`
    (configures a one-hour TTL, because the default already equals the cap),
    `TestAnAgentTokenAudienceComesFromTheAllowList`,
    `TestAnExchangeCopiesUnitAndOrgFromTheAgentsOwnToken`,
    `TestAnExchangeDoesNotCopyUnitFromAForeignActorToken`,
    `TestTheMetadataAdvertisesClientCredentialsOnlyWhenAgentsAreConfigured`;
    all red first. Scenarios: `features/agent-credentials.feature`)*

25. **A ban stops a party with one call and holds until it is lifted.**
    `@decided 2026-10-18`: stopping an agent is one action that holds until
    somebody lifts it and survives a restart. `POST /v1/revoke` with
    `"ban": true` and a `subject` (never a `jti`: `ban_names_a_subject_only`)
    is an ordinary subject revocation, so every token naming the party issued
    until now dies at every door that polls the list, PLUS a standing refusal
    that every issuance path asks before it signs: the client_credentials
    grant (`agent_banned`), the token exchange about every party of the chain
    and the actor (`party_banned`), and Cross App Access about the user and
    the client's agent (`party_banned`). Invariant 7 is unchanged for every
    entry without the flag: revoking is still not banning. A ban is kept in
    `VOUCHRYX_REVOCATIONS_PATH` past its own revocation's expiry (compaction
    keeps it, `Loaded.Standing` restores it); without a store the answer says
    `"durable": false`. `POST /v1/revoke/lift` (the same keys, an actor and a
    reason, a subject that IS banned, `subject_not_banned` otherwise) writes to
    the disk BEFORE it lifts, so a lift the disk refused answers 503 and the
    ban stands; it never un-revokes what the party held. A lift writes no
    agent-event, because SPEC 6.2's three types for this service have none for
    a ban ending; the store line, the log line and the audit journal's line
    (invariant 39) are its record. And an actor
    token the list revokes issues nothing (`actor_revoked`): without that, a
    revoked agent's still-unexpired credential, presented as the actor, came
    back as a delegation minted after the revocation, which the list does not
    cover. `@claude 2026-10-18`, the details (the ban as a flag on a subject
    entry, the lift ordering, no lift event) are this repository's reading.
    *(gate: `scripts/every-issuance-checks-the-ban.sh`, which discovers every
    function under `internal/api` that signs a token and requires a `.Banned(`
    call earlier in the same function, six cases in `gates-have-teeth.sh`
    (one per grant, a check left only in a comment, no signer left to judge,
    and a non-fault). Tests: `TestABannedAgentGetsNoAgentToken`,
    `TestABanRevokesTheTokensTheAgentAlreadyHolds`,
    `TestALiftedBanLetsTheAgentBackButKeepsItsOldTokensRevoked`,
    `TestALiftNeedsARevokeKeyAnActorAndAReason`, `TestABanNamesASubjectOnly`,
    `TestABanTheDiskRefusedStaysInForce`,
    `TestALiftTheDiskRefusedLeavesTheBanInForce`,
    `TestAnExchangeWithARevokedActorTokenIssuesNothing`,
    `TestAnExchangeNamingABannedPartyIssuesNothing`,
    `TestAnIdJagForABannedAgentIsRefused` (`internal/api`);
    `TestABanIsASubjectRevocationThatAlsoStands`,
    `TestAnOrdinaryRevocationIsNotABan`,
    `TestALiftEndsTheBanButNotTheRevocation`,
    `TestABanAndItsLiftSurviveAReopen`,
    `TestALiftedBansRevocationOutlivesTheLiftAcrossAReopen`,
    `TestAMalformedBanOrLiftLineRefusesToOpen` (`internal/revoke`);
    `TestAnAgentIsStoppedAndLetBackAcrossARealRestart` (`internal/manifest`,
    the built binary, killed with SIGKILL between the ban and the lift); all
    red first. Scenarios: `features/agent-credentials.feature`)*

26. **A subject token that carries no key is exchanged only when its issuer is
    marked as one that sends such tokens.** `@decided 2026-10-17`: the findings of
    the agent-security review are closed in the wave they were assigned to,
    F-013's unbound-token case among them. `@claude 2026-10-18`: the rule, the
    marker's syntax, the refusal and the record field below are this
    repository's design of that decision, confirmed for 1.0.

    An exchange binds its result to a key the presenter proved, and the holder
    check that makes the binding mean something runs only when the subject token
    carries a key (invariant 13). A token with no key has nothing to check the
    presenter against, so any caller holding a captured copy and any valid proof
    could exchange it. The operator marks an issuer that does send such tokens
    with a fourth `|unbound` field on its `VOUCHRYX_TRUSTED_ISSUERS` line. The
    marker is read from configuration only, a token cannot assert it, and it
    applies to that issuer's subject tokens alone. Any other unbound subject token is refused with
    `invalid_grant`, recorded as `delegation_denied` with reason `subject_unbound`,
    and filed under the holder its chain names (invariant 11). A first hop has no
    holder, so its refusal reaches the log and not the event stream, which is
    what SPEC 6.1 filing gives every first-hop refusal. A marked exchange proceeds,
    the result bound to the key the actor's credential names, which the presenter
    proved (invariant 31), and its `delegation_issued` record carries
    `subject_unbound: true`.

    A line with no fourth field parses as it always did. A fourth field other
    than `unbound`, or the marker on `VOUCHRYX_WORKLOAD_ISSUERS`, refuses the
    start. Invariant 26 covers the subject token only; an actor credential with no
    key is refused whatever the marker says (invariant 31).
    *(tests: `TestAnUnboundSubjectTokenFromAnUnmarkedIssuerIsRefused`,
    `TestAnUnboundSubjectTokenFromAMarkedIssuerIsExchangedAndTheRecordSaysSo`,
    `TestTheMarkIsPerIssuerNotPerService`, `TestATokenCannotMarkItselfUnbound`,
    `TestAnUnboundHandOffRefusalIsRecordedUnderItsHolder`,
    `TestABoundSubjectTokenNeedsNoMarker` (`internal/api`);
    `TestAMarkedTrustedIssuerIsReadAsUnbound`,
    `TestAnUnmarkedTrustedIssuerLineParsesAsItAlwaysDid`,
    `TestAFourthFieldOtherThanUnboundRefusesToStart`,
    `TestTheMarkerIsRefusedOnAWorkloadIssuer`,
    `TestIssuesUnboundAnswersOnlyForAMarkedIssuer` (`internal/config`); the nine
    rule tests were red first against the scaffold, and
    `TestABoundSubjectTokenNeedsNoMarker` and
    `TestAnUnmarkedTrustedIssuerLineParsesAsItAlwaysDid` pass before and after by
    design, as controls; gate `scripts/every-subject-exchange-asks-the-marker.sh`
    with four teeth cases; scenarios: `features/delegation.feature`)*

27. **In keyryx mode the only key that signs a token is the working key Keyryx
    certified, and it signs only while that certification is valid.**
    `@decided 2026-10-17`: the wave-2 decision on this service's signing key
    (D6 (a)), a working key generated in memory and certified by Keyryx for 72
    hours, with Keyryx's set published at the URL verifiers already poll.
    `@claude 2026-10-18`: the rest is this repository's design, confirmed for 1.0:
    the renewal point (keyclient's rule, half the statement's life, which for 72
    hours is every 36 hours, not the daily cadence the decision names: README
    Limits), the file key published but never used during the overlap, the
    refusal and the failed health answer while no key is valid, and the one
    signing seam.

    Every token is signed by `internal/signer`, and nothing else in this
    repository signs one (gate). The signer reads the key's window itself and
    refuses a key past its `not_after`, even when the library that handed the key
    over had a different idea of the time. It also uses a key only once the set
    this service serves holds it (published before it signs): a key Keyryx has
    certified but the cache has not yet fetched is refused, found by a live run. With no certified key a token request
    is refused, never signed by the file key: the file key is not a fallback. The
    served key set is Keyryx's published set, plus the file key's public half only
    while `VOUCHRYX_SIGNING_KEY` is set in keyryx mode (the overlap), and a key both
    places name is served once.
    *(tests: `TestATokenIsSignedWithTheWorkingKeyKeyryxCertified`,
    `TestNoTokenIsIssuedBeforeAKeyIsCertifiedEvenWithAFileKeyPresent`,
    `TestNoTokenIsIssuedOnceTheStatementHasRunOut`,
    `TestTheHealthRouteSaysWhenNoKeyIsCertified`,
    `TestTheJWKSRouteServesKeyryxsSetAndTheFileKeyOnlyDuringTheOverlap`,
    `TestTheWorkingKeyIsRenewedAtHalfLifeAndTheNewKeySignsAfterIt`,
    `TestWithTheFileSignerNothingChanges` (`internal/api`);
    `TestAnExpiredStatementIsNeverUsedToSign`,
    `TestTheFileKeyIsNeverUsedWhenNoStatementIsValid`,
    `TestTheSignedKidIsTheKidTheHeaderNames`,
    `TestThePublishedSetIsKeyryxsSetAndTheOverlapKeyOnce`,
    `TestTheWorkingKeyIsCertifiedAtStart`,
    `TestAKeyIsNotUsedUntilItIsInTheServedSet` (`internal/signer`);
    `TestTheFileSignerIsTheDefault`, `TestKeyryxModeNeedsItsURLAndItsConsumer`,
    `TestKeyryxModeNeedsNoFileKey`, `TestAKeyryxSettingWithoutKeyryxModeIsRefused`,
    `TestAnUnknownSignerIsRefused`, `TestFileModeStillRequiresItsKey`
    (`internal/config`); gate `scripts/one-signer-for-every-token.sh` with four
    teeth cases; scenarios: `features/signing.feature`)*

28. **A working key is used only when its statement verifies against the pinned
    delegation root.** `@claude 2026-10-19`: this repository's reading of the wave-2
    design (the statement is the one evidence that Keyryx certified a key), open to
    reversal. The pin is the kids of the root, one ES384 and one ML-DSA-65, read from
    `VOUCHRYX_KEYRYX_ROOT_PIN`, the form keyryx's `KEYRYX_WITNESS_DELEGATION_ROOT_PIN`
    already takes. The root's keys are read once from custody and each is accepted
    only if its kid is the thumbprint of that key and the kid is pinned, so the
    channel carries the bytes and the pin decides. Where the root comes from is the
    part the owner has not yet ruled on (README Limits).

    A statement is a JWS with exactly two signatures, ES384 and ML-DSA-65, each over
    `protected "." payload`, and both must verify under a pinned root key that the
    payload names. `internal/statement` checks both halves, then the claims: the name
    and the owner this service asked for, the kid and the point of the key the signer
    generated, the window the key was certified for, and the window now. `internal/signer`
    checks the statement in `current()`, before the served-set test and before any key
    is handed to a signature (gate: `scripts/statement-checked-before-use.sh`, which
    also holds that no read of a delegated key sits outside the signer). With no
    checker configured every key is unverified, so nothing is signed.

    A key whose statement does not verify is refused like a key that is not
    certified. The reason, `signing_statement_not_verified` rather than
    `no_certified_signing_key`, goes to the operator's log through `refuse` (invariant
    11), so an operator reading the log can tell the two apart. The answer to the
    caller and to health stays the one oracle-free code (invariant 5). The root is re-read only after a
    failed read has waited ten seconds, so a custody that is down is not asked on
    every call. The pin is required with `VOUCHRYX_SIGNER=keyryx`, and a malformed one
    refuses the start (invariant 8). The startup log names the pinned kids.
    *(tests: `TestAStatementCertifiedByThePinnedRootVerifies`,
    `TestAStatementWithAForgedClassicalHalfIsRefused`,
    `TestAStatementWithAForgedMLDSAHalfIsRefused`,
    `TestAStatementWithOnlyOneHalfIsRefused`,
    `TestAStatementSignedByAnUnpinnedRootIsRefused`,
    `TestAStatementNamingOtherRootsIsRefused`,
    `TestAHostileStatementNeverVerifiesAndNeverPanics`,
    `TestAStatementCertifyingAnotherKeyIsRefusedAtUse`,
    `TestAStatementForAnotherNameOrOwnerIsRefusedAtUse`,
    `TestAStatementWhoseWindowIsNotTheKeysIsRefusedAtUse`,
    `TestAStatementOutsideItsWindowIsRefusedAtUse`,
    `TestTheCheckerReadsTheRootFromCustodyAndRetriesWhenItIsDown`,
    `TestTheCheckerSaysWhatItDecided` (`internal/statement`);
    `TestNoTokenIsSignedWithAStatementThatDoesNotVerify`,
    `TestTheStatementIsCheckedForTheKeyItSigns` (`internal/signer`);
    `TestAForgedStatementIsNeverUsedToSign`,
    `TestAStatementThatDoesNotVerifyIsRefusedAndSaidSo` (`internal/api`);
    `TestKeyryxModeNeedsTheRootPin`, `TestAMalformedRootPinRefusesToStart`,
    `TestAKeyryxModeReadsItsRootPin`, `TestTheRootPinIsRefusedWithTheFileSigner`
    (`internal/config`); the first of them red before the implementation.
    Gate `scripts/statement-checked-before-use.sh` with four teeth cases; scenarios:
    `features/signing.feature`)*

29. **An issuer's key set is the one its file holds now, not the one it held at
    start.** `@claude 2026-11-04`, found by the live run against Keycloak 26.8.1
    (`labs/oidc-keycloak`): the provider rotated its signing key while this ran, its
    new key was in the published set the same second, and a token signed by it was
    refused with `no key in the set has that kid` for as long as the process
    lived, because `VOUCHRYX_TRUSTED_ISSUERS` and `VOUCHRYX_WORKLOAD_ISSUERS` read
    each key set file once. The design is this repository's, confirmed for 1.0: the
    files are read again every `VOUCHRYX_JWKS_RELOAD_SECONDS` (default 30, `0`
    never, a whole number of seconds up to a day, compared before it is multiplied
    into a duration as in invariant 16), and this service still fetches nothing,
    so a refresh job writes the file and this service reads it. Fetching a
    provider's `jwks_uri` from here would make it an outbound caller and an
    availability dependency of every exchange, which is a conversation, not a fix.

    A file that cannot be used never replaces the keys held: unreadable, not
    JSON, an error page, no keys, a key with no `kty` or no `kid` are refused with
    the same reading the start applies (`parseKeySet`, shared by both), the issuer
    keeps the set it has, and the refusal is logged once while it lasts and the
    recovery once. A file that is gone is the same. Removing a key from a file that
    reads is how an operator stops trusting it, so a reload replaces the set and
    does not merge into it. Every reader gets the set as it stands through
    `Config.FindIssuer` or `Config.FindWorkloadIssuer`; a copy of an `Issuer`
    taken from `Trusted` or `Workloads` is the set at the moment of the copy, so
    nothing outside `internal/config` reads those lists. Nothing about this
    changes what is verified or how: invariants 1 and 2 hold as written, the
    algorithm from the key's type and the key the token names.
    *(gate: `scripts/issuer-keys-come-from-the-source.sh`, which discovers every
    non-test Go file under `cmd` and `internal` outside `internal/config` and
    requires none to read either list, and requires both names to be alive inside
    `internal/config` so a rename cannot leave it passing over nothing; five cases
    in `gates-have-teeth.sh`. Tests: `TestAKeyAddedToTheFileIsHeldAfterAReload`,
    `TestAKeyRemovedFromTheFileIsNotHeldAfterAReload`,
    `TestAnUnchangedFileReportsNothing`, `TestAFileThatCannotBeUsedLeavesTheKeysInForce`,
    `TestAFileThatIsGoneLeavesTheKeysInForce`,
    `TestAFailureIsReportedOnceAndTheRecoveryIsReported`,
    `TestTheWorkloadIssuersFollowTheirFilesToo`,
    `TestAnIssuerBuiltWithoutAFileHasNothingToReload`,
    `TestTheReloadIntervalIsReadAndAMalformedOneRefusesToStart`,
    `TestTheCountsOfConfiguredIssuersAreWhatTheStartupLineReports` (`internal/config`);
    `TestATokenFromAProviderThatRotatedItsKeyIsExchangedOnceTheFileFollows`,
    `TestAKeyTheOperatorRemovedFromTheFileStopsVerifyingAfterTheReload`,
    `TestABrokenKeySetFileKeepsTheKeysHeldAndTheExchangeWorking` (`internal/api`);
    `TestAProviderThatRotatesItsKeyIsFollowedByARealProcess` (`internal/manifest`,
    the built binary, the file replaced by rename, red on the unfixed binary:
    ten seconds after the new key was published its token was still refused);
    mutants, each caught by a named test: a reload that merges into the held set
    instead of replacing it (the removal tests), an unusable file that empties the
    held set, `FindIssuer` and `FindWorkloadIssuer` each returning the copy taken at
    start, the reload skipping the workload issuers, a reload that does not
    validate the file as the start does (`TestAFileThatCannotBeUsedLeavesTheKeysInForce`),
    the interval compared after the multiplication, a failure reported on every
    pass, an unchanged file reported as changed, a recovery never reported, the
    loop in `main` reading nothing, and the interval read and then ignored (the
    last two by the real-binary test). Scenarios: `features/issuer-keys.feature`)*

30. **A revoke key does only what it was given, for the parties it was given.**
    `@decided 2026-11-12`: a revoke key can be narrowed to what its holder needs,
    so an automated deprovisioning feed that bans people cannot lift a ban or stop
    an agent, and a leak of its key costs no more than that. A
    `VOUCHRYX_REVOKE_KEYS` entry is a bare key, which keeps every right exactly as
    before, or `key|rights|prefix`: `rights` is one or more of `revoke`, `ban` and
    `lift` joined by `+`, and `prefix` a URI prefix that contains `://` and ends in
    `/`, so `user://acme.example/` never covers `user://acme.example.evil/`. A
    scoped key may do only the rights it names, only for a subject that begins
    with its prefix, and never revokes by `jti`, because a `jti` names no party the
    prefix could be checked against (`revoke_key_scoped_to_subjects`,
    `revoke_key_lacks_<right>`, `subject_outside_revoke_key_scope`, each a 403
    through `refuse`, so the operator's log names it, invariant 12). Both routes
    ask the scope before anything is written, and the lift asks it before the ban
    list, so a key outside its scope does not even learn whether a party is
    banned. An entry with a `|` that is not exactly that shape refuses the start,
    naming the entry's position and never its key: a scope misread would hand a
    key more than it was given. `@claude 2026-11-12`, the syntax, the right names
    and the refusal names are this repository's reading.

    **A scoped key holds a share of the list, not the list.** `@claude
    2026-12-19`: the design is this repository's, confirmed for 1.0 by the
    1.0 decision on what this invariant already froze. The revocation list
    every door polls holds at most `revoke.MaxEntries` (10,000), and until
    this change a scoped key could take all of them, so a leak of the narrow
    key handed to a feed, the case the scope exists for, stopped every key and
    every removal from revoking for up to an hour. Now a scoped key's
    revocation goes through `revoke.List.AddScoped` with the key's prefix:
    the live entries whose subject begins with that prefix are at most
    `revoke.MaxEntriesPerScope` (1,000), and no scoped revocation or ban is
    taken once the list holds `MaxEntries - revoke.ReservedForUnscoped`
    (9,000) entries, or the standing bans that many. Standing bans are NOT in
    the share: a ban never lapses, so a share of them would be a lifetime
    ceiling on a feed that bans leavers (found in review: after its
    thousandth ban such a feed would be refused for good, and the leaver's
    tokens left unrevoked); a ban's revocation half is a live entry and
    counts like any other. The standing bans under one prefix are capped
    apart, at `revoke.MaxBansPerScope` (4,500, half of what the scoped keys
    hold together), so one leaked scoped key cannot take every ban the other
    scoped keys could make; that cap is for good, so its refusal is
    `revocation_scope_bans_full` in the log, telling an operator that a lift
    or a bare key, not an hour, frees room. Past its share the answer is 503
    `temporarily_unavailable`, `revocation_scope_full` in the log through
    `refuse`; past the reserve it is `revocation_list_full`, whose log detail
    names the key and whether it is scoped. Neither 503 says `"revoked":
    true`: nothing is in force. A repeat of a revocation the list holds
    (invariant 39) is taken whatever the share, because it adds nothing.

    **The share is the prefix's, not the key's.** It is counted from the list
    by prefix, so it needs no state of its own and holds across a restart, and
    every live entry under the prefix counts, whoever wrote it: two keys with
    one prefix share one share, a narrower scoped key whose prefix lies under
    a broader one fills the broader one's share too, and a bare key's
    revocations, agent removals and peer mirrors under the prefix count
    against it (none of them is held to it). A scoped key with an empty
    prefix is refused at the start and, if it ever reached the list, by
    `ErrNoScope`. A bare key, an agent's removal (invariant 35) and a peer's
    mirror (invariant 37) are held to `MaxEntries` alone.
    *(tests: `TestAScopedKeyHoldsAtMostItsShareOfTheList`,
    `TestARepeatedScopedRevocationAtTheShareIsNotRefused`,
    `TestScopedKeysTogetherLeaveRoomForTheUnscoped`,
    `TestAScopedKeysStandingBansAreNotCappedByItsShare`,
    `TestScopedBansTogetherLeaveRoomForTheUnscoped`,
    `TestOnePrefixCannotTakeEveryScopedBan`,
    `TestAScopedAddWithNoPrefixIsRefused` (`internal/revoke`),
    `TestAScopedKeyThatFilledItsShareLeavesTheListToOtherKeys`
    `TestAScopedKeyAtItsPrefixsBansIsToldApartFromTheHourlyShare`
    (`internal/api`), all red first; mutants Q1 to Q14 of
    `scripts/scope-quota-mutants.sh`, run by CI on every pull request, with
    three teeth cases. Scenarios: `features/agent-credentials.feature`)*
    *(gate: `scripts/every-revoke-asks-its-scope.sh`, which discovers every
    function under `internal/api` that calls `.authorizeRevoke(` and requires a
    `.Refusal(` call on a later line of the same function, outside a comment; five
    cases in `gates-have-teeth.sh` (one per route, a check left only in a comment,
    no route left to judge, and a non-fault). Tests: `TestAScopedRevokeKeyIsParsed`,
    `TestAMalformedScopedRevokeKeyRefusesToStart`, `TestRevokeKeyRefusal`,
    `TestRevokeKeysAreParsedTrimmedAndOptional` (`internal/config`);
    `TestAScopedKeyBansAPersonInsideItsPrefix`,
    `TestAScopedKeyCannotTouchAPartyOutsideItsPrefix`,
    `TestAScopedKeyWithoutLiftCannotLift`, `TestAScopedKeyCannotRevokeByJTI`,
    `TestAScopedKeyDoesOnlyTheRightsItNames` (`internal/api`);
    `TestAScopedRevokeKeyHoldsInTheRealBinary` (`internal/manifest`, the built
    binary, the variable read from its environment); all red first. Mutants, each
    caught by a named test: a scoped key always refused, the jti check dropped,
    the rights check dropped, the prefix check dropped, the revoke route not
    asking, the lift route not asking, a ban judged as a plain revocation, the
    lift asking after the ban list, an unknown right accepted, a prefix without
    its closing `/` accepted. Scenarios: `features/agent-credentials.feature`)*

31. **An actor credential names the key the delegation is bound to, and one that
    names none is refused, on a first hop as on a hand-off.** `@decided 2026-11-23`:
    an actor credential on a first hop must be bound to the presenter's proof key;
    an unbound one is refused, even though deployments whose agents present unbound
    credentials stop working until they bind them. No operator opt-in restores the
    old behaviour: the `|unbound` marker of invariant 26 says an issuer's SUBJECT
    tokens carry no key, and it is not read for the actor.

    Until this change a first hop with an unbound actor credential bound its result
    to the presenter's own proof key, so an identity provider's token naming an
    agent was a bearer credential: whoever captured it exchanged it with any key
    they held and came away with a delegation in that agent's name, bound to their
    own key. Now the key always comes from the actor's verified credential
    (`cnf.jkt`). When the subject token carries a key, its holder presents and the
    result binds to the actor's key, which may be another party's (the hand-off,
    invariant 13). When the subject token carries none, the presenter is the actor
    and the proof must be signed by the actor's key (`actor_key_mismatch`
    otherwise). A credential with no key is refused with
    `invalid_grant`, reason `actor_credential_unbound`, through `refuse` to the
    operator's log (invariant 11) and filed under the actor's `sub` when it is an
    `agent://`, because it is that agent's history somebody tried to write into.
    This service's own agent credential (invariant 23) is always bound, so an agent
    whose provider issues no DPoP-bound token uses that. The exchange's
    `delegation_issued` keeps `cnf_source`, now always `actor_token` there (the
    agent and Cross App Access grants still write `proof`). `@claude 2026-11-23`: reusing the
    hand-off's reason name rather than a new one, and filing under the actor, are
    this repository's reading.
    *(tests: `TestACapturedUnboundAgentCredentialIsNotExchangedOnAFirstHop`,
    `TestTheUnboundMarkerNeverAdmitsAnUnboundActorCredential`,
    `TestEveryIssuedDelegationIsBoundToTheKeyItsAgentCredentialNames`,
    `TestABoundActorCredentialIsExchangedOnlyByItsHolder`,
    `TestADelegatorCannotMintATokenNamingADelegateButBoundToItsOwnKey`
    (`internal/api`); `TestTheServerAcceptsWhatThisPackageMints` (`internal/demo`,
    the demo's actor token bound to the holder key); the first three red first
    against 22ad735. Scenarios: `features/delegation.feature`)*

32. **In file mode a rotation publishes the next key before it signs and keeps
    the previous key published after, and the keys published beside the file key
    never sign.** `@claude 2026-11-23`: the design is this repository's, open to
    reversal, following keyryx's invariant 20 (the next key in the set for a
    publish-ahead time before it signs, the set's cache lifetime at most half of
    that, the retired key kept so what it signed keeps verifying) at the least
    surface. `VOUCHRYX_SIGNING_KEYS_PUBLISHED` names a JWK Set file of public keys
    served after the file key by `/.well-known/jwks.json` and never used to sign:
    the next key in step one of a rotation, the next and the current key across the
    restart onto the next one (the file key named there too is served once),
    nothing once the overlap ends. The file is re-read every
    `VOUCHRYX_JWKS_RELOAD_SECONDS` with invariant 29's rule, so steps one and three
    need no restart, and a published key with the file key's kid is the file key
    and is served once. File mode's key set states `Cache-Control: public,
    max-age=60`, which the README's publish-ahead is measured against; keyryx mode
    states none. How long a key has been published is not state this process
    keeps, so the publish-ahead and the overlap are the operator's (README NOT
    PROVEN).

    The file is a root of trust for every verifier, so what it may hold is narrow:
    at most four EC P-256 public keys, each kid its RFC 7638 thumbprint (the kid
    this service gives its own key), the coordinates canonical and on the curve,
    no member but `kty`, `crv`, `x`, `y`, `kid`, `use` (only `sig`) and `alg` (only
    `ES256`), no kid twice, no member beside `keys`, a regular file of at most
    64 KiB that neither its group nor others can write (read through a symlink,
    the way a ConfigMap is mounted). Anything else refuses the start naming the
    variable and the member, never a coordinate or a private value (invariant 8), a
    private member by name; on a reload
    it leaves the held set in force. `{"keys":[]}` is allowed, because it is how an
    overlap ends. The setting with `VOUCHRYX_SIGNER=keyryx` refuses the start:
    Keyryx publishes the next and retired keys of its own set.
    *(tests: `TestThePublishedKeysAreReadAndNeverIncludeAPrivateMember`,
    `TestWithoutTheSettingNothingElseIsPublished`,
    `TestThePublishedKeysAreBoundedAndAnEmptySetIsAllowed`,
    `TestAMalformedPublishedKeysFileRefusesToStart`,
    `TestAPublishedKeysFileOthersCanWriteRefusesToStart`,
    `TestAnOversizedPublishedKeysFileRefusesToStart`,
    `TestThePublishedKeysAreRefusedInKeyryxMode`,
    `TestThePublishedKeysFollowTheirFileAndABrokenFileLeavesThemInForce`,
    `TestHostilePublishedKeysFilesNeverPanicAndNeverPublishAnInvalidKey`
    (`internal/config`); `TestAPublishedKeyIsServedAndNeverSigns`,
    `TestTheActiveKeyInThePublishedSetIsServedOnce`,
    `TestWithNothingPublishedTheFileKeyIsTheWholeSet`,
    `TestServingThePublishedSetRacesNothing` (`internal/signer`);
    `TestARotationOfTheFileKeyKeepsEveryTokenVerifying`,
    `TestTheFileModeKeySetSaysHowLongItMayBeCached` (`internal/api`);
    `TestThePublishedKeysFileIsReadByTheRealBinary` (`internal/manifest`, the
    built binary, red on the unfixed one: it served the file key alone); the rest
    red first as a build failure. Mutants in README "Testing". Scenarios:
    `features/signing.feature`)*

33. **An agent is enrolled and removed without a restart, and a list this
    service cannot read in full never replaces the one it holds.** `@claude
    2026-12-05`: the design is this repository's, confirmed for 1.0, made on the
    owner's approval (relayed by the supervising session) to close the gap
    measured in the home lab that day: enrolling an agent meant editing
    `VOUCHRYX_AGENTS` and recreating the container, and in keyryx mode the new
    process asks Keyryx for a new working key while the old one is still valid,
    so Keyryx starts it `KEYRYX_PUBLISH_AHEAD` later (2 minutes in
    stack-single's compose) and no agent of the stack got a token for 2 min 10 s
    (11:25:45 to 11:27:55 London), twice.

    `VOUCHRYX_AGENTS_FILE` names a file holding the same table as
    `VOUCHRYX_AGENTS` (both set refuses the start). It is read again every
    `VOUCHRYX_AGENTS_RELOAD_SECONDS` and at once on SIGHUP, which every watched
    file now honours (with the interval at `0`, SIGHUP is the only reread). The
    agents file has an interval of its own, `@decided 2026-12-18` for the 1.0
    design, because a removal from it is a quarantine and waits for the next
    read: default 5 seconds, `0` never by interval, a whole number of seconds up
    to a day, compared before it is multiplied into a duration (invariant 16),
    anything else refusing the start naming the variable (invariant 8); it was
    `VOUCHRYX_JWKS_RELOAD_SECONDS` (default 30) before, which now governs the key
    set files alone (invariant 29). `watchFiles` runs two tickers, the key set
    files' and the agents', and `loopReloads` takes both; a hang-up runs both
    passes at once. A
    reread goes through the one reading the start uses (`config.parseAgents`:
    every line parses, no duplicate agent or workload, at least one agent, every
    workload issuer configured) plus the file's own checks (a regular file,
    refused before it is opened so a FIFO cannot block, at most 1 MiB, not
    writable by its group or others, because whoever can write it enrols an
    agent). A file that fails any of them, or is gone, leaves the enrolled list
    in force; the failure is logged once while it lasts and the recovery once,
    with a count and never an identity's key. A usable file REPLACES the list,
    so removing a line removes the agent, and what it already holds is revoked
    (invariant 35). The swap is
    `agents.Registry.Replace`: one atomic pointer to an immutable table, so every
    copy of the by-value `config.Config` sees the new list and a request reads
    one whole list. A file of no agents is a list like any other since
    invariant 35; it used to be refused as malformed, which made the last
    agent impossible to remove by the file. Replace the file by rename.

    A restart in keyryx mode still pauses issuance for the publish-ahead time:
    the working key lives in memory only (keyclient, and "Any path that reads a
    private key into something serialisable" above), so this invariant removes
    the restart from enrolment rather than making a restart seamless (README
    Limits).
    *(gate: `scripts/agents-have-one-reading.sh`, which discovers every non-test
    Go file and requires `agents.ParseRegistry` nowhere outside internal/config
    and internal/agents, exactly once inside internal/config (parseAgents),
    `RereadAgents` to go through parseAgents, and cmd/vouchryx to call
    `ReloadAgents` and subscribe SIGHUP; eight cases in `gates-have-teeth.sh`.
    Tests: `TestReplacingTheTableIsSeenByEveryHolderOfTheRegistry`,
    `TestReplacingTheTableCarriesTheWorkloadBindings`,
    `TestReplaceOnANilRegistryOrWithNilChangesNothing`,
    `TestReplacingWhileAuthenticatingRacesNothing` (`internal/agents`);
    `TestAnAgentsFileIsReadAtStart`,
    `TestTheAgentsFileAndTheVariableTogetherRefuseToStart`,
    `TestAnAgentsFileThatCannotBeUsedRefusesToStart`,
    `TestAnAgentsFileThatIsAFIFOIsRefusedWithoutBlocking`,
    `TestAnAgentAddedToTheFileIsEnrolledAfterAReload`,
    `TestAnAgentRemovedFromTheFileIsNotEnrolledAfterAReload`,
    `TestAnUnchangedAgentsFileReportsNothing`,
    `TestAnAgentsFileThatCannotBeUsedLeavesTheEnrolledAgentsInForce`,
    `TestAFileRestoredToWhatWasHeldIsARecoveryAndNotAChange`,
    `TestWithTheVariableOrNothingThereIsNoAgentsFileToReload` (`internal/config`);
    `TestAnAgentEnrolledWhileRunningGetsATokenAndTheOthersNeverWait`
    (`internal/api`, two hundred requests of an enrolled agent across the swap,
    none refused); `TestEachReloadPassSaysWhatHappenedToTheAgentsFile`,
    `TestAHangUpReadsTheAgentsFileAtOnceEvenWithTheIntervalOff`,
    `TestTheIntervalReadsTheAgentsFileAgain`,
    `TestTheAgentsTickReadsTheAgentsFileAndLeavesTheKeySetsAlone`,
    `TestTheKeyTickReadsTheKeySetsAndLeavesTheAgentsFileAlone`,
    `TestAHangUpReadsTheKeySetsAndTheAgentsFileTogether`,
    `TestTheStartupLogSaysWhenTheAgentsFileIsReadOnlyOnAHangUp` (`cmd/vouchryx`),
    `TestTheAgentsReloadIntervalIsReadAndAMalformedOneRefusesToStart`,
    `TestTheTwoReloadIntervalsAreIndependent` (`internal/config`);
    `TestAnAgentIsEnrolledInTheRealBinaryWithoutARestart` (`internal/manifest`,
    the built binary, a real SIGHUP, red with SIGHUP unsubscribed, where a
    hang-up ends the process); the config, agents and main tests red first as a
    build failure, the api and binary ones shown red by the mutants that break
    what they hold. Mutants in README "Testing". Scenarios:
    `features/agent-credentials.feature`)*

34. **A peer site's agent token is taken only bound, short-lived and once, and
    names only an agent bound to that peer.** `@claude 2026-12-09`: the design
    is this repository's, confirmed for 1.0, taken for the multi-site agent run
    (a lab site and a cloud site under one budget and policy) on the reading
    that the doors keep one issuer each and the trust between sites lives
    here, through the client_credentials grant's RFC 7523 assertion and DPoP,
    which mostly existed already.

    A `VOUCHRYX_WORKLOAD_ISSUERS` line with a fourth `|peer` field marks another
    site's vouchryx. Its assertion is that site's agent token (invariant 24)
    and `agents.VerifyWorkloadAssertion` holds it, after every ordinary check,
    to more: the signed header's `typ` is exactly `at+jwt`, `client_id` is its
    `sub` and it has no `act` (the rest of invariant 24's shape), `exp - iat`
    is at most five minutes, it names a `cnf.jkt`, and it carries a `jti` of
    1 to 256 printable ASCII bytes. The grant then requires the DPoP proof's
    key to be that `cnf.jkt` (`peer_assertion_key_mismatch`) and spends the
    `jti`, once per peer issuer, in `Server.PeerReplay`
    (`peer_assertion_replayed`), last, once the token is signed and before it
    is answered (`@claude 2026-12-19`: moved after the signing, as invariant
    18's spend, because a signing that failed, the publish-ahead after a
    keyryx-mode restart, burned the holder's five-minute token): a presenter
    without the key can neither use a lifted token nor burn it for its holder,
    and a refusal after the key matched (a ban, an audience off the list, a
    signing that failed) leaves the agent its token. Two presentations racing
    past the checks still issue once (`TestASigningThatFailedDoesNotSpendThePeerToken`;
    mutant X5 of `scripts/scope-quota-mutants.sh`). One request reads the clock once, so a token is judged
    unexpired and remembered at the same instant. Both refusals are filed under the agent the token names,
    whose history it is. A missing cache refuses every peer assertion
    (`no_peer_replay_cache`); main wires it. An ordinary workload line asks
    none of this, exactly as before: a kubelet's token has no key and no jti.

    The binding is looked up by the issuer that VERIFIED the assertion and its
    subject together (`ForWorkload(wl.Issuer, wl.Subject)`), so a peer names
    only an agent the registry binds to it: never one enrolled here by key,
    never one bound to another issuer. The ban is asked about every name the
    credential gives the agent (`agentCredential.parties()`: this site's id and
    the peer's own), so a ban on either stops the exchange. The token issued
    says `auth_src: workload:<peer iss>` and its `delegation_issued` record
    names `assertion_iss` and `assertion_jti`, so a trail joins the two issues.

    A peer line that names this service's own issuer, whose audience is not
    `VOUCHRYX_ISSUER` exactly, that shares its issuer with another line, or
    whose issuer is also in `VOUCHRYX_TRUSTED_ISSUERS`, refuses the start: the
    first would make this service's own agent tokens credentials here, the
    second would make a token the peer minted for another door spendable here,
    the third would let an ordinary line answer first and ask none of the peer
    rules, and the fourth would make the peer's agent token an exchange's actor
    token, asked none of them. The marker on a trusted
    issuer, or any other fourth field on a workload issuer, refuses the start.
    A peer's own revocations are read here from its signed list (invariant 36),
    or not at all where the operator marks that peer `unread`.

    **The jti cache holds each peer to its own share.** `@claude 2026-12-18`:
    the design is this repository's, confirmed for 1.0, taken to close the limit
    the README named (one cache of 10,000 shared by every peer, so one peer
    exchanging about thirty a second filled it in five minutes and every peer's
    exchange was refused). `xaa.ReplayCache` now keeps two bounds, both failing
    closed: an issuer holds at most `MaxReplayEntriesPerIssuer` (10,000), and
    the cache at most `MaxReplayEntries` (50,000, five issuers at their own
    bound). An issuer at its share is refused alone, `peer_replay_issuer_full`
    in the log, and every other peer is served; the whole cache full is
    `peer_replay_cache_full` and refuses everybody. A jti already spent is a
    replay (`peer_assertion_replayed`) even from an issuer at its bound. The
    count follows the entries (given back as each expires, forgotten at zero),
    and the cache scans for expired entries only when the earliest has
    expired. The bounds are constants, like `revoke.MaxEntries`, not settings;
    the Cross App Access cache is the same type with the same bounds per
    identity provider (invariant 18), and an assertion's jti is held to the
    peer's rule there too (1 to 256 printable ASCII, `ErrBadJTI`,
    `assertion_bad_jti`), so a full cache is bounded in bytes (about 15 MB of
    keys) as well as in entries. The per-issuer share is per ISSUER, not per
    agent or client: one agent of a peer can fill its peer's share and refuse
    its siblings.
    *(mutants: `scripts/replay-bound-mutants.sh`, R1 to R22 for the
    per-issuer bound, each planted alone and required to fail the test named
    beside it on an assertion, run by CI on every pull request, with three
    teeth cases in `gates-have-teeth.sh`)*
    *(gate: `scripts/agents-have-one-reading.sh` rule 4, every function under
    internal/api that verifies a workload assertion maps it with
    `.ForWorkload(<v>.Issuer, <v>.Subject)` and `ForWorkload` reads `byID` only
    with the id its binding gave, seven cases in `gates-have-teeth.sh`;
    `scripts/every-issuance-checks-the-ban.sh`, the agent grant asks the ban
    list about `.parties()`, two cases. Tests:
    `TestAPeerAgentTokenIsAcceptedAsABoundAssertion`,
    `TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefused`,
    `TestAnOrdinaryWorkloadIssuerAsksNoneOfThePeerRules` (`internal/agents`);
    `TestAPeerMarkedWorkloadIssuerIsReadAsPeer`,
    `TestThePeerMarkerIsRefusedOnATrustedIssuer`,
    `TestAWorkloadIssuerFourthFieldOtherThanPeerRefusesToStart`,
    `TestAPeerIssuerThatIsThisServiceOrMintsForAnotherAudienceRefusesToStart`,
    `TestAPeerIssuerSharingItsIssWithAnotherLineRefusesToStart`,
    `TestAPeerIssuerThatIsAlsoATrustedIssuerRefusesToStart`
    (`internal/config`); `TestAPeerSitesAgentTokenGetsItsBoundAgentACloudToken`,
    `TestAPeerAssertionPresentedWithAnotherKeyIsRefused`,
    `TestAReplayedPeerAssertionIsRefused`,
    `TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefusedAtTheDoor`,
    `TestAPeerTokenNamesOnlyAnAgentBoundToThatPeer`,
    `TestABanInTheCloudStopsThePeerExchange`,
    `TestAnOrdinaryWorkloadTokenIsStillUnboundAndReusable`,
    `TestWithNoPeerReplayCacheAPeerAssertionIsRefused`,
    `TestARefusedPeerExchangeDoesNotSpendTheToken`,
    `TestAPeerTokenIsJudgedAndRememberedAtOneInstant`,
    `TestAPeerAtItsOwnBoundIsRefusedAndSaysSo`,
    `TestANoisyPeerDoesNotRefuseAnotherPeer`,
    `TestAFullPeerCacheStillRefusesEveryPeerUnderItsOwnReason` (`internal/api`);
    `TestOneIssuerAtItsBoundIsRefusedAndOthersAreNot`,
    `TestAReplayAtTheIssuersBoundIsStillAReplay`,
    `TestAnIssuersRoomComesBackAsItsEntriesExpire`,
    `TestTheTotalCeilingRefusesAnIssuerUnderItsOwnBound`,
    `TestAnIssuerWithNothingLeftIsForgotten`,
    `TestAnEntryIsGoneAtTheSecondItExpires`,
    `TestAnEarlierExpiryRememberedLaterIsStillPruned`,
    `TestAPruneKeepsTheEarliestRemainingExpiry`,
    `TestManyCallersAtOnceLeaveTheCountsTrue`,
    `TestAnIdJagWithAnUnusableJTIIsRefused`,
    `TestTheDefaultBoundsLeaveRoomForSeveralIssuers` (`internal/xaa`);
    `TestAPeerSitesAgentIsIssuedACloudTokenByTheRealBinary`
    (`internal/manifest`, two built binaries as two sites, red with the cache
    unwired). Red first against a scaffold with the types and no rules (the
    review's additions red against the first version); three
    pass before and after by design, as controls of what already held
    (`TestThePeerMarkerIsRefusedOnATrustedIssuer`,
    `TestAPeerTokenNamesOnlyAnAgentBoundToThatPeer`,
    `TestAnOrdinaryWorkloadTokenIsStillUnboundAndReusable`), held instead by
    the mutants that break them. Mutants in README "Testing". Scenarios:
    `features/peer-issuers.feature`)*

35. **An agents file that names no agent enrols nobody, and an agent the file
    no longer names loses every token it holds.** `@claude 2026-12-10`: the
    design is this repository's, confirmed for 1.0, taken to close what the
    stack-k8s run on AWS measured that day against v0.10.0: removing an agent's
    line stopped new tokens after about 43 seconds (the 30 second reread plus
    the ConfigMap's delivery), but a token it already held kept working until it
    expired (14 of 14 calls answered 200, earlier 50 of 50 over 165 seconds);
    and a file with its last agent removed was refused as naming no agent, so
    the service kept every agent it held and quarantining the last agent by
    the file silently did nothing.

    **How an empty list is told apart from a broken one: by its lines.** Every
    non-blank line of the table must be a whole agent line, or the table is
    refused (invariant 33's discipline, unchanged), so a table is either
    malformed or a list of N agents, N from zero up. Empty or blank lines only
    is N = 0: `agents.ParseRegistry` returns a registry of no agents, the agents
    file is taken, and the client_credentials grant refuses every agent with
    `invalid_client`. A half-written line, a duplicate, an unconfigured cluster
    or a bad mode still leaves the held list in force and removes nobody. A
    writer that truncates the file in place can show a reader an empty or a
    shorter list for a moment; that fails closed (agents refused and their
    tokens revoked until the next reread), never open, and the cure is the one
    invariant 33 already gives: replace the file by rename, as a ConfigMap does.
    `VOUCHRYX_AGENTS` naming no agent still refuses the start: the variable is
    not a live list, and leaving it unset is how its grant is closed. A file of
    no agents is accepted at the start too, so a restart after a quarantine
    does not crash-loop, and it counts as configuring agents for the trusted
    issuers rule; the startup log says no agent is enrolled.

    **A removed agent's tokens are revoked.** `config.Config.RereadAgents` names, in
    `AgentReload.Removed`, every agent the replaced list enrolled and the new
    one does not (`agents.Registry.Removed`), computed before the swap; a file
    that cannot be used names nobody. `api.Server.ReloadAgents` is the only way
    the file is read again, and it hands that list to `RevokeRemovedAgents`,
    which puts a SUBJECT revocation per agent on the list the doors poll: issued
    at or before this second, expiring after `config.MaxTTL` (the longest token
    it could match), actor `vouchryx:` plus the configuration the agents come
    from (`VOUCHRYX_AGENTS_FILE` or `VOUCHRYX_AGENTS`, `Config.AgentsSource`)
    and a reason naming it (invariant 6), in the list before the store as `POST /v1/revoke` does
    (invariant 17, a refused write leaves it in force and is logged as not
    durable), and a `delegation_revoked` event filed under the agent (the type
    SPEC 6.2 registers for this service's revocations; `revoked_by:
    agents_file` tells it apart from one an operator's key wrote, which says
    `key:<id>`). Because a
    door asks the list about every party of a delegation's chain (agent-stack-go
    `delegation.Verify`, tokenfuse's own consumer) and the exchange door asks
    `RevokedAny` (invariant 14), the subject entry covers the agent's own token
    AND every delegation naming it as an actor, without this service tracking a
    single `jti`. It is a revocation, not a ban: an agent enrolled again gets a
    token the entry does not cover from the next second (invariant 7). The log
    names the removed agents and says whether a restart keeps the revocation.

    **A removal is never dropped silently.** A removal the list refuses (it is
    full, `revoke.ErrListFull`) is kept pending as of the moment of the removal,
    logged as not yet revoked, and tried again on every reread pass until the
    list takes it, AS OF THAT MOMENT, never as of the retry (the log says so on
    every pass, and the pass reports a store refusal the retry met): an agent enrolled
    again in between loses what it held before the removal and keeps what it was
    given after (invariant 7). An agent removed twice while pending keeps the
    later moment, which covers the earlier. A pending removal older than
    `config.MaxTTL` is given up and logged, because nothing it could match is
    still valid. A removal the list took and the store refused is in force here
    and forgotten by a restart, so it is kept for the record (below) and the
    next start revokes it again; it is not appended again in this process,
    because a store that refused one write refuses every later one until the
    next compaction succeeds (invariant 17), and that compaction, which writes
    everything memory holds, makes it durable and takes it off the record's
    pending list; once every token it could match has expired the record is
    behind, and the next pass rewrites it, as it does after any failed write of
    the record.

    **A pending removal is refused at the door until the list takes it.** While
    the list has not taken it, the list does not refuse the removed agent, and a
    delegation minted then would be dated after the removal, which the retry,
    dated at the removal, never covers. So the exchange door and Cross App Access
    refuse any party whose removal is pending and who is not enrolled now
    (`removal_pending`, `invalid_grant`, through `refuse`), each token asked with
    its own `iat`. The agent grant needs no such check: an agent that is not
    enrolled does not authenticate there. An agent enrolled again is refused only
    for a token issued at or before its pending removal, the rule the list's
    entry will apply once taken. The watcher's pass runs whenever there is an enrolled record,
    even with no watched file, every `VOUCHRYX_AGENTS_RELOAD_SECONDS` and on SIGHUP
    (with the interval at `0`, only on SIGHUP, which the startup log says). The
    revocation store's compaction and the lock check ride the same pass
    (invariants 17 and 38).

    **A removal is not lost to a stop.** With `VOUCHRYX_REVOCATIONS_PATH` set,
    the enrolled record (`<path>.enrolled`, `revoke.SaveEnrolled`: a temporary
    file in the same directory, mode 600, synced, renamed) holds the agents
    enrolled and every pending removal with its Unix second, the store-refused
    ones included. It is written at
    the start and by every pass that changes who is enrolled or what is pending.
    `api.Server.ReconcileEnrolled`, run once at the start after the store opens,
    revokes every agent the record enrols and the configuration does not (as of
    the start) and every pending removal (as of its own moment, or the start if
    that moment is later, so a clock that stepped back cannot refuse what the
    agent is given afterwards), and a record it cannot read in full (one JSON
    value and nothing after it), or cannot write afterwards, refuses the start
    (invariant 8), because a guess would revoke agents nobody removed or forget
    agents somebody did. It sweeps the temporaries a write cut short by a crash
    left first. The events writer is open before it runs, so what it revokes is
    on the event stream like any other removal.

    **The exchange door stamps a token with the instant it asked the list.**
    `tokenExchange` reads the clock once, before the proof and the revocation
    checks, and the token's `iat` and `exp` are that instant. Read again after
    the checks, a token could be stamped a second after a revocation the checks
    had not yet seen, and the at-or-before rule (invariant 7) would never cover
    it.

    **The timing, which the README states where an operator meets it.** New
    tokens stop when the file is read again: every `VOUCHRYX_AGENTS_RELOAD_SECONDS`
    (default 5) or at once on SIGHUP, plus however long the file takes to
    arrive (a ConfigMap's kubelet sync). Tokens already held stop at a door at
    its next poll of `/v1/revocations` after that reread (tokenfuse's gateway:
    `TOKENFUSE_DELEGATION_REVOCATIONS_INTERVAL_MS`, default 12 seconds; the same
    run measured 9.5 to 10.8 seconds from a revocation to the first refusal).
    What a removal does not reach: a line whose credential, `unit` or `org`
    changed under the same agent id (that is the same agent; revoke it
    explicitly); an agent removed in the same change as the upgrade to this
    version, whose first start has no record yet; a
    removal made while the service was down when there is no
    `VOUCHRYX_REVOCATIONS_PATH` (no record to compare against; a restart also
    forgets the revocation then; ban it, invariant 25); and a peer site, which
    takes this site's token as an assertion within its five-minute life, and
    whose own exchange can turn the token it issues for it into a delegation of
    its own TTL, and reads this site's revocations only through its signed list
    (invariants 36 and 37; a peer that marks this site `unread` does not, ban it
    at both sites). README Limits says all of these, and that a host clock
    stepped backwards can date any revocation before a token it should cover.

    *(gate: `scripts/agents-have-one-reading.sh` rule 5, nothing outside
    internal/config calls a Config's `RereadAgents`, through any name and as a
    method value too (the method is named apart from the server's `ReloadAgents`
    so the gate can match it on any receiver), except
    `api.Server.ReloadAgents`, which hands `<r>.Removed` to
    `RevokeRemovedAgents`; seven new cases in `gates-have-teeth.sh`, three more for the mutant script (main
    reloading around the server, through another name, as a method value, the
    revocation dropped, left only in a comment, the server reload gone, and a
    non-fault), beside the existing "never reloads" case, now aimed at the
    server's reload. Mutants: `scripts/quarantine-mutants.sh`, M1 to M54, each
    planted alone and required to fail the test named beside it on an
    assertion, run by CI on every pull request). Tests: `TestATableWithNoAgentLineIsARegistryThatAuthenticatesNobody`,
    `TestAMalformedLineIsStillRefusedWhereNoLineIsNot`,
    `TestReplacingWithARegistryOfNoAgentsEnrolsNobody`,
    `TestIDsListsEveryEnrolledAgentSorted`,
    `TestRemovedNamesWhatTheNextTableNoLongerHolds` (`internal/agents`);
    `TestAnAgentsFileWithNoAgentStartsAndEnrolsNobody`,
    `TestTheVariableNamingNoAgentStillRefusesToStart`,
    `TestRemovingTheLastAgentFromTheFileEnrolsNobodyAndNamesIt`,
    `TestAReloadNamesExactlyTheAgentsItRemoved`,
    `TestAFileThatCannotBeUsedRemovesNobody` (`internal/config`);
    `TestAnAgentRemovedFromTheRegistryHasEveryLiveTokenRevoked` (a token issued
    before the removal, accepted by agent-stack-go's consumer of the public list
    and refused by it after), `TestADelegationNamingARemovedAgentInItsChainIsRefusedToo`,
    `TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord`,
    `TestARemovalTheDiskRefusedStaysInForceAndSaysSo`,
    `TestRemovingEveryAgentRevokesEveryAgentsTokens`,
    `TestAnAgentEnrolledAgainAfterItsRemovalGetsAWorkingToken`,
    `TestRemovingNobodyRevokesNothing`,
    `TestAnExchangeIsStampedWithTheInstantItAskedTheRevocationList`,
    `TestARemovalTheFullListRefusedIsRetriedUntilItTakes`,
    `TestAPendingRemovalOfAnAgentEnrolledAgainIsRevokedAsOfTheRemoval`,
    `TestAnAgentRemovedTwiceWhileTheListIsFullIsPendingAsOfTheLaterRemoval`,
    `TestAPendingRemovalIsGivenUpOnceEveryTokenItCouldMatchHasExpired`,
    `TestAPendingRemovalIsKeptInTheRecordAcrossARestart`,
    `TestAPendingRemovalInTheRecordIsRevokedAtTheStartAsOfItsMoment`,
    `TestAnAgentRemovedWhileTheServiceWasDownIsRevokedAtTheStart`,
    `TestTheFirstStartRevokesNobodyAndRecordsWhoIsEnrolled`,
    `TestAStartWithNoAgentsConfiguredRevokesEveryAgentRecorded`,
    `TestAnEnrolledFileTheStartCannotReadRefusesIt`,
    `TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart`,
    `TestARereadWhoseRetryTheStoreRefusedSaysItIsNotDurable`,
    `TestADelegationIsNotMadeForAnAgentWhoseRemovalIsPending`,
    `TestAnAgentEnrolledAgainWhileItsRemovalIsPendingIsNotRefused`,
    `TestAHandOffOfADelegationNamingAPendingRemovalIsRefused`,
    `TestAnIdJagForAnAgentWhoseRemovalIsPendingIsRefused`,
    `TestARemovalFromTheVariableNamesTheVariable`,
    `TestAPendingMomentInTheFutureIsTakenAsTheStart`,
    `TestAnUndurableRemovalThatAgedOutLeavesTheRecord`,
    `TestARecordThatCouldNotBeWrittenIsWrittenByTheNextPass`,
    `TestTheStartSweepsTemporariesACrashLeft` (`internal/api`);
    `TestTheEnrolledRecordRoundTripsAndLeavesNoTemporaryBehind`,
    `TestAnEnrolledRecordThatCannotBeReadIsAnError`,
    `TestAnEnrolledRecordWithTrailingDataIsAnError`,
    `TestSweepingRemovesOnlyTheRecordsTemporaries` (`internal/revoke`);
    `TestAPassThatRemovesAnAgentRevokesWhatItHoldsAndSaysSo`,
    `TestTheStartupLogSaysAnAgentsFileEnrolsNoAgent`,
    `TestAnEnrolledRecordTheStartCannotReadRefusesIt`,
    `TestAPassThatRemovesAnAgentWritesTheEnrolledRecord`,
    `TestARemovalFoundAtTheStartIsOnTheEventStream`,
    `TestWithNoWatchedFileAPendingRemovalIsStillRetried`,
    `TestARecordThatCouldNotBeWrittenIsSaid` (`cmd/vouchryx`);
    `TestARemovedAgentLosesItsLiveTokenInTheRealBinary` (`internal/manifest`,
    the built binary, real SIGHUPs, red on the unfixed binary: the scanner's
    removal was never revoked), `TestAnAgentRemovedWhileTheBinaryWasDownLosesItsTokenAtTheStart`
    (the built binary stopped, the line removed, started again). Red first on
    the assertions in CI over a scaffold with the new names and none of the
    rules (the PR names the runs); the fifty-four mutants of
    `scripts/quarantine-mutants.sh` are each red against its named test.
    Scenarios:
    `features/agent-credentials.feature`)*

36. **A peer site's agent is exchanged only against that peer's own signed
    revocation list, read here from a file, and a list nobody can vouch for
    refuses.** `@decided 2026-12-18`: peer revocations are required: every
    `|peer` line of `VOUCHRYX_WORKLOAD_ISSUERS` has its signed list read here,
    or an explicit `unread` that says, at every start, that it does not.
    `@claude 2026-12-18`, the rest is this repository's design, open to
    reversal. `VOUCHRYX_PEER_REVOCATIONS` holds one line per peer, `iss|path`
    (an absolute path) or `iss|unread`; a peer with no line, a line for an
    issuer that is not a peer, a line twice, or a relative path refuses the
    start (invariant 8). This service fetches nothing (invariant 29's
    reasoning): `vouchryx peer-sync`, the same binary, is the keyless carrier
    that fetches the peer's `/v1/revocations.jws` and writes it by rename, and
    checks nothing a forger could not satisfy, because the reader decides.

    The file is read at the start, every
    `VOUCHRYX_PEER_REVOCATIONS_RELOAD_SECONDS` (1 to 30, default 3, compared
    before it is multiplied, invariant 16; a separate variable from
    `VOUCHRYX_JWKS_RELOAD_SECONDS` because that one may be `0`, and a list never
    read again refuses every peer agent a minute later) and on SIGHUP, which
    main subscribes once and hands to both watchers. It is verified with
    agent-stack-go's `delegation.VerifyRevocationList` against the peer's key
    set as `Config.FindWorkloadIssuer` holds it now (invariant 29), naming the
    peer's issuer, and installed at its SIGNED moment, so a list delivered late
    is as old as it is. A file that cannot be used never replaces the list held,
    with invariant 29's rule: opened without blocking and refused by its
    descriptor if it is not a regular file (never by a stat taken before the
    open, because the directory is the carrier's and a FIFO swapped in between
    would block the one goroutine that reads every peer), at most
    `delegation.MaxSnapshotBytes`, read whole with nothing trimmed, the failure
    logged once and the recovery once. Two peers naming one file, and the
    interval set while every peer is `unread`, refuse the start.

    In the client_credentials grant, after the proof's key matched the token's
    `cnf.jkt` and before the ban list and before the jti is spent (so only the
    holder learns, and a refusal leaves the holder its token), the held list is
    asked about the token's `jti` and the name the peer gave its agent (the
    assertion's `sub`, the name space the peer's list is written in, never this
    site's id for the agent, which may be another agent's name at the peer) at
    the token's own `iat`: a hit refuses
    (`peer_assertion_revoked`), at any age; a miss on a list older than
    `delegation.DefaultRevocationMaxAge` (a minute) refuses
    (`peer_revocations_stale`), and so does a miss with no list ever verified
    (`peer_revocations_never_read`) or a peer the server holds no list for and
    the configuration does not mark `unread` (`peer_revocations_not_configured`).
    Each is `invalid_grant` through `refuse` (invariants 5 and 11), filed under
    the agent the token names. This site's own agents, and an ordinary workload
    issuer's, never ask a peer's list.
    *(gate: `scripts/peer-exchange-asks-the-peer-list.sh`, which discovers every
    function under internal/api that spends a peer jti and requires
    `.peerListRefusal(` on an earlier line outside a comment, and every read of a
    peer's file and requires it to be `ReadPeerLists` handing what it read to
    `.mirrorPeerRevocations(`; six cases in `gates-have-teeth.sh`. Tests:
    `TestAPeerRevocationsLineIsReadAsPathOrUnread`,
    `TestAPeerIssuerWithNoRevocationsLineRefusesToStart`,
    `TestAMalformedPeerRevocationsLineRefusesToStart`,
    `TestAPeerRevocationsLineWithNoPeerRefusesToStart`,
    `TestThePeerListReloadIsReadAndAMalformedOneRefusesToStart`
    (`internal/config`); `TestAListIsAgedFromItsSignedMomentNotItsDelivery`,
    `TestNothingHeldRefusesEveryMiss`, `TestEveryNameTheCredentialGivesIsAsked`,
    `TestAHostilePeerListFileNeverPanicsAndNeverEmptiesTheHeldList`,
    `TestAFailureIsReportedOnceAndTheRecoveryOnce`,
    `TestAFileThatIsGoneLeavesTheListHeld`,
    `TestAnOversizedOrIrregularFileIsRefusedWithoutBlocking`,
    `TestASubjectEntryIsHandedOnOnce` (`internal/peerlist`);
    `TestAPeerRevokedTokenIsNotExchangedHere`,
    `TestAPeerSubjectRevocationRefusesWhatThePeerIssuedUntilThen`,
    `TestAPeerTokenIssuedAfterThePeersRevocationIsExchanged`,
    `TestAPeerRevocationUnderThePeersOwnNameStopsTheAgentHere`,
    `TestWithNoPeerListAPeerExchangeIsRefused`,
    `TestAnUnreadPeerIsExchangedWithoutAList`,
    `TestAStalePeerListRefusesAMissAndStillHonoursAHit`,
    `TestARefusalByThePeersListDoesNotSpendTheToken`,
    `TestAPeerListThatCannotBeVouchedForIsNeverInstalled`,
    `TestAPeerListUpToTheSkewAheadIsTaken`,
    `TestThisSitesOwnAgentsNeverWaitForAPeerList`,
    `TestAPeerRevocationOfANameThisSiteUsesForAnotherAgentStopsNobodyHere`
    (`internal/api`); `TestOpeningAFIFOForReadingDoesNotBlock`,
    `TestAFIFOSwappedUnderTheReaderNeverBlocksIt` (`internal/peerlist`);
    `TestTwoPeersNamingOneFileRefuseToStart`,
    `TestThePeerListReloadWithEveryPeerUnreadRefusesToStart` (`internal/config`);
    `TestTheCarrierSweepsOnlyItsOwnTargetsTemporaries` (`cmd/vouchryx`);
    `TestTheCarrierWritesTheBodyByteForByteByRename`,
    `TestTheCarrierLeavesTheFileAsItWasOnAFailure`,
    `TestTheCarrierRefusesArgumentsThatCouldNotMeanWhatTheySay`,
    `TestTheCarrierFetchesUntilStoppedAndSaysAFailureOnce`,
    `TestTheStartupLogSaysWhatEachPeerLineMeans`,
    `TestAHangUpReadsThePeersListsAtOnce` (`cmd/vouchryx`);
    `TestTwoRealSitesShareOneRevocation` (`internal/manifest`, the forge, the
    carrier and the cloud as three processes of the built binary). Red first on
    the assertions in CI over a scaffold with the new names and none of the
    rules (the PR names the run). Mutants: `scripts/peer-revocation-mutants.sh`,
    P1 to P65, each planted alone and required to fail its named test on an
    assertion, run by CI on every pull request, with three teeth cases.
    Scenarios: `features/peer-issuers.feature`)*

37. **This site's list is served signed, one list per second, and a peer's
    subject revocation is mirrored onto the agent bound to it here, once per
    process.**
    `@claude 2026-12-18`: the design is this repository's, confirmed for 1.0.
    `GET /v1/revocations.jws` is the public list of invariant 21 plus `iss`,
    signed through `internal/signer` by the key that signs this site's tokens
    (invariant 27), header `typ: vouchryx-revocations+jwt`
    (`delegation.RevocationListTyp`), which no verifier of a token accepts, and
    which a revocation-list verifier requires, so neither is ever the other.
    The body is the compact JWS and not a byte more. With no certified key it
    answers 503 through `refuse`, and a peer's held list ages into a refusal
    there, never an acceptance. Two different lists are never signed for one
    `as_of` (agent-stack-go invariant 37): within the second a list was signed
    the same list is served, the first list of a process is dated the second
    after it started, and a clock that steps back serves the list already
    signed. An entry agent-stack-go's verifier would refuse (a subject with no
    moment, a control character) is left out and the count logged, because one
    would make the whole list unreadable at every peer, and each matches no
    token; a list larger than `delegation.MaxSnapshotBytes` answers 503
    (`revocation_list_too_large`) rather than being cut, and within that
    second the refusal is given again without signing the list once per
    unauthenticated request. The one-list-per-second rule holds within a process
    and across a restart in a later second; two starts inside one second, or a
    clock stepped back across a restart, can sign a moment the earlier process
    signed (README Limits).

    A subject entry of a peer's list at a moment later than any this site
    handed on for that subject (`peerlist.Read.New`: each subject once per
    list, at the latest moment the list gives it, remembered for the
    subjects of the installed list only) whose subject is bound here to an agent by that peer
    (`Registry.ForWorkload`) is put on this site's own list as a subject
    revocation of the bound agent, dated with a clock read after the list is
    installed, never at the peer's moment (what must die is what this site
    issued, on this clock): a request that passed the old list read its clock
    before the install, so its `iat` is at or before the mirror's moment and
    the subject rule covers it. A token's entry that names its subject too, with
    no moment, is the token's revocation and is not mirrored. The mirror's list
    and store, and its line of the audit journal (action `peer_revoked`,
    actor `vouchryx:peer:<iss>`, invariant 39), are one step under
    `Server.storeMu` (`recordRevocation`, the path an operator's revocation
    takes, invariant 17),
    expiring after `config.MaxTTL`, actor `vouchryx:peer:<iss>` and a reason
    (invariant 6), list before store (invariant 17), with a
    `delegation_revoked` event saying `revoked_by: peer:<iss>`. A peer's `jti`
    entry is not mirrored: nothing here records which token was issued from
    which peer token. A mirror the list refused (full) is kept pending and
    tried on every read as of its first moment, and given up after
    `config.MaxTTL`; while it is pending the exchange door and Cross App Access
    refuse a token the agent held at or before that moment (`mirror_pending`,
    `invalid_grant`, through `refuse`), the rule invariant 35 gives a removal,
    because the list does not refuse it yet and a delegation minted from it now
    would be dated after the mirror. A mirror goes on the list through
    `revoke.List.Add`, which holds the same revocation by the same actor for
    the same reason once, as the entry that covers both (invariant 39), so it
    takes the place of the earlier mirror of the same agent by the same peer,
    and however often a peer revokes its agent again,
    or at however many moments one list names it, this site's list holds one
    mirror per agent and the peer cannot fill the list this site's operators
    revoke on; an operator's revocation, a ban and a token's entry are never
    replaced. It is a revocation, not a ban (invariant 7), and a restart
    mirrors again, dated at the restart (README Limits). Two sites that bind
    each other's agent to each other's name in a circle would mirror back and
    forth, each round at a later moment, which is a ban in effect; neither
    side's configuration can see the circle, so it is the operators' to avoid.
    *(gate: `scripts/one-signer-for-every-token.sh`, extended: inside
    internal/api `signer.JWS` is called only by `signOrRefuse` and `signList`,
    `signList` passes `delegation.RevocationListTyp`, and only the route's
    handler calls `signList`; four new cases in `gates-have-teeth.sh`. Tests:
    `TestTheSignedListVerifiesWithThisSitesKeysAndCarriesThePublicList`,
    `TestTwoDifferentListsAreNeverSignedForOneSecond`,
    `TestWithNoCertifiedKeyTheSignedListIsRefused`,
    `TestAnEntryAVerifierCouldNotReadIsLeftOutOfTheSignedList`,
    `TestAListTooLargeForAPeerIsRefusedNotCut`,
    `TestASignedListIsNeverAcceptedAsATokenAnywhere`,
    `TestAPeerRevocationRevokesTheBoundAgentHereOnce`,
    `TestAMirrorNeverTouchesAnAgentBoundToAnotherIssuer`,
    `TestAMirrorTheFullListRefusedIsRetriedAsOfItsMoment`,
    `TestAPeerCannotFillThisSitesListByRevokingItsAgentAgainAndAgain`,
    `TestAMirrorCoversATokenIssuedWhileThePassInstalledTheList`,
    `TestAMirrorWaitsForACompactionInFlight`,
    `TestADelegationIsNotMadeFromATokenAPendingMirrorCovers`,
    `TestAnIdJagForAnAgentWithAPendingMirrorIsRefused`,
    `TestAPendingMirrorOlderThanTheLongestTokenIsGivenUp`,
    `TestAPeerMirrorIsInTheAuditJournal`
    (`internal/api`); `TestARepeatedMirrorIsHeldOnceAndReplacesNothingElse`
    (`internal/revoke`); `TestWhatIsRememberedOfAPeerIsBoundedByOneList`,
    `TestOneSubjectAtManyMomentsIsHandedOnOnceAtTheLatest`,
    `TestATokensEntryNamingItsSubjectIsNotHandedOnAsTheSubjects`,
    `TestAnExpiredSubjectEntryIsNotHandedOn` (`internal/peerlist`);
    `TestTwoRealSitesShareOneRevocation` (`internal/manifest`). Mutants: the
    same script, P17 to P27, P40 to P50, P52 to P57 and P62 to P65. Scenarios: `features/peer-issuers.feature`)*

38. **One process owns a revocation store, and a second refuses to start.**
    `@claude 2026-12-18`: the design is this repository's, confirmed for 1.0, and
    the single instance is the shape recommended for 1.0 with high availability
    left to a later major version. `revoke.OpenStore` takes an exclusive,
    non-blocking `flock` on `VOUCHRYX_REVOCATIONS_PATH.lock` BEFORE it reads or
    rewrites the store, and holds it for the life of the process; a second
    process on the same path gets `revoke.ErrStoreInUse`, names the path and
    the lock, and exits 2 (invariant 8) without having touched the file. More
    than one instance is not merely unreplicated, it is wrong: a revocation
    posted to one is unknown to the other, doors polling both through one
    address alternate between two lists, every replay cache bound doubles, each
    keyryx-mode instance holds its own working key, and invariant 7's
    at-or-before rule assumes one clock stamps the token and the revocation.
    The lock is a file of its own because a compaction replaces the data file
    by rename, and a lock on the replaced file would leave the new one free.
    `flock` is released by the kernel however the process ends, so a SIGKILL
    leaves no stale lock (a PID file would). The lock file is never removed.
    On a platform without `flock` the store refuses to open. On a network
    filesystem the lock is only as good as that filesystem's `flock`, which is
    in README Limits, with the other ways a lock can exclude less than it seems
    to (two paths to one file, NFS `nolock`). The lock is held by the open
    file the store keeps for its life; a lock file removed or replaced while
    the service runs is noticed by the watcher's pass (`Store.LockIntact`) and
    logged as a WARNING on every pass. The store opens, and so takes the lock,
    before the signer is built: in keyryx mode building it asks Keyryx for a
    working key, and a second process refused at the lock asks nobody for
    anything. Stopping the watcher waits for the pass in flight, and a store
    once closed is never compacted, broken or not, because the next owner may
    hold its file. Multi-instance sharing needs a shared store, shared
    replay caches, one working key across processes and a rule for two clocks,
    and is a design of its own, not a setting.
    *(tests: `TestASecondOpenOfTheSameStoreIsRefusedAndTouchesNothing`,
    `TestClosingTheStoreReleasesItsLock`, `TestTheLockOutlivesACompaction`,
    `TestARemovedLockFileIsNoticed`, `TestAClosedStoreIsNeverCompactedEvenWhenBroken`
    (`internal/revoke`); `TestASecondStartOnAHeldStoreRefusesBeforeItAsksKeyryx`,
    `TestAPassSaysWhenTheStoresLockIsNoLongerInPlace` (`cmd/vouchryx`);
    `TestASecondProcessOnTheSameStoreRefusesToStart` and
    `TestTheLockIsReleasedByAKill` (`internal/manifest`, two built binaries on
    one store, the second refused with exit 2 naming the path; the first killed
    with SIGKILL and the next one started); mutants S11, S12, S28 and S30 to
    S33 of `scripts/store-mutants.sh`. Scenarios: `features/delegation.feature`)*

39. **Every action that ends or gives back an authority is a line of the audit
    journal, written in the same step as the action and before it is
    answered.** `@decided 2026-12-18`: operator actions get a local,
    append-only journal kept by this service, rather than new event types in
    the agent-passport SPEC; no event is invented for a non-agent subject and
    no `agent_id` is made up. `@claude 2026-12-18`: the rest is this
    repository's design, confirmed for 1.0.

    The gap it closes: `delegation_revoked` is filed under the revocation's
    subject and `emit` drops anything that is not an `agent://` (SPEC 6.1), so
    a revocation by `jti`, a revocation or ban of a `user://` and every lift
    (invariant 25 writes no event for one) left only a log line, and the store
    is operational state whose compaction deletes what has expired (invariant
    17). `VOUCHRYX_AUDIT_PATH` names an NDJSON file (`internal/audit`), one
    line per action, schema `vouchryx/audit/v1`: `ts` (this server's clock,
    to the nanosecond),
    `action` (`revoke`, `ban`, `lift`, `agent_removed`, `peer_revoked`), `outcome` (`applied`
    or `refused` with `refusal`), `jti`, `subject`, `actor`, `reason`, `key`
    (the revoke key's fingerprint, `key:` and 12 hex characters of its
    SHA-256, never the key; empty for a removal, whose `actor` names the
    configuration), `issued_before`, `expires`, and `durable` (whether the
    store took it). Applied lines: every revoke and ban the list took, every
    lift, every agent removal the list took (invariant 35: a reload, a retry of
    a pending removal at the moment of the removal, and the start's reconcile;
    a removal the list refused is recorded when it takes it), every peer's
    subject revocation mirrored onto an agent here (invariant 37, its `actor`
    naming the peer, recorded when the list takes it; a journal that refuses
    it leaves the mirror in force and is in the pass's `AuditErr` and the log).
    Refused lines: a
    request that held a valid revoke key and whose body was read, refused for
    any reason after that (a missing field, a scope, a ban by `jti`, a TTL past
    the cap, a full list, a subject not banned, a lift the store refused, a lift
    while the journal is broken). A request with no valid key, or a body that
    does not parse, is not recorded: nobody authenticated asked for anything.
    A refusal's line is best effort (it changed nothing), and one the journal
    cannot take is logged; it keeps at most 512 bytes of each free-text field
    (`jti`, `subject`, `actor`, `reason`) and says how long the field was,
    because a refusal costs the caller nothing and a valid key, however
    narrow, could otherwise write a line the size of the body cap on every
    request into the volume the store shares.

    **The ordering is the store's.** The line is appended inside the same
    `storeMu` critical section as the list and the store (internal/api/store.go),
    after both, so the journal and the state agree against a compaction, and
    `durable` says what the store did. `Append` writes one line and syncs it
    before it returns, and the first failed write breaks the journal: every
    later append is refused, so a torn line is always the last one, and only a
    restart brings it back (the journal is never rewritten, so no compaction
    can). **What a failed write does to the answer:** a revocation, ban or
    removal stays in force (ending an authority never waits on its record) and
    a revocation answers 503 `temporarily_unavailable` with the log reason
    `audit_not_durable` (a store failure on the same request wins with
    `revocation_not_durable`); either 503 says beside the error that the
    revocation is in force (`revoked: true`, `banned: true` for a ban,
    `expires`, `durable`), so a caller does not repeat it, and a repeat
    changes nothing: `revoke.List.Add` holds the same revocation (same `jti`
    and `subject`, same actor and reason) once, as the entry that covers both,
    so retries neither grow the list nor fill it. A removal's failure is in
    the pass's `AuditErr` and the log. A lift gives an authority back, so it
    asks first and is refused with 503 `audit_not_durable` while the journal
    is broken, before anything is written; whether the subject is banned and
    whether the journal takes writes are asked inside the lift's `storeMu`
    step, so two lifts of one subject at once make and record one lift. A lift
    whose own line is the first write to fail is in force (the store has it,
    and memory agrees with the store) and answers 503 `audit_not_durable`
    with `lifted: true`, said in the log. `/healthz` stays ready while the
    journal is broken (tokens are still issued) and says
    `audit_journal: not_durable` in its body.

    **A crash between the two syncs** is the one way an action is in force
    without its line: the store's line is synced, the process dies before the
    journal's is, and the restart restores the action from the store with no
    line for it. No caller was answered, so "before it is answered" holds, and
    README Limits says it.

    **The journal is the file its path names, for as long as this runs.**
    Before every append `Append` asks that the path still names the open file
    (`os.SameFile` of the descriptor and an `Lstat` of the path), so a journal
    removed, renamed by a rotation or replaced while this runs breaks the
    journal at the next action, exactly like a failed write, instead of
    taking lines into a file nobody will read.

    **The file is this service's own.** `audit.Open` refuses a path that is
    not a regular file (`Lstat`, and the open itself with `O_NOFOLLOW`, so a
    symlink is refused, and the opened file must be the one the path names),
    a file others can reach, a file another user owns, a directory others can
    write without the sticky bit, and a journal another process holds (an
    exclusive `flock` on the file itself, held for the process's life; the
    file is never replaced, so the lock cannot be stranded). A new file is
    created mode 600; an existing one may also be reachable by its group,
    which the startup log says, because a volume mounted with a group (a
    Kubernetes `fsGroup`) gives every file on it the group's bits, and others
    may not (the journal names people and incidents, which invariant 21 keeps
    off the public list). A new file's directory is synced. A last line that
    does not end in a newline is a write that died before its sync returned
    and is cut off at the start, judged by a size read under the lock, and
    said. The journal opens after the store is this process's own and
    before the start's reconcile, whose revocations it records. A value with
    spaces around it, one naming a directory, or one that is another file this
    service owns (the store, its `.lock` and `.enrolled`, the events file, the
    signing key, the agents file, the published keys) refuses the start,
    compared as the filesystem reads the paths (absolute, the directory's
    symlinks followed) and, where both files exist, as files (`os.SameFile`
    in `audit.Open`, before anything is cut, so a hard link is caught and the
    other file left as it was), and so does one `audit.Open` refuses
    (invariant 8). Unset, the startup log says
    operator actions have no durable record. Nothing serves the journal: no
    route reads it. It grows without bound by design; rotating it is the
    operator's (README Limits).
    *(gate: `scripts/every-list-change-is-audited.sh`, which discovers every
    function in a non-test file under `cmd` and `internal` that calls
    `.Revs.Add(` or `.Revs.Lift(` and requires `.appendAudit(` on a later line
    of the same function outside a comment and `.storeMu.Lock()` on an earlier
    one, and refuses the list used any way but a method call on it (taken into
    a variable of its own, handed to another function, returned); ten cases in
    `gates-have-teeth.sh` (one per function, a record left only in a comment,
    a change outside `storeMu`, an alias, the list handed on, a change from
    another package, nothing left to judge, a non-fault). Mutants:
    `scripts/audit-mutants.sh`, A1 to A59, each planted alone and required to
    fail the test named beside it on an assertion, run by CI on every pull
    request, three teeth cases; the `O_NOFOLLOW` on the open is held by
    reading, because the window it closes cannot be reached without a race.
    Tests: `TestAnAppendedRecordIsOnTheDiskAsOneWholeLine`,
    `TestANewJournalIsMode600`, `TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid`,
    `TestAJournalOfAnotherUserIsRefused`,
    `TestADirectoryOthersCanWriteIsRefusedUnlessSticky`,
    `TestAJournalNoLongerAtItsPathBreaksAtTheNextWrite`,
    `TestAFileSwappedInAfterTheOpenIsRefused`,
    `TestAJournalThatIsAnotherOwnedFileUnderAnyNameIsRefused`,
    `TestTheTailIsJudgedUnderTheLock`,
    `TestAPathThatIsNotARegularFileIsRefused`,
    `TestASecondOpenOfTheSameJournalIsRefusedUntilTheFirstCloses`,
    `TestAReopenKeepsEveryEarlierLine`,
    `TestAFailedWriteBreaksTheJournalForEveryLaterWrite`,
    `TestAClosedJournalTakesNoWrite`,
    `TestAJournalCutAtEveryByteKeepsExactlyItsWholeLines`,
    `TestALongTornLineIsCutToTheLastWholeLine` (`internal/audit`);
    `TestTheAuditPathIsReadAndOptional`,
    `TestAnAuditPathThatIsAnotherOwnedFileOrMalformedRefusesToStart`,
    `TestTheAuditPathIsNeverTheSigningKey`,
    `TestAnAuditPathThatIsTheStoreUnderAnotherSpellingRefusesToStart` (`internal/config`);
    `TestTheSameRevocationRepeatedIsHeldOnce`,
    `TestAFullListStillTakesARepeatOfWhatItHolds` (`internal/revoke`);
    `TestARevocationByJTIIsInTheAuditJournal`,
    `TestABanOfAPersonIsInTheAuditJournalAndSaysItIsDurable`,
    `TestARevocationTheStoreRefusedIsRecordedAsNotDurable`,
    `TestALiftIsInTheAuditJournal`,
    `TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot`,
    `TestARemovedAgentIsInTheAuditJournal`,
    `TestARevocationTheJournalRefusedStaysInForceAndAnswers503`,
    `TestALiftIsNotMadeWhileTheJournalIsBroken`,
    `TestALiftWhoseOwnRecordFailedIsInForceAndSaysSo`,
    `TestARemovalTheJournalRefusedIsInForceAndSaysSo`,
    `TestAPendingRemovalIsRecordedWhenTheListTakesIt`,
    `TestARetriedRemovalTheJournalRefusedIsReportedByThePass`,
    `TestARevocationNotRecordedSaysItIsInForceAndARepeatIsHeldOnce`,
    `TestARevocationTheStoreRefusedSaysItIsInForce`,
    `TestALiftWhoseRecordFailedSaysItWasLifted`,
    `TestARemovalTheStoreRefusedIsRecordedAsNotDurable`,
    `TestTwoLiftsAtOnceRecordOneLift`, `TestARefusedLineCutsItsFreeText`,
    `TestALineIsStampedToTheNanosecond`,
    `TestTheHealthRouteSaysTheJournalIsBroken`,
    `TestNothingServedCarriesTheJournal` (`internal/api`, the last a control);
    `TestTheStartupLogSaysOperatorActionsHaveNoDurableRecordWithoutAJournal`,
    `TestAnAuditJournalThatCannotBeOpenedRefusesTheStart`,
    `TestARemovalFoundAtTheStartIsInTheAuditJournal`,
    `TestAPassWhoseRemovalTheJournalRefusedSaysSo`,
    `TestAJournalThatIsAHardLinkToTheStoreRefusesTheStart`,
    `TestAJournalItsGroupCanReachStartsAndSaysSo` (`cmd/vouchryx`);
    `TestEveryOperatorActionIsInTheJournalAfterAKill` (`internal/manifest`,
    the built binary: a revocation by `jti`, a ban and a lift of a person, a
    SIGKILL, a second start that keeps the lines and appends after them),
    `TestAJournalRemovedWhileTheBinaryRunsRefusesTheNextLift` (the journal
    renamed away under the running binary: the ban answers 503 saying it is in
    force, the lift is refused, nothing reaches the moved file),
    `TestAJournalThatIsTheStoreThroughALinkRefusesTheBinary`. Red
    first on the assertions in CI over a scaffold with the new names and none
    of the rules (the PR names the run). Scenarios: `features/audit.feature`)*

## Distribution

Published as a container image, `ghcr.io/taipanbox/vouchryx`, built by
`.github/workflows/release.yml` on a `v*` tag push: static, distroless,
non-root, `linux/amd64` and `linux/arm64` built natively and merged by digest,
signed keyless with cosign, an SBOM and a build-provenance attestation
attached. The first tag was v0.1.0 (2026-09-27).

**Every base image in `Dockerfile` is pinned by digest, never by a tag
alone.** A tag can move under an operator without anyone choosing that; a
digest cannot, and pinning only the published image while its own inputs
float would sign a build without pinning what went into it. *(gate:
`scripts/base-images-pinned-by-digest.sh`; 2 cases in `gates-have-teeth.sh`)*

The version a binary reports (`main.version` in both `cmd/vouchryx` and
`cmd/vouchryx-demo`, `"dev"` unless overridden) is stamped at build time via
`-ldflags`, from the `VERSION` build-arg the release workflow sets to the tag
name; `vouchryx` logs it once at startup, `vouchryx-demo version` prints it.
This is a diagnostic, not a security property, exactly like the rest of
`vouchryx-demo` (see "What this is" and the demo tool's own doc comment).

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with gremlins v0.6.0 and puts the count of killed and surviving mutants on the run page. Measured, not gated: no score is required yet.
