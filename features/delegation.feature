Feature: A delegation that can be proved, and ended

  agent-passport SPEC section 2 disclaims two things on purpose: the Passport
  NAMES an agent and does not prove possession, and it records who acted on
  whose behalf without saying when. So the estate holds the RECORD of a
  delegation and points at a mechanism that did not exist. This is that
  mechanism. Nothing here replaces `on_behalf_of`; this is what makes it
  provable and what lets it be ended.

  Today the kill switch stops MONEY: tokenfuse returns 402 mid-run, before the
  provider bills. Revoking a delegation is meant to stop AUTHORITY: the right
  to act on somebody's behalf ends wherever the revocation is consulted. This
  file said "at every enforcement point at once" from the day it was written,
  and until 2026-08-26 nothing anywhere consulted the list. Now this service
  asks it before it issues (a revoked token is not exchanged into a fresh one),
  and the enforcement points that poll /v1/revocations, tokenfuse's gateway
  among them, refuse what it names; a door that does not poll the list is not
  covered by it.

  # @test:TestAnExchangeIssuesATokenBoundToTheProofsKeyWithTheChainTheRightWayRound
  Scenario: An agent is given the right to act for a person, briefly
    Given a token from an issuer this service trusts, naming a person
    And a token naming the agent that will act
    And a proof that the caller holds a key
    When they are exchanged
    Then a short-lived token comes back, bound to that key, naming the person
      as its subject and the agent as its immediate actor

  # @test:TestASecondExchangeExtendsTheChainRatherThanReplacingIt
  Scenario: An agent delegates onward
    Given a token that already carries one hop of delegation
    When a second agent exchanges it
    Then the chain grows at the end and keeps the person at its root, rather
      than asserting that the newest agent acts for them directly

  # @test:TestNoProofMeansNoToken
  Scenario: No proof, no token
    Given an exchange with no proof of key possession
    When it is made
    Then nothing is issued, because a token nobody is bound to is a bearer
      token and worth stealing

  # @test:TestATokenFromAnUntrustedIssuerIsRefused
  Scenario: An issuer nobody configured
    Given a well-formed token from an issuer this service was not told about
    When it is exchanged
    Then nothing is issued

  # @test:TestAnExpiredOrEndlessInputTokenIsRefused
  Scenario: An endless credential is not laundered into a disciplined one
    Given an input token that has expired, or that carries no expiry at all
    When it is exchanged
    Then nothing is issued

  # @test:TestARefusalDoesNotSayWhichCheckFailed
  Scenario: A refusal is not an oracle
    Given three requests failing three different checks
    When each is refused
    Then all three answers are identical, and the detail goes to the event
      stream where an operator reads it and an attacker does not

  # @test:TestARequestedScopeMustBeHeldByTheSubject
  Scenario: A caller cannot widen its own scope
    Given a subject token scoped to a narrower set than what is requested
    When the exchange asks for a scope the subject token does not hold
    Then nothing is issued, because RFC 8693 leaves scope to the
      authorization server and this one only ever narrows it

  # @test:TestRevokingASubjectStopsEveryTokenItAlreadyHolds
  Scenario: An agent is compromised and nobody knows how many tokens it holds
    Given a revocation naming that agent
    When any token it already holds is checked
    Then it is revoked, whatever its expiry says

  # @test:TestAReissueAfterARevocationWorks
  Scenario: Revoking is not banning
    Given a subject revoked a moment ago
    When a fresh token is issued for it
    Then that token works, because an operator who revokes in order to
      re-issue must not have to wait out a lifetime

  # @test:TestARevocationWithNoActorOrNoReasonIsRefused
  Scenario: A revocation nobody signed
    Given a revocation carrying no actor or no reason
    When it is submitted
    Then it is refused, because otherwise an outage has to be reconstructed
      from timing

  # @test:TestWithNoRevokeKeysConfiguredEveryRevocationIsRefused
  Scenario: Nobody can revoke until an operator sets a key
    Given a deployment with no revocation key configured
    When anybody submits a revocation, with or without a bearer key of their
      own choosing
    Then it is refused, because the thing that ends an agent's authority must
      fail closed and never open

  # @test:TestARevocationWithTheWrongKeyIsRefused
  Scenario: A revocation with the wrong key is refused
    Given an operator has configured a revocation key
    When a revocation is submitted bearing a different key, or none at all
    Then it is refused the same way either time, so a caller cannot learn
      whether any key exists from how the refusal reads

  # @test:TestARevocationWithAConfiguredKeyIsRecorded
  Scenario: A revocation with a configured key is recorded, and names the key
    Given an operator has configured a revocation key
    When a revocation is submitted bearing that key
    Then it is recorded, and it names which key acted by a fingerprint rather
      than by the key itself

  # @test:TestAnExpiredEntryStopsBeingHandedToEveryEnforcementPoint
  Scenario: The list does not grow for ever
    Given an entry whose last matching token has expired
    When enforcement points poll
    Then it is no longer served

  # @test:TestTheRevocationListHasACeiling
  Scenario: The revocation list does not grow without bound
    Given a revocation list already at its ceiling
    When one more revocation is submitted
    Then it is refused, because a caller that could revoke in a loop would
      otherwise have an unbounded way to grow this process's memory

  # @test:TestThePublishedSetCarriesNoPrivateKey
  Scenario: The published key set is public
    When the JWKS is served
    Then it carries no private member, because one there is the signing key,
      in public, for ever

  # @test:TestEveryEventThisServiceWritesNamesAnAgent
  Scenario: An event this estate can read
    Given a human delegating to an agent, which is what this service is for
    When the exchange is recorded
    Then the record names the AGENT that received the authority, because
      SPEC 6.1 allows no other kind of subject, and the human is in
      on_behalf_of where the whole chain already is

  # @test:TestARefusalAfterTheSubjectIsKnownReachesTheRecord
  Scenario: A refusal an operator can read
    Given an exchange that fails after its subject token has verified
    When the caller is told only "invalid_grant"
    Then the record carries the refusal, its reason and the subject this
      service established, because the caller is told nothing on purpose and
      the operator has to be told somewhere

  # @test:TestAnIncompleteConfigRefusesToStartAndSaysWhatIsMissing
  Scenario: A half-configured token service does not start
    Given a configuration missing any one required value
    When the process starts
    Then it refuses and names the variable, because a service trusting
      nothing looks healthy and a service trusting a default issues everything

  # @test:TestAnOversizedBodyIsRefused
  Scenario: A body larger than this service will read is refused
    Given a request to exchange a token, or to revoke one, carrying a body
      past the size this service will read
    When it is submitted
    Then it is refused before the rest of it is read, whether or not the
      caller is one who could otherwise act here


  # ---------------------------------------------------------------------
  # Moved to TAIPANBOX/agent-stack-go, v0.8.0, package `delegation`.
  #
  # Eight scenarios described behaviour this service DEPENDS on and no longer
  # OWNS: how a JWS is verified, how the algorithm allowlist is keyed, how a
  # DPoP proof is checked, and which way an `act` chain nests. That code now
  # lives in the shared module, because it is verified by five other services
  # too and two implementations of "is this signature valid" that disagree is a
  # hole nobody sees.
  #
  # They are NOT reproduced here as bound scenarios. A binding this
  # repository's gate cannot check is a binding that reads as checked and is
  # not, which is worse than not having it. They are named instead, so somebody
  # reading this file knows where the behaviour is described and tested:
  #
  #   the outermost actor is the immediate one, not the root
  #   the estate chain carries the subject and the RFC's act does not
  #   a proof must be signed by the key it presents
  #   a proof is accepted once and not twice
  #   a client leaking its private key is refused, not helped
  #   a token is verified with the key it names and no other
  #   the algorithm comes from the key, never from the header, for EC and RSA
  #
  # What stays below is this service's own behaviour: the exchange, the
  # revocation list, and refusing to start half-configured.
  # ---------------------------------------------------------------------

  # @test:TestEveryRefusalReachesTheOperator
  Scenario: A refusal the operator can actually see
    Given a request this service will not honour, of any of the fifteen kinds
    When it is refused
    Then the reason is in the operator's log, and the reason is not in the
      answer the caller gets, because which check failed is an oracle for
      whoever was refused and a diagnosis for whoever runs the service

  # @test:TestTheServerAcceptsWhatThisPackageMints
  Scenario: An operator can walk this loop without writing a JOSE client first
    Given the reference client this repository ships
    When it mints the two input tokens and a proof, and exchanges them
    Then the running service accepts them and issues a token bound to the key
      the proof carried

  # @test:TestAProofBoundToAnotherDestinationIsRefused
  Scenario: A proof taken off one request cannot be spent on another
    Given a proof minted for a different destination
    When it is presented to the exchange
    Then the exchange is refused, because the binding to one request is not
      decoration

  # @test:TestAWrittenKeySetCarriesNoPrivateMemberAndNamesItsKey
  Scenario: The key set the client writes is publishable and loadable
    Given the client generates a key pair for a demo issuer
    When it writes the private key and the public set
    Then the set carries no private member and names its key, and the private
      file is readable only by its owner

  # @test:TestEveryBinaryThisRepositoryBuildsIsDeclaredAndTheReverse
  Scenario: A binary this repository builds cannot go undeclared
    Given the declaration in components.json
    When it is compared with every main package the module builds
    Then the two sets are equal in both directions, because a component nobody
      declared is one no deployment can be checked against

  # @test:TestTheServiceRefusesWithoutEachRequiredVariableAndAnswersItsHealthPath
  Scenario: The declaration is proved by starting the service, not by reading it
    Given the smallest environment the declaration says will work
    When the service is started once per required variable with that one removed
    Then it exits with the declared code every time, a variable declared
      optional does not do the same, and with everything set it answers its
      declared health path to a caller holding no credential

  # The hand-off, `@decided 2026-09-17`: a token this service issued comes back
  # as the subject of a new exchange so the delegation grows a hop. Self-trust
  # is the operator's explicit configuration, never a default.

  # @test:TestAHolderHandsItsAuthorityOnAndTheResultIsBoundToTheDelegate
  Scenario: A holder hands its authority on and the result is bound to the delegate
    Given a bound token an agent holds and a delegate credential bound to the delegate's key
    When the holder exchanges them proving its own key
    Then the result names the delegate newest, keeps the root, and is bound to the delegate's key
    And the delegate can hand off again the same way

  # @test:TestAStolenBoundTokenIsNotReboundToTheThiefsKey
  Scenario: A stolen bound token is not rebound to the thief's key
    Given a bound token presented with a proof from another key
    When it is exchanged, with or without a bound credential for the claimed actor
    Then nothing is issued and the log says the presenter did not hold the key

  # @test:TestARevokedTokenIsNotLaunderedByExchange
  Scenario: A revoked token is not laundered by exchange
    Given a token revoked by id, or by its subject
    When its holder exchanges it with a bound delegate credential
    Then nothing is issued and the log names the revocation

  # @test:TestATokenDatedAheadOfThisClockIsStillCoveredByARevocation
  Scenario: A token minted before a revocation by an identity provider whose clock runs ahead is refused
    Given a token for a person, or an agent, minted a second before they are revoked here
    And the identity provider's clock runs thirty seconds ahead, so the token is dated after the revocation
    When it is exchanged at once, a second later, half a minute later, or after more than a minute
    Then nothing is issued each time and the log names the revocation

  # @test:TestAForeignTokenIssuedWithinTheSkewAfterARevocationIsRefused
  Scenario: A token from another issuer minted within a minute after a revocation waits out that minute
    Given a person, or an agent, revoked here
    When a token for them from an identity provider, minted sixty seconds after the revocation, is exchanged
    Then nothing is issued and the log names the revocation
    And a token minted sixty-one seconds after it is exchanged

  # @test:TestAnOwnTokenIssuedAfterARevocationIsExchangedAtOnce
  Scenario: This service's own credential issued after a revocation works at once
    Given an agent revoked here
    When it is given its own credential by this service a second later and presents it as the actor
    Then a delegation is issued

  # @test:TestAPendingRemovalIsAskedAboutWithTheClampedIat
  Scenario: A token dated ahead is refused while its agent's removal is pending
    Given an agent whose removal the full list has not yet taken
    And a token for it minted before the removal by an identity provider thirty seconds ahead
    When it is exchanged well after the removal
    Then nothing is issued and the log says the removal is pending

  # @test:TestAnInputIsJudgedAtTheExchangesOneReadingOfTheClock
  Scenario: An exchange judges its tokens at the one moment it read the clock
    Given a subject token that expires one second after the exchange begins
    When the clock moves on while the exchange runs
    Then a delegation is issued

  # @test:TestAnInputTokenFromTheFutureIsRefused
  Scenario: A token dated further ahead than the allowed clock skew, or not dated at all, is refused
    Given a subject token, or an actor token, whose issue time is more than sixty seconds ahead of this service, or is a string, negative or absurdly large
    When it is exchanged
    Then nothing is issued, the caller is told only invalid_grant, and the log says it is not yet valid

  # @test:TestAnInputNotYetValidIsRefused
  Scenario: A token not yet valid is refused
    Given a subject token, or an actor token, whose not-before time is more than sixty seconds ahead, or is null, a string, negative or absurdly large
    When it is exchanged
    Then nothing is issued and the log says it is not yet valid

  # @test:TestAnInputDatedUpToTheSkewAheadIsStillExchanged
  Scenario: A token within the allowed clock skew is still exchanged
    Given tokens dated exactly sixty seconds ahead of this service
    When they are exchanged and nothing revokes them
    Then a delegation is issued

  # @test:TestAnIdJagDatedAheadOfThisClockIsStillCoveredByARevocation
  Scenario: A Cross App Access assertion minted before a revocation and dated ahead is refused
    Given an assertion for a person, or the client's agent, minted a second before they are revoked here and dated thirty seconds ahead
    When it is redeemed at once, a second later, half a minute later, or after more than a minute
    Then no access token is issued each time and the log names the revocation

  # @test:TestAForeignIdJagIssuedWithinTheSkewAfterARevocationIsRefused
  Scenario: A Cross App Access assertion minted within a minute after a revocation waits out that minute
    Given a person revoked here
    When an assertion for them minted sixty seconds later is redeemed
    Then no access token is issued
    And one minted sixty-one seconds later is redeemed

  # @test:TestAnIdJagNotYetValidIsRefused
  Scenario: A Cross App Access assertion not yet valid, or not dated, is refused
    Given an assertion whose not-before time is more than sixty seconds ahead, or whose issue or not-before time is a string, negative or absurdly large
    When it is redeemed
    Then no access token is issued and the log says which

  # @test:TestAWorkloadTokenNotYetValidIsRefused
  Scenario: A workload token not yet valid, or not dated, is refused
    Given a workload token whose not-before time is more than sixty seconds ahead, or whose issue or not-before time is unreadable or absurdly large
    When an agent presents it for its own credential
    Then it authenticates nobody

  # @test:TestOnlyADateInRangeIsRead
  Scenario: A date is read only when it is one
    Given a date claim that is a number of seconds from 1970 to the end of year 9999
    Then it is read, and anything else, however large, is not a date

  # @test:TestRevokingAnAgentInsideTheChainStopsTheHandOffButNotAReissue
  Scenario: Revoking an agent inside the chain stops the hand-off but not a reissue
    Given a token whose chain is a person, an agent and a second agent
    And a revocation naming the first agent
    When the second agent hands the token on
    Then it is refused
    And a fresh delegation naming the first agent, issued after the revocation, is still issued

  # @test:TestADelegatorCannotMintATokenNamingADelegateButBoundToItsOwnKey
  Scenario: A delegator cannot mint a token naming a delegate but bound to its own key
    Given a bound token and an unbound delegate credential
    When the holder exchanges them
    Then nothing is issued

  # @test:TestABoundActorCredentialIsExchangedOnlyByItsHolder
  Scenario: A bound actor credential is exchanged only by its holder
    Given an unbound person token and an agent credential bound to a key
    When it is exchanged with that key, and again with another
    Then the first is issued bound to that key and the second is refused

  # @test:TestAnExchangeWithoutAScopeRequestInheritsTheSubjectsScope
  Scenario: An exchange without a scope request inherits the subject's scope
    Given a subject token scoped read
    When it is exchanged without asking for a scope
    Then the result carries read, and asking for write is still refused

  # @test:TestADelegationTokenIsNotAnActorCredential
  Scenario: A delegation token is not an actor credential
    Given an actor credential that itself carries a chain
    When it is exchanged
    Then nothing is issued

  # @test:TestHandOffsSweepEveryDepthToTheCap
  Scenario: Hand-offs sweep every depth to the cap
    Given tokens carrying every chain length from one actor to the cap
    When each is handed on
    Then every one below the cap is issued bound to the delegate's key with the chain intact
    And the one at the cap is refused

  # ---------------------------------------------------------------------
  # The 2026-09-17 review's LOW findings, @decided 2026-09-17: closed as measured.
  # ---------------------------------------------------------------------

  # @test:TestATTLThatOverflowsTimeDurationIsRefusedByTheCapBeforeWrapping
  Scenario: A TTL past the cap is refused however it overflows
    Given VOUCHRYX_TTL_SECONDS set past the point where multiplying it into a
      duration wraps negative
    When the process starts
    Then it refuses and names the cap, because a wrapped negative TTL is not
      a shorter one

  # @test:TestATrustedKeyWithNoKtyIsRefused
  Scenario: A trusted key with no type is refused at startup
    Given a trusted JWKS entry carrying a kid but no kty
    When the process starts
    Then it refuses and names the kid, because a key with no type verifies
      nothing

  # @test:TestASigningKeyNotOnP256IsRefused
  Scenario: A signing key on the wrong curve is refused at startup
    Given a signing key generated on P-384 or P-521, in either PEM form
    When the process starts
    Then it refuses and names the curve, because this service issues ES256,
      which is P-256

  # @test:TestAnIssuerThatIsNotAnAbsoluteURLIsRefused
  Scenario: An issuer that is not an absolute URL is refused
    Given VOUCHRYX_ISSUER set to a bare word, a scheme with no host, a URL
      carrying a query, or a scheme this service does not serve
    When the process starts
    Then it refuses and names the variable, because the issuer is now also
      the base every DPoP htu is checked against

  # @test:TestAnHonestProofBehindATLSTerminatorIsAccepted
  Scenario: An honest proof behind a TLS terminator is accepted
    Given a proof minted for the configured issuer's own URL
    And a request that reaches this service as plain http on an internal
      host, the shape a terminator or reverse proxy produces
    When the exchange is made
    Then it is accepted, because the htu it checks is the configured issuer,
      not the request's own socket

  # @test:TestAProofMintedForTheSocketURLRatherThanTheIssuerIsRefused
  Scenario: A proof minted for the socket URL rather than the issuer is refused
    Given a proof minted for the request's own socket URL, not the configured
      issuer
    When the exchange is made
    Then it is refused, because the binding is to the issuer and a proof for
      the wrong destination is not decoration

  # @test:TestATrailingSlashOnTheIssuerStillYieldsTheSameExpectedHtu
  Scenario: A trailing slash on the issuer still yields the same expected htu
    Given VOUCHRYX_ISSUER configured with a trailing slash
    And a proof minted for the issuer without one
    When the exchange is made
    Then it is accepted, because the trailing slash is trimmed before the
      request path is appended

  # @test:TestAWidenedScopeGetsADifferentOAuthCodeThanEveryOtherRefusal
  Scenario: A widened scope gets a different OAuth code from every other refusal
    Given a widened scope and, separately, a credential refusal of another kind
    When each is refused
    Then the widened scope gets invalid_scope and the other refusal gets
      invalid_grant, because RFC 8693 leaves scope to the authorization
      server and the two codes name different problems

  # @test:TestARevocationTTLOverflowIsRefusedRatherThanSilentlyIneffective
  Scenario: A revocation whose expires_in_seconds would overflow is refused
    Given a revocation carrying an expires_in_seconds so large that
      multiplying it into a duration wraps negative
    When it is submitted
    Then it is refused, because a revocation the response calls successful
      must not be one that expires before anyone can poll for it

  # @test:TestARevocationSurvivesARealRestart
  Scenario: A revocation outlives the process that recorded it
    Given an operator has configured a revocation store and a revocation key
    And an agent's delegation has been revoked
    When the service is killed and started again
    Then the revocation is still on the list enforcement points poll,
      because a restart that un-revoked a live token would reopen the incident

  # @test:TestARevocationTheDiskRefusedAnswers503AndStaysInForce
  Scenario: A revocation the disk refused is in force and is not called a success
    Given the revocation store cannot be written
    When a well-formed, authorised revocation is submitted
    Then the list enforces it at once
    And the caller is answered 503, because only a durable revocation may be called a success

  # @test:TestAMalformedLineThatIsNotTheLastRefusesToOpen
  Scenario: A damaged store refuses to start rather than forget a revocation
    Given a revocation store with an unreadable record before its last line
    When the service starts
    Then it refuses to start, because a store it cannot read completely may hide a revocation

  # @test:TestATornLastLineIsDiscardedAndReported
  Scenario: A half-written last record is discarded and said so
    Given the process died while writing its last revocation, before answering the caller
    When the service starts
    Then that record is discarded and the log says so, because no caller was told it was durable

  # @test:TestAnExpiredEntryIsDroppedAndTheFileCompacted
  Scenario: The store forgets what can no longer match a token
    Given a store holding revocations whose last matching token has expired
    When the service starts
    Then those entries are dropped from the list and from the file

  # @test:TestABadRevocationsPathRefusesToStart
  Scenario: A revocation store the service cannot write refuses the start
    Given the store path points where no file can be made
    When the service starts
    Then it refuses to start, because a service that cannot keep a revocation must not look healthy

  # @decided 2026-10-04: the revocation list stays public, because the
  # enforcement points that poll it carry no key for it, and its answer stops
  # saying who revoked a token or why. Those stay in the operator's record.

  # @test:TestThePublicRevocationListCarriesNeitherActorNorReason
  Scenario: The public revocation list names what is revoked and not who revoked it or why
    Given an operator has revoked a token and an agent, each with an actor and a reason
    When anybody fetches the revocation list, with no credential
    Then the answer holds both revocations
    And no entry carries an actor or a reason, and neither text appears anywhere in the bytes

  # @test:TestThePublicRevocationListKeepsEveryFieldAVerifierReads
  Scenario: An enforcement point still reads everything it needs from the public list
    Given an enforcement point that reads jti, subject, issued_before and expires from each entry, and as_of from the list
    When it polls the list, empty and with revocations in it
    Then every one of those fields is present, with the same name and type as before
    And an empty list is still an empty array, because a body with no array is refused by the consumers
    And the answer holds nothing else, so a field added later has to be argued for

  # @test:TestAHostileReasonNeverAppearsInThePublicList
  Scenario: A hostile reason cannot reach the people polling the list
    Given a revocation whose reason is very long, full of unicode, quotes built to close a string, markup or control bytes
    When anybody fetches the revocation list
    Then none of that text is in the bytes, in raw or escaped form
    And the list holds exactly one entry, because a reason cannot mint another

  # @test:TestTheOperatorsRecordStillSaysWhoRevokedAndWhy
  Scenario: The operator's own record still says who revoked and why
    Given a service with a revocation store and an event stream
    When a revocation is made with an actor and a reason
    Then the store line and the delegation_revoked event both carry them
    And the in-memory list still holds the whole entry, because narrowing the public answer must not narrow the audit trail

  # @test:TestWithNoAllowListOnlyTheIssuerIsIssuable
  Scenario: Without an allow-list, a token is issued for this service and for nothing else
    Given the operator has configured no list of audiences
    When an exchange asks for this service's own issuer, or for any other audience
    Then the token for the issuer comes back, and every other audience is refused with no token

  # @test:TestAnAudienceOffTheAllowListIsRefusedWithInvalidTarget
  Scenario: An audience nobody listed gets no token, and the refusal is on the record
    Given the operator has listed this service and one resource
    When an exchange asks for an audience outside that list
    Then nothing is issued, the answer is invalid_target, and the record names the audience asked for and the agent that asked

  # @test:TestAnAllowedAudienceIsIssuedAsRequested
  Scenario: A listed audience is issued as asked
    Given the operator has listed a resource
    When an exchange asks for that resource
    Then the token comes back issued for it, and the issuer's own token still comes back when no audience is asked for

  # @test:TestTheAllowListMatchesExactlyAndNotByPrefix
  Scenario: Only the exact listed audience passes, not a longer or a shorter one
    Given the operator has listed one resource
    When an exchange asks for that resource with a suffix, a prefix of it, or with no audience at all
    Then every one of those is refused, because the list is the whole set and nothing matches by starting the same way

  # @test:TestAnEmptyTrustedAudienceMatchesNothing
  Scenario: An issuer with no audience matches no token
    Given a trusted issuer whose configured audience is empty
    When a token from that issuer is checked against it, whatever audience the token names
    Then no token matches, so none is accepted

  # @test:TestAnEmptyAudienceInTrustedIssuersRefusesTheBinaryNamingTheIssuer
  Scenario: A trusted issuer with no audience stops the start, and the error names it
    Given a trusted issuer whose audience field is empty
    When the service starts
    Then it refuses to start, and the message names that issuer so the operator knows which line to fix

  # @test:TestAMalformedAllowListRefusesToStart
  Scenario: A malformed allow-list stops the start
    Given an allow-list entry that is not an absolute URL, or a list that names nothing
    When the service starts
    Then it refuses to start and names the variable

  # @test:TestTheAllowListIsParsedWithTheResourceGrammar
  Scenario: The allow-list reads the same way the resource list does
    Given a comma-separated list of absolute URLs with spaces around some entries
    When the service starts
    Then every entry is taken, trimmed, and nothing else is read from it

  # @test:TestAnUnboundSubjectTokenFromAnUnmarkedIssuerIsRefused
  Scenario: A token from an identity provider that binds nothing to a key is refused unless that provider is marked
    Given a token from a trusted identity provider that carries no key
    And that provider has not been marked as one that issues unbound tokens
    When a caller presents it with a valid proof of its own key
    Then nothing is issued, the answer is the same refusal as every other, and the reason goes to the record

  # @test:TestAnUnboundSubjectTokenFromAMarkedIssuerIsExchangedAndTheRecordSaysSo
  Scenario: A marked identity provider's unbound token is exchanged, and the record says the subject was unbound
    Given a trusted identity provider marked as issuing unbound tokens
    When a caller presents one of its tokens with a valid proof
    Then the issued token is bound to the key the agent's credential names and the caller proved, and the issued record says the subject carried no key

  # @test:TestTheMarkIsPerIssuerNotPerService
  Scenario: Marking one identity provider does not mark another
    Given two trusted identity providers, only one of them marked
    When the unmarked one's unbound token is presented
    Then it is refused, whatever the marked one is allowed to do

  # @test:TestATokenCannotMarkItselfUnbound
  Scenario: A token cannot claim to be unbound
    Given a token from an unmarked issuer that says in its own claims that it is unbound
    When it is presented
    Then it is refused, because the marker is operator configuration and no token may assert it

  # @test:TestAnUnboundHandOffRefusalIsRecordedUnderItsHolder
  Scenario: An unbound hand-off refusal is filed under the agent that holds the chain
    Given an unbound token from an unmarked issuer that names the agent it was handed to
    When a caller presents it as a hand-off
    Then it is refused, and the refusal is filed under that agent

  # @test:TestABoundSubjectTokenNeedsNoMarker
  Scenario: A token bound to the presenter's own key needs no marker
    Given a token from an unmarked issuer that is bound to the caller's own key
    When the caller presents it with a proof of that key and a bound agent credential
    Then it is exchanged as before

  # @test:TestACapturedUnboundAgentCredentialIsNotExchangedOnAFirstHop
  Scenario: A captured agent credential that carries no key is not exchanged on a first hop
    Given a person token from an identity provider marked as issuing unbound tokens
    And an agent credential from that provider that carries no key
    When somebody presents the two with a valid proof of a key of their own
    Then nothing is issued, the answer names no check, and the refusal reaches the operator's log and the agent's record

  # @test:TestTheUnboundMarkerNeverAdmitsAnUnboundActorCredential
  Scenario: The unbound marker concerns the subject token and never admits an actor credential with no key
    Given an identity provider marked as issuing unbound tokens, and one that is not
    When an agent credential with no key from either of them is presented as the actor of a first hop
    Then both are refused, whatever the subject token is

  # @test:TestEveryIssuedDelegationIsBoundToTheKeyItsAgentCredentialNames
  Scenario: Every delegation issued is bound to the key the agent's own credential names
    Given every combination of a subject token with or without a key and an agent credential with or without a key
    When each is presented by the holder of the keys it names
    Then a delegation is issued exactly when the agent credential names a key, and it is bound to that key

  # @test:TestAnExchangeIsStampedWithTheInstantItAskedTheRevocationList
  Scenario: An exchange is stamped with the instant it asked the revocation list
    Given a clock that moves on by a second each time it is read
    When a delegation is exchanged
    Then the token's issued-at is the instant the exchange asked the revocation list, not a later reading

  # @test:TestASecondProcessOnTheSameStoreRefusesToStart
  Scenario: A second service on the same revocation store refuses to start
    Given a running service that keeps its revocations in a store
    When a second service is started on the same store
    Then the second one refuses to start, names the store, and the first keeps answering

  # @test:TestTheLockIsReleasedByAKill
  Scenario: A service that was killed leaves no lock behind
    Given a running service that keeps its revocations in a store
    When it is killed without warning and a new one is started on the store
    Then the new one starts

  # @test:TestTheStoreIsCompactedWhileRunningAndKeepsEveryLiveEntry
  Scenario: The revocation store is compacted while the service runs
    Given a store holding live revocations and expired ones
    When it is compacted while the service runs
    Then it holds exactly the live revocations, and a restart restores every one of them

  # @test:TestACompactionBetweenALiftsWriteAndItsEffectDoesNotBringTheBanBack
  Scenario: A compaction never brings a lifted ban back
    Given a banned agent whose ban is being lifted
    When the store is compacted while the lift is being written
    Then the compaction waits for the lift, and after a restart the agent is not banned

  # @test:TestARevocationDuringACompactionIsNotLostByIt
  Scenario: A revocation made during a compaction is not lost by it
    Given a compaction of the store in progress
    When a revocation and an agent's removal are made at the same moment
    Then both wait for the compaction, are answered as durable, and are restored by a restart

  # @test:TestAStoreThatRefusedAWriteRecoversAtTheNextCompaction
  Scenario: A store that refused a write takes writes again after the next compaction
    Given a store that refused a write, so every later revocation is answered as not durable
    When the next compaction succeeds
    Then the store takes writes again, and the revocation it had refused is on disk

  # @test:TestACompactionThatFailsLeavesTheOldFileAndSaysSo
  Scenario: A compaction that fails leaves the store whole
    Given a compaction that fails at any one of its steps
    When the store is reopened
    Then it holds every revocation it held before, and the failure was reported

  # @test:TestACompactionCutShortAtEveryByteLeavesTheOldFile
  Scenario: A crash during a compaction leaves the old store and nothing beside it
    Given a crash while a compaction was writing, at any byte
    When the service starts again
    Then it reads the store as it was before the compaction and removes what the crash left

  # @test:TestASnapshotKeepsABanWhoseEntryAReaderPrunedFirst
  Scenario: A compaction keeps a ban that still stands, whatever the clock says
    Given a banned agent whose ban's revocation entry a reader already dropped as expired
    When the store is compacted
    Then the ban is in the new file, and after a restart the agent is still banned

  # @test:TestAClosedStoreIsNeverCompactedEvenWhenBroken
  Scenario: A store that was closed is never compacted
    Given a store that refused a write and was then closed, and another service now owns the file
    When the closed store is asked to compact
    Then it refuses, and the other service's file is unchanged

  # @test:TestALargeLiveSetIsNotDueAgainRightAfterItsCompaction
  Scenario: A large live set does not make every pass rewrite the store
    Given a store just compacted to more live revocations than the byte threshold
    When the watcher asks whether a compaction is due
    Then it is not due until the file has grown to twice that size

  # @test:TestASecondStartOnAHeldStoreRefusesBeforeItAsksKeyryx
  Scenario: A second service on a held store asks Keyryx for nothing
    Given a running service that keeps its revocations in a store, signing with keys Keyryx certifies
    When a second service is started on the same store
    Then it refuses to start before it asks Keyryx for a working key

  # @test:TestAPassSaysWhenTheStoresLockIsNoLongerInPlace
  Scenario: A lock file removed while the service runs is reported
    Given a running service whose store's lock file was removed
    When the watcher makes its next pass
    Then the log warns that one service per store is no longer enforced
