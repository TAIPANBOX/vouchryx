Feature: An agent at another site gets this site's token without the doors trusting that site

  Agents run at more than one site, a lab box and the cloud say, and the
  cloud's doors keep one issuer each. The trust between the sites lives here:
  the other site's vouchryx is marked a peer in VOUCHRYX_WORKLOAD_ISSUERS, its
  agent presents the agent token its own site issued it, minted for this
  service, together with a proof of its key, and this site issues the agent its
  own five-minute token. The peer vouches only for the agents this site's
  registry binds to it.

  # @test:TestAPeerSitesAgentIsIssuedACloudTokenByTheRealBinary
  Scenario: Two real sites, one agent
    Given the built binary running as the forge, which enrols an agent by key
    And the built binary running as the cloud, which marks the forge a peer and binds the agent to it
    When the agent takes a forge token addressed to the cloud and presents it to the cloud with a proof of its key
    Then the cloud issues the agent its own token, which says the forge vouched for it
    And the same forge token presented again is refused
    And a forge token presented with another key is refused, and its holder can still use it

  # @test:TestAPeerSitesAgentTokenGetsItsBoundAgentACloudToken
  Scenario: A peer's agent token becomes this site's agent token
    Given a peer site's agent token minted for this service and bound to the agent's key
    When the agent presents it with a proof signed by that key
    Then this site issues a five-minute token bound to the same key, issued by this site
    And the token and the record both say the agent came through the peer
    And the record names the peer's token, so a trail can join the two issues

  # @test:TestAPeerAssertionPresentedWithAnotherKeyIsRefused
  Scenario: A lifted peer token is useless without its key
    Given a peer site's agent token, lifted by somebody without the agent's key
    When they present it with a proof from their own key
    Then nothing is issued, the operator's log says the key did not match, and the record files it under the agent
    And the agent can still use its token afterwards, because only its key spends it

  # @test:TestAReplayedPeerAssertionIsRefused
  Scenario: A peer token is spent once
    Given a peer site's agent token already exchanged here
    When the same token is presented again with a fresh proof
    Then nothing is issued and the operator's log says it was replayed
    And a fresh token from the same peer is still exchanged

  # @test:TestAPeerAtItsOwnBoundIsRefusedAndSaysSo
  Scenario: A peer that exchanges without limit is refused alone
    Given a peer whose spent tokens fill its own share of this site's memory of them
    When it presents one more token
    Then nothing is issued and the operator's log says that peer is at its bound
    And the caller is told nothing of which check refused it

  # @test:TestANoisyPeerDoesNotRefuseAnotherPeer
  Scenario: Another peer's flood does not stop this one
    Given one peer at its own bound
    When a different peer presents an honest token
    Then this site issues its token

  # @test:TestAFullPeerCacheStillRefusesEveryPeerUnderItsOwnReason
  Scenario: The whole memory full still refuses everybody
    Given this site's memory of spent peer tokens full across several peers
    When any peer presents a token
    Then nothing is issued and the operator's log says the whole memory is full

  # @test:TestARefusedPeerExchangeDoesNotSpendTheToken
  Scenario: A refused exchange leaves the agent its peer token
    Given a peer's agent that asked for an audience this site does not issue for
    When it asks again with the same peer token and an audience on the list
    Then this site issues its token, and only then is the peer token spent

  # @test:TestAPeerTokenIsJudgedAndRememberedAtOneInstant
  Scenario: One request, one instant
    Given a peer token that ends within the request's own handling
    When it is presented twice
    Then it is issued once, because it is judged and remembered at the same instant

  # @test:TestAPeerAgentTokenIsAcceptedAsABoundAssertion
  Scenario: What a peer's token is read for
    Given a peer site's agent token
    When it is verified against a peer line
    Then the answer carries the agent, the key it is bound to, its jti and when it ends

  # @test:TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefused
  Scenario: Only a bound, short-lived agent token passes a peer line
    Given a token from the peer that is not an agent token, names another client or carries an act chain, lives over five minutes, names no key, or carries no jti or one over 256 printable characters
    When it is verified against a peer line
    Then it is refused, while an ordinary workload line would have taken it

  # @test:TestAPeerAssertionThatIsNotABoundShortLivedAgentTokenIsRefusedAtTheDoor
  Scenario: A wrong peer token gets nothing at the token endpoint
    Given a peer token that is not an agent token, lives six minutes, names no key, has no jti, has expired, was minted for another audience, was signed by another key, or comes from an issuer nobody configured
    When it is presented with the agent's proof
    Then the client is refused and nothing is issued

  # @test:TestAPeerTokenNamesOnlyAnAgentBoundToThatPeer
  Scenario: A peer vouches only for the agents bound to it
    Given a registry with an agent enrolled here by key, an agent bound to a cluster, and agents bound to the peer
    When the peer's token names the agent enrolled by key, the cluster's agent, an agent nobody enrolled, or this site's own id for an agent
    Then nothing is issued
    And the peer's own name for a bound agent gets this site's id for it

  # @test:TestABanInTheCloudStopsThePeerExchange
  Scenario: A ban here stops the peer's agent
    Given a peer's agent that has been issued a token here
    When this site bans the agent, by this site's id or by the name the peer gives it
    Then the next exchange issues nothing

  # @test:TestAnOrdinaryWorkloadTokenIsStillUnboundAndReusable
  Scenario: An ordinary workload line keeps its old rules
    Given a cluster's service-account token, which has no key and no jti
    When it is presented twice, and once with another proof key
    Then each presentation is issued a token, as before peers existed

  # @test:TestAnOrdinaryWorkloadIssuerAsksNoneOfThePeerRules
  Scenario: An ordinary workload line asks none of the peer rules
    Given a token with no typ, no key, no jti and a thirty-minute life
    When it is verified against an ordinary line and against a peer line
    Then the ordinary line takes it and the peer line refuses it

  # @test:TestWithNoPeerReplayCacheAPeerAssertionIsRefused
  Scenario: With nowhere to spend a jti, a peer token is refused
    Given a service built without its peer replay cache
    When a peer's agent presents its token
    Then nothing is issued, and an ordinary workload token is unaffected

  # @test:TestAPeerMarkedWorkloadIssuerIsReadAsPeer
  Scenario: The peer marker is read from configuration
    Given a workload issuer line ending in |peer
    When the configuration is read
    Then the issuer is a peer, and the same line without the marker is not

  # @test:TestThePeerMarkerIsRefusedOnATrustedIssuer
  Scenario: The peer marker belongs to workload issuers only
    Given a trusted issuer line ending in |peer
    When the configuration is read
    Then the start is refused, naming the variable

  # @test:TestAWorkloadIssuerFourthFieldOtherThanPeerRefusesToStart
  Scenario: A workload issuer's fourth field is the peer marker or nothing
    Given a workload issuer line whose fourth field is a typo of peer, has a fifth field, or is the unbound marker
    When the configuration is read
    Then the start is refused, naming the variable and the one word it takes

  # @test:TestAPeerIssuerThatIsThisServiceOrMintsForAnotherAudienceRefusesToStart
  Scenario: A peer is another site, minting for this one
    Given a peer line naming this service's own issuer, or an audience other than this service's issuer
    When the configuration is read
    Then the start is refused, and an ordinary line with another audience still starts

  # @test:TestAPeerIssuerThatIsAlsoATrustedIssuerRefusesToStart
  Scenario: A peer is not also a trusted issuer
    Given a peer line and a trusted issuer line for the same issuer
    When the configuration is read
    Then the start is refused, and an ordinary workload line beside the same trusted issuer still starts

  # @test:TestAPeerIssuerSharingItsIssWithAnotherLineRefusesToStart
  Scenario: A peer has one line
    Given a peer line and an ordinary line for the same issuer, in either order
    When the configuration is read
    Then the start is refused, naming the issuer

  # Peer revocations (CLAUDE.md invariants 36 and 37): every peer site's
  # revocations reach this site through that site's signed list, unless the
  # operator decides in the open that they do not.

  # @test:TestTwoRealSitesShareOneRevocation
  Scenario: Two real sites and a carrier share one revocation
    Given the built binary running as the forge, the carrier fetching its signed list, and the cloud reading the file the carrier writes
    When the forge's agent presents a forge token before any list has arrived
    Then the cloud refuses it and the token is not spent
    And once the list has arrived the same token is exchanged
    When the forge revokes its agent
    Then a forge token issued before the revocation is refused at the cloud
    And the cloud revokes what it issued the agent, on its own list
    And a forge token issued after the revocation is exchanged again

  # @test:TestAPeerRevokedTokenIsNotExchangedHere
  Scenario: A token the peer revoked is not exchanged here
    Given the peer's signed list names a token
    When the agent presents that token
    Then nothing is issued, and only the operator's log and the agent's record say the peer revoked it

  # @test:TestAPeerSubjectRevocationRefusesWhatThePeerIssuedUntilThen
  Scenario: A peer's revocation of its agent covers what it issued until then
    Given the peer revoked its agent in the second it issued a token
    When the agent presents that token
    Then nothing is issued

  # @test:TestAPeerTokenIssuedAfterThePeersRevocationIsExchanged
  Scenario: A peer that revoked in order to re-issue does not wait out a lifetime here
    Given the peer revoked its agent and issued it a new token afterwards
    When the agent presents the new token
    Then this site issues its own token

  # @test:TestAPeerRevocationUnderThePeersOwnNameStopsTheAgentHere
  Scenario: The peer's own name for the agent is asked
    Given an agent bound here under another id than the one its peer gives it
    When the peer revokes the agent under its own name
    Then the agent's peer token is refused here

  # @test:TestWithNoPeerListAPeerExchangeIsRefused
  Scenario: With no list from the peer its agents are refused
    Given no signed list from the peer has ever verified here
    When the peer's agent presents a token
    Then nothing is issued and the operator's log says no list was ever read

  # @test:TestAnUnreadPeerIsExchangedWithoutAList
  Scenario: A peer marked unread is exchanged without a list
    Given the operator marked the peer's list unread
    When the peer's agent presents a token
    Then this site issues its own token

  # @test:TestAPeerIssuerWithNoRevocationsLineRefusesToStart
  Scenario: A peer with no revocations line refuses the start
    Given a peer line with no line saying where its signed list is, or that it is unread
    When the service starts
    Then it refuses to start and names both variables

  # @test:TestAStalePeerListRefusesAMissAndStillHonoursAHit
  Scenario: A list older than a minute refuses the peer's agents
    Given the peer's list held here was signed more than a minute ago
    When the peer's agent presents a token the list does not name
    Then nothing is issued and the operator's log says the list is stale
    And a token the list names is still refused as revoked

  # @test:TestARefusalByThePeersListDoesNotSpendTheToken
  Scenario: A refusal by the peer's list leaves the agent its token
    Given the peer's list held here is stale
    When the agent's token is refused and a fresh list arrives
    Then the same token is exchanged

  # @test:TestAPeerListThatCannotBeVouchedForIsNeverInstalled
  Scenario: A list the peer did not sign is never taken
    Given a list signed by another key, naming another issuer, older than the one held, from too far ahead, an agent token, or a list with a trailing newline
    When the file is read
    Then the list held stays in force and the failure is said once

  # @test:TestThisSitesOwnAgentsNeverWaitForAPeerList
  Scenario: This site's own agents never wait for a peer's list
    Given no list from the peer has verified
    When an agent enrolled here, or proved by its cluster, asks for its token
    Then it is issued as before

  # @test:TestAPeerRevocationRevokesTheBoundAgentHereOnce
  Scenario: A peer's revocation of its agent revokes what this site issued it
    Given this site issued the peer's agent a token
    When the peer's list revokes the agent
    Then this site revokes the agent it is bound to, as of the moment it read the list, with an actor and a reason, on its store and its record
    And the same revocation read again revokes nothing more, so a token issued afterwards works

  # @test:TestAMirrorNeverTouchesAnAgentBoundToAnotherIssuer
  Scenario: A peer's list revokes only agents bound to that peer
    Given the peer's list names an agent bound to a cluster, an agent enrolled here by key, and a token
    When the list is read
    Then nothing is revoked here

  # @test:TestAMirrorTheFullListRefusedIsRetriedAsOfItsMoment
  Scenario: A revocation this site's full list refused is tried again as of its moment
    Given this site's revocation list is full when the peer's revocation is read
    When the list has room again
    Then the agent is revoked as of the moment the peer's revocation was first read

  # @test:TestAPeerCannotFillThisSitesListByRevokingItsAgentAgainAndAgain
  Scenario: A peer cannot fill this site's list by revoking its agent again and again
    Given an operator here has revoked an agent bound to a peer
    When the peer names that agent at a hundred moments in one list, then revokes it again every second
    Then this site's list holds one mirror of the agent, the latest, and the operator's revocation beside it

  # @test:TestARepeatedMirrorIsHeldOnceAndReplacesNothingElse
  Scenario: A later mirror takes the place of only the earlier one it covers
    Given the list holds a party's mirror, an operator's revocation of it, a ban and token entries
    When the same peer mirrors the party again at a later moment
    Then only the earlier mirror is replaced, and an earlier moment never replaces a later one

  # @test:TestWhatIsRememberedOfAPeerIsBoundedByOneList
  Scenario: What this site remembers of a peer is one list
    Given a peer whose every list names twenty new subjects
    When fifty lists are read
    Then this site remembers twenty subjects, those of the list it holds

  # @test:TestOneSubjectAtManyMomentsIsHandedOnOnceAtTheLatest
  Scenario: A subject named at many moments is mirrored once
    Given a peer list naming one subject at thirty moments
    When it is read
    Then the subject is handed on once, at its latest moment

  # @test:TestTheSignedListVerifiesWithThisSitesKeysAndCarriesThePublicList
  Scenario: This site's list is served signed, for a peer
    Given revocations on this site's list
    When a peer's carrier fetches the signed list
    Then it verifies with this site's key set and carries the public list and nothing about who revoked or why

  # @test:TestTwoDifferentListsAreNeverSignedForOneSecond
  Scenario: One signed list per second
    Given a list already signed for this second
    When a revocation is added in the same second
    Then the list for this second is unchanged and the revocation is in the next second's list

  # @test:TestASignedListIsNeverAcceptedAsATokenAnywhere
  Scenario: A signed list is never a token and a token is never a list
    Given a signed list and an agent token, both signed by the same key
    When each is presented where the other is expected
    Then each is refused

  # @test:TestTheCarrierWritesTheBodyByteForByteByRename
  Scenario: The carrier writes what the peer served, whole
    Given a peer serving its signed list
    When the carrier fetches it once
    Then the file holds the body byte for byte, replaced by rename, readable by another user

  # @test:TestTheCarrierLeavesTheFileAsItWasOnAFailure
  Scenario: The carrier keeps the file on a failure
    Given a peer answering an error, a redirect, or a body larger than a list may be
    When the carrier fetches
    Then the file is left as it was

  # @test:TestAMirrorCoversATokenIssuedWhileThePassInstalledTheList
  Scenario: A token issued while this site installed the peer's list is covered by the mirror
    Given a pass that read its clock just before a second turned
    When it installs a peer list revoking an agent bound here, after the second has turned
    Then a token this site stamped in the new second is covered by the mirror

  # @test:TestAMirrorWaitsForACompactionInFlight
  Scenario: A mirror waits for a compaction of the store
    Given a compaction holds the store
    When a peer's list carrying a revocation is read
    Then the mirror is written only once the compaction is done

  # @test:TestADelegationIsNotMadeFromATokenAPendingMirrorCovers
  Scenario: A token a pending mirror covers is not exchanged
    Given this site's list was full when the peer's revocation was read, so the mirror waits
    When the agent presents a token it held at that moment
    Then the exchange is refused, and a token given after that moment is exchanged

  # @test:TestAnIdJagForAnAgentWithAPendingMirrorIsRefused
  Scenario: Cross App Access refuses an agent whose mirror is pending
    Given a mirror of the client's agent waits for room on the list
    When the client redeems an assertion minted before the mirror's moment
    Then no access token is issued

  # @test:TestAPendingMirrorOlderThanTheLongestTokenIsGivenUp
  Scenario: A mirror pending past the longest token's life is given up
    Given a mirror that has waited longer than any token it could match can live
    When the next pass runs
    Then it is dropped, not written

  # @test:TestAPeerRevocationOfANameThisSiteUsesForAnotherAgentStopsNobodyHere
  Scenario: The peer's list is asked about the peer's own name for its agent
    Given the peer revokes one of its own agents whose name equals this site's id for another agent
    When the agent bound here to a different peer name presents a fresh token
    Then it is exchanged

  # @test:TestOpeningAFIFOForReadingDoesNotBlock
  Scenario: Opening the peer's file never blocks
    Given the configured path is a FIFO with no writer
    When it is opened to be read
    Then the open returns at once

  # @test:TestAFIFOSwappedUnderTheReaderNeverBlocksIt
  Scenario: A FIFO swapped in under the reader never blocks it
    Given a carrier swapping a FIFO in and out under the file's name as fast as it can
    When the file is read three thousand times
    Then every read returns

  # @test:TestATokensEntryNamingItsSubjectIsNotHandedOnAsTheSubjects
  Scenario: A token's entry that names its subject is not mirrored
    Given a peer list with a token's entry naming its subject and no moment
    When it is read
    Then nothing is handed on for that subject, while an entry with a moment is

  # @test:TestAnExpiredSubjectEntryIsNotHandedOn
  Scenario: An expired peer entry is not mirrored
    Given a peer list whose only subject entry has expired
    When it is read
    Then nothing is handed on

  # @test:TestTwoPeersNamingOneFileRefuseToStart
  Scenario: Two peers cannot share one file
    Given two peers whose revocation lines name the same file
    When the service starts
    Then it refuses and names the file

  # @test:TestThePeerListReloadWithEveryPeerUnreadRefusesToStart
  Scenario: The peer list interval with every peer unread refuses the start
    Given every peer is marked unread and the interval is set
    When the service starts
    Then it refuses, naming the interval

  # @test:TestTheCarrierSweepsOnlyItsOwnTargetsTemporaries
  Scenario: The carrier removes what a stopped carrier left, and only its own
    Given a temporary a stopped carrier left beside its file, and another carrier's temporary
    When the carrier starts
    Then its own temporary is removed and said, and the other is kept

  # @test:TestAPeerMirrorIsInTheAuditJournal
  Scenario: A peer's revocation mirrored here is in the audit journal
    Given an audit journal is configured
    When a peer's list revokes an agent bound here
    Then the journal holds one line naming the peer as the actor, and a journal that refuses it leaves the mirror in force and says so

  # @test:TestASigningThatFailedDoesNotSpendThePeerToken
  Scenario: A peer token presented while no signing key is certified can be presented again
    Given a peer site's bound agent token and no certified signing key here
    When it is presented, a key is certified, and the same token is presented again with a fresh proof
    Then the first is refused and the second is issued a token
