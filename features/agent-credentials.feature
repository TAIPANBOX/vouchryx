Feature: An agent's own credential, and stopping an agent with one action

  `@decided 2026-10-18`: every agent gets its own short-lived credential from
  this service, verified offline at every door; the agent proves who it is to
  this service only, with an enrolment key or, inside a cluster, with the
  service-account token the platform already rotates; and stopping an agent is
  one action that holds until somebody lifts it and survives a restart.

  The credential is a five-minute access token bound to a key the agent
  proved it holds. The doors that verify it read every claim named below, so
  the claims are a contract and not an implementation detail.

  # @test:TestAnEnrolledAgentGetsAShortLivedBoundAccessToken
  Scenario: An enrolled agent gets a short-lived access token bound to its key
    Given an agent enrolled with its own key
    When it asks for its credential with that key and a proof of its signing key
    Then it gets an access token of type at+jwt that lives five minutes, names the
      agent as both subject and client, carries its unit, its org and how it proved
      itself, is bound to the key that signed the proof, and verifies with the key
      set this service publishes
    And the issue is on the record under the agent

  # @test:TestWithNoAgentsConfiguredTheClientCredentialsGrantRefusesEveryCall
  Scenario: With no agent enrolled, the grant is closed
    Given no agent is enrolled
    When anybody asks for an agent credential
    Then every call gets the same refusal

  # @test:TestAWrongEnrolmentKeyGetsNoAgentToken
  Scenario: A wrong or missing enrolment key gets nothing
    Given an enrolled agent
    When a caller presents a wrong key, no key, the stored digest, or names an agent nobody enrolled
    Then nothing is issued and the refusal does not say which of these it was

  # @test:TestNoProofMeansNoAgentToken
  Scenario: No proof of a signing key, no credential
    Given an enrolled agent presenting its right key
    When it sends no proof, a proof made for another route, or a proof used before
    Then nothing is issued, because a credential that is not bound to a key is a password by another name

  # @test:TestAnAgentTokenLivesFiveMinutesWhateverTheConfiguredTTL
  Scenario: An agent credential never lives longer than five minutes
    Given the operator configured a one-hour lifetime for delegations
    When an agent asks for its own credential
    Then it still lives five minutes, and a shorter configured lifetime is honoured

  # @test:TestAnAgentTokenAudienceComesFromTheAllowList
  Scenario: The credential is for one listed audience
    Given the operator listed the gateway and this service as audiences
    When the agent asks for the gateway, asks for nothing, asks for something off the list, a prefix of a listed one, or two at once
    Then it gets the gateway, or this service, or nothing at all, and never a token for two audiences

  # @test:TestAWorkloadTokenGetsTheAgentItIsBoundToItsToken
  Scenario: Inside a cluster the platform's own token proves who the agent is
    Given an agent bound to a service account of a cluster this service trusts for workloads
    When the pod presents its projected service-account token instead of a key
    Then it gets the credential of the agent bound to that account, saying it proved itself by workload

  # @test:TestAWorkloadTokenForAnUnboundServiceAccountGetsNothing
  Scenario: A workload token nobody bound to an agent gets nothing
    Given a cluster this service trusts for workloads
    When a token arrives for an unbound account, for another audience, with a forged signature, or expired
    Then nothing is issued

  # @test:TestAnAgentUsesExactlyItsOwnCredentialKind
  Scenario: An agent proves itself one way, and only its own way
    Given one agent enrolled with a key and one bound to a workload
    When a caller presents both a key and a workload token, a workload token of another type or none, or names one agent while presenting another's token
    Then nothing is issued

  # @test:TestTheEnrolmentKeyNeverReachesTheLogTheRecordOrTheResponse
  Scenario: The enrolment key is never written anywhere
    Given an agent that is issued a credential, refused for a wrong key, banned and refused again
    When the operator reads the log, the record and every answer
    Then the enrolment key appears in none of them

  # @test:TestABannedAgentGetsNoAgentToken
  Scenario: A banned agent gets no new credential
    Given an enrolled agent that an operator banned
    When it asks for its credential with its right key
    Then nothing is issued, and the agent next to it is not touched

  # @test:TestABanRevokesTheTokensTheAgentAlreadyHolds
  Scenario: A ban also ends the credentials the agent already holds
    Given an agent holding a credential it was issued a moment ago
    When an operator bans it
    Then the list every door polls covers that credential

  # @test:TestALiftedBanLetsTheAgentBackButKeepsItsOldTokensRevoked
  Scenario: Lifting a ban lets the agent back without reviving what it held
    Given a banned agent
    When an operator lifts the ban
    Then the agent can get a new credential, and the credentials it held when it was banned stay revoked

  # @test:TestALiftNeedsARevokeKeyAnActorAndAReason
  Scenario: Only an operator with a reason can lift a ban
    Given a banned agent
    When a lift arrives with no key, a wrong key, no actor, no reason, no subject, or for somebody nobody banned
    Then the ban stands

  # @test:TestABanNamesASubjectOnly
  Scenario: A ban names a party, not a token
    Given an operator banning
    When the ban names a token
    Then it is refused, because a token cannot be issued again and only a party can be stopped

  # @test:TestABanTheDiskRefusedStaysInForce
  Scenario: A ban the disk could not keep is still in force now
    Given the revocation store refuses writes
    When an operator bans an agent
    Then the operator is told it is not durable, and the agent is refused anyway

  # @test:TestALiftTheDiskRefusedLeavesTheBanInForce
  Scenario: A lift the disk could not keep does not lift
    Given a banned agent and a revocation store that stopped taking writes
    When an operator lifts the ban
    Then the operator is told it failed, and the ban still stands

  # @test:TestAnAgentIsStoppedAndLetBackAcrossARealRestart
  Scenario: A stop survives a crash, and so does the lift
    Given the real service, with an enrolled agent and no human identity provider at all
    When the agent is banned, the service is killed and restarted, and the ban is then lifted
    Then the agent is refused after the restart and gets a credential again after the lift

  # @test:TestAnExchangeCopiesUnitAndOrgFromTheAgentsOwnToken
  Scenario: A delegation to an agent is billed to the agent's own unit
    Given an agent acting for a person, presenting its own credential from this service as the actor
    When the delegation is exchanged
    Then the delegation carries the agent's unit and org

  # @test:TestAnExchangeDoesNotCopyUnitFromAForeignActorToken
  Scenario: Only this service's own credential can name a unit
    Given an actor token from an identity provider that claims a unit and an org
    When the delegation is exchanged
    Then the delegation carries neither

  # @test:TestAnExchangeWithARevokedActorTokenIssuesNothing
  Scenario: A revoked agent cannot launder its credential through an exchange
    Given an agent whose credential was revoked while it was still unexpired
    When the agent presents that credential as the actor of an exchange
    Then nothing is issued

  # @test:TestAnExchangeNamingABannedPartyIssuesNothing
  Scenario: Nothing is delegated to or from a banned party
    Given a banned agent, and separately a banned person
    When an exchange names either of them, with tokens minted after the ban
    Then nothing is issued

  # @test:TestAnIdJagForABannedAgentIsRefused
  Scenario: A banned agent cannot redeem an identity provider's assertion either
    Given a Cross App Access client whose agent is banned
    When it redeems a fresh assertion
    Then nothing is issued

  # @test:TestTheMetadataAdvertisesClientCredentialsOnlyWhenAgentsAreConfigured
  Scenario: The metadata says the grant exists only when it does, and names nobody
    Given the authorization server metadata
    When agents are enrolled, and when none are
    Then the grant is listed only in the first case, and no agent or cluster is ever named

  # @test:TestEveryAgentGrantRefusalReachesTheOperator
  Scenario: Every refusal of this grant and of a ban reaches the operator and not the caller
    Given each way an agent credential, a ban or a lift is refused
    When it is refused
    Then the operator's log names why, and the caller's answer does not

  # @test:TestAMalformedAgentsLineIsRefused
  Scenario: A registry line this service cannot fully read is refused
    Given a line with the wrong number of fields, a non-agent identity, a bad unit or org, an unknown credential kind, a bad digest, a half workload binding, or a duplicate
    When the registry is read
    Then it is refused

  # @test:TestAMalformedAgentsLineRefusesToStart
  Scenario: A malformed registry stops the start
    Given a registry line that does not parse
    When the service starts
    Then it refuses to start and names the variable

  # @test:TestAnAgentBoundToAnUnconfiguredWorkloadIssuerRefusesToStart
  Scenario: An agent bound to a cluster nobody configured stops the start
    Given an agent bound to a workload issuer that is not configured
    When the service starts
    Then it refuses to start and names the issuer and the variable that fixes it

  # @test:TestAWorkloadIssuerWithAnEmptyAudienceIsRefused
  Scenario: A workload issuer with no audience stops the start
    Given a workload issuer configured with an empty audience
    When the service starts
    Then it refuses to start, because an empty audience accepts a token minted for anybody

  # @test:TestTrustedIssuersAreOptionalOnlyWhenAgentsAreConfigured
  Scenario: A service for agents alone needs no human identity provider
    Given agents are enrolled and no trusted issuer is configured
    When the service starts
    Then it comes up, and without agents the trusted issuers are still required

  # @test:TestAHostileOrWrongWorkloadTokenIsRefused
  Scenario: A workload token is checked as strictly as any other credential
    Given a cluster's key set
    When a token arrives from another issuer, signed by another key, for another or a second audience, expired, from the future, living longer than an hour, with no subject, with no signature algorithm, or with a symmetric one
    Then every one of them is refused

  # @test:TestALiftedBansRevocationOutlivesTheLiftAcrossAReopen
  Scenario: A lifted ban does not come back after a restart, and neither does what it ended
    Given a ban and its lift on disk
    When the service restarts twice
    Then the agent is not banned, and the credentials it held when it was banned are still revoked

  # @test:TestAMalformedBanOrLiftLineRefusesToOpen
  Scenario: A ban or a lift on disk that this service never writes stops the start
    Given a stored ban naming a token, or with no moment, or a lift with no reason or no subject
    When the store is opened
    Then it refuses to open

  # @test:TestAScopedKeyCannotTouchAPartyOutsideItsPrefix
  Scenario: A scoped revoke key reaches only the parties its prefix covers
    Given a revoke key scoped to ban and revoke people under user://acme.example/
    When it is used to ban or revoke an agent, or a person under a look-alike domain
    Then each is refused, and the bare key beside it still bans the agent

  # @test:TestAScopedKeyThatFilledItsShareLeavesTheListToOtherKeys
  Scenario: A scoped revoke key cannot fill the list everybody else revokes on
    Given a revoke key scoped to people that has revoked as many people as its share allows
    When it revokes one more, and then the operator's own key bans an agent
    Then the scoped key is refused while the list has room, and the operator's ban goes through

  # @test:TestAScopedKeysStandingBansAreNotCappedByItsShare
  Scenario: A feed that bans leavers is not refused for good once it has banned a thousand
    Given a revoke key scoped to people that bans as many people within an hour as its share allows
    When the hour passes and it bans the next thousand, three times over
    Then each round is taken, one more within the same hour is refused, and every earlier ban still stands

  # @test:TestOnePrefixCannotTakeEveryScopedBan
  Scenario: One scoped key cannot take every ban the other scoped keys could make
    Given a revoke key scoped to people that has banned as many people as one prefix may, over many hours
    When it bans one more, revokes one more, and another scoped key bans
    Then its ban is refused, its revocation is taken, and the other key's ban is taken

  # @test:TestARepeatedScopedRevocationAtTheShareIsNotRefused
  Scenario: A scoped key at its share may repeat a revocation it already made
    Given a revoke key scoped to people at its share
    When it repeats one of its revocations, by the same actor for the same reason
    Then the repeat is taken and the list does not grow

  # @test:TestScopedKeysTogetherLeaveRoomForTheUnscoped
  Scenario: Many scoped keys together still leave room for the keys that can revoke anybody
    Given scoped keys that together hold the list up to its last reserved thousand
    When another scoped key revokes, and an unscoped key revokes
    Then the scoped key is refused and the unscoped one is taken until the list is full

  # @test:TestAScopedKeyWithoutLiftCannotLift
  Scenario: A scoped revoke key cannot end a ban it was not given the right to end
    Given a person banned with a key that may ban but not lift, and an agent banned with the bare key
    When that key lifts the person, or a key that may lift only people lifts the agent or a person outside its prefix
    Then every one is refused before the ban list is asked, the bans stand, and the lifter frees the person it covers

  # @test:TestAScopedKeyCannotRevokeByJTI
  Scenario: A scoped revoke key never revokes by token
    Given a revoke key scoped to people
    When it revokes by jti, which names no party its prefix could be checked against
    Then it is refused, and the bare key's revocation by jti goes through

  # @test:TestAScopedKeyDoesOnlyTheRightsItNames
  Scenario: A scoped revoke key does only the rights it names
    Given a key that may only ban and a key that may only revoke
    When each is used for the other's right
    Then each is refused, and each succeeds at its own

  # @test:TestAMalformedScopedRevokeKeyRefusesToStart
  Scenario: A revoke key scope the service cannot read exactly stops the start
    Given a scoped entry with the wrong number of fields, no key, an unknown or repeated right, or a prefix that is not scheme://host/
    When the configuration is read
    Then it is refused, naming the entry's position and never its key

  # @test:TestAScopedRevokeKeyHoldsInTheRealBinary
  Scenario: A scoped revoke key read from the environment holds in the built binary
    Given the binary started with a bare key and a key scoped to ban people
    When the scoped key bans an agent, bans a person, and lifts that person
    Then the agent and the lift are refused, the person is banned, the bare key lifts, and a malformed scope stops the start without the key in the message

  # @test:TestAnAgentEnrolledWhileRunningGetsATokenAndTheOthersNeverWait
  Scenario: Enrolling an agent does not interrupt the agents already enrolled
    Given an agent already enrolled asking for its token over and over
    When a new agent is added to the enrolled list while the service runs
    Then the new agent gets its token, and the agent already enrolled is never refused meanwhile

  # @test:TestAnAgentIsEnrolledInTheRealBinaryWithoutARestart
  Scenario: An agent is enrolled in the running binary without a restart
    Given the built binary reading its agents from a file, with the periodic reread off
    When a new agent is added to the file and the process is sent a hang-up
    Then the same process issues the new agent its token, and a broken file read on the next hang-up leaves both agents enrolled

  # @test:TestTheAgentsTickReadsTheAgentsFileAndLeavesTheKeySetsAlone
  Scenario: A removal from the agents file waits for the agents interval and not the key set interval
    Given a running service with an agents file, a key set file and an interval of its own for each
    When the agents interval elapses after both files changed
    Then the agents file is read and the key set file is not

  # @test:TestTheAgentsReloadIntervalIsReadAndAMalformedOneRefusesToStart
  Scenario: The agents interval defaults to five seconds and a malformed one refuses the start
    Given VOUCHRYX_AGENTS_RELOAD_SECONDS unset, 0, a whole number of seconds up to a day, or malformed
    When the service reads its configuration
    Then unset is five seconds, 0 is a hang-up only, and a malformed value refuses the start naming the variable

  # @test:TestAnAgentAddedToTheFileIsEnrolledAfterAReload
  Scenario: An agent added to the agents file is enrolled on the next reread
    Given a service whose agents file enrols one agent
    When a second agent is added to the file and the file is read again
    Then both agents are enrolled, and the next reread of the same file says nothing

  # @test:TestAnAgentRemovedFromTheFileIsNotEnrolledAfterAReload
  Scenario: An agent removed from the agents file is no longer enrolled
    Given a service whose agents file enrols two agents
    When one line is removed and the file is read again
    Then the removed agent is no longer enrolled, because a reread replaces the list instead of adding to it

  # @test:TestAnAgentsFileThatCannotBeUsedLeavesTheEnrolledAgentsInForce
  Scenario: A malformed agents file is refused and the enrolled list stays
    Given a running service with an enrolled agent
    When its agents file becomes malformed, duplicated, writable by others, too large, gone, or binds an agent to an unconfigured cluster
    Then the file is refused, the enrolled agent stays enrolled, the failure is said once, and the fixed file is taken and said once

  # @test:TestAnAgentsFileThatCannotBeUsedRefusesToStart
  Scenario: An agents file the service cannot use stops the start
    Given an agents file that is malformed, missing, writable by its group or others, a directory, too large, or binds an agent to an unconfigured cluster
    When the configuration is read
    Then the start is refused, naming the variable and never an enrolment key

  # @test:TestTheAgentsFileAndTheVariableTogetherRefuseToStart
  Scenario: The agent list comes from one place
    Given both the agents variable and the agents file are set
    When the configuration is read
    Then the start is refused, naming both

  # Invariant 35: an agents file that names no agent stops every agent, and an
  # agent taken out of the file loses the tokens it already holds, through the
  # revocation list the doors poll. Measured on stack-k8s on 2026-12-10: a
  # removed agent's token kept working until it expired, and taking the last
  # agent out of the file was refused while every agent stayed enrolled.

  # @test:TestRemovingTheLastAgentFromTheFileEnrolsNobodyAndNamesIt
  Scenario: Taking the last agent out of the agents file enrols nobody
    Given a running service whose agents file enrols one agent
    When that agent's line is removed and the file is read again
    Then no agent is enrolled, the reread names the agent it removed, and enrolling it again later is an ordinary change

  # @test:TestAnAgentsFileWithNoAgentStartsAndEnrolsNobody
  Scenario: A service restarted on an agents file of no agents comes up and enrols nobody
    Given an agents file that is empty or holds only blank lines
    When the service starts
    Then it starts, enrols no agent, and keeps watching the file, so a restart after a quarantine does not crash-loop

  # @test:TestTheVariableNamingNoAgentStillRefusesToStart
  Scenario: The agents variable naming no agent is still a mistake
    Given the agents variable set to blank lines
    When the configuration is read
    Then the start is refused, because leaving the variable unset is how its grant is closed

  # @test:TestAMalformedLineIsStillRefusedWhereNoLineIsNot
  Scenario: A malformed table is told apart from an empty one by its lines
    Given a table with a half-written or malformed line, alone or beside good lines
    When it is parsed
    Then it is refused, so a broken file never reads as a shorter list or as no list

  # @test:TestAFileThatCannotBeUsedRemovesNobody
  Scenario: A file that cannot be used removes nobody
    Given a running service whose agents file enrols two agents
    When the file becomes malformed and is read again
    Then nobody is named as removed and both agents stay enrolled

  # @test:TestAnAgentRemovedFromTheRegistryHasEveryLiveTokenRevoked
  Scenario: An agent taken out of the list loses the token it already holds
    Given an enrolled agent holding a token that a door reading the public revocation list accepts
    When the agent is taken out of the list
    Then the same token is refused by that door and by the exchange here, the agent gets no new token, other agents are untouched, and the public list says nothing about who revoked or why

  # @test:TestADelegationNamingARemovedAgentInItsChainIsRefusedToo
  Scenario: A delegation naming the removed agent in its chain is refused too
    Given a delegation from a person to an agent
    When the agent is taken out of the list
    Then a door asking the list about every party of the chain refuses the delegation

  # @test:TestARemovalRevocationCarriesAnActorAndAReasonToTheStoreAndTheRecord
  Scenario: The revocation a removal writes says who and why where the operator reads it
    Given a service with a revocation store and an event stream
    When an agent is taken out of the list
    Then the store holds a subject revocation as of that second with an actor and a reason, outliving any token it could match, and the event stream records it as durable

  # @test:TestARemovalTheDiskRefusedStaysInForceAndSaysSo
  Scenario: A removal the disk refused stays in force and says so
    Given a revocation store that refuses every write
    When an agent is taken out of the list
    Then its token is still refused, and the result says the revocation is not durable

  # @test:TestRemovingEveryAgentRevokesEveryAgentsTokens
  Scenario: Taking every agent out revokes what every agent holds
    Given two enrolled agents holding tokens
    When the list becomes one of no agents
    Then both agents' tokens are refused and no agent gets a new one

  # @test:TestAnAgentEnrolledAgainAfterItsRemovalGetsAWorkingToken
  Scenario: Taking an agent out is not a ban
    Given an agent taken out of the list and its tokens revoked
    When it is enrolled again and asks a second later
    Then the new token is not refused

  # @test:TestAPassThatRemovesAnAgentRevokesWhatItHoldsAndSaysSo
  Scenario: The watcher revokes through the server and says so by name
    Given a service whose agents file enrols two agents and no revocation store
    When one agent and then the last one are removed and each pass runs
    Then each removed agent's tokens are revoked, the log names it, and the log says a restart forgets the revocation

  # @test:TestARemovedAgentLosesItsLiveTokenInTheRealBinary
  Scenario: The built binary revokes a removed agent's live token
    Given the built binary with two agents enrolled from its agents file, each holding a token
    When one agent is removed and the process is sent a hang-up, and then the file is emptied and it is sent another
    Then the removed agent's token is refused by a door reading the public list while the other's is not, and after the file names no agent the last agent's token is refused and it gets no new one

  # A removal is never dropped silently and is not lost to a stop (the review of
  # the change above): a full revocation list, a restart, or a removal made
  # while the service was down each used to leave a removed agent's tokens
  # working until they expired.

  # @test:TestARemovalTheFullListRefusedIsRetriedUntilItTakes
  Scenario: A removal the full revocation list refused is retried until it takes
    Given a revocation list filled to its ceiling
    When an agent is removed and the list refuses its revocation
    Then every pass tries the removal again and says it is not revoked yet, and once the list has room the agent's tokens are refused

  # @test:TestAPendingRemovalOfAnAgentEnrolledAgainIsRevokedAsOfTheRemoval
  Scenario: An agent enrolled again before its removal was written still loses what it held
    Given an agent whose removal the full list refused
    When the agent is enrolled again and the list later takes the removal
    Then a token it held at the removal is refused and a token given after it came back is not

  # @test:TestAnAgentRemovedTwiceWhileTheListIsFullIsPendingAsOfTheLaterRemoval
  Scenario: An agent removed twice while the list is full is pending as of the later removal
    Given an agent removed while the list is full, enrolled again, and removed again
    When the enrolled record is written
    Then the removal it holds is dated at the second removal, which covers the first

  # @test:TestAPendingRemovalIsGivenUpOnceEveryTokenItCouldMatchHasExpired
  Scenario: A pending removal is given up once nothing it could match is still valid
    Given a removal the list refused
    When the longest token lifetime has passed since the removal
    Then the removal is given up, said once, and no longer pending

  # @test:TestAPendingRemovalIsKeptInTheRecordAcrossARestart
  Scenario: A pending removal is kept in the enrolled record with its moment
    Given a removal the full list refused
    When the enrolled record is written
    Then the record enrols only the agents enrolled now and holds the removal with the second it was made

  # @test:TestAPendingRemovalInTheRecordIsRevokedAtTheStartAsOfItsMoment
  Scenario: A start revokes a recorded pending removal as of its own moment
    Given an enrolled record holding a pending removal from ten minutes ago, for an agent enrolled again since
    When the service starts
    Then a token held at the removal is refused, a token given after it is not, and the record no longer holds the removal

  # @test:TestARemovalTheStoreRefusedIsRevokedAgainByTheNextStart
  Scenario: A removal the store refused is revoked again by the next start
    Given a removal the list took and the revocation store refused
    When the service starts again with a fresh list
    Then the record still held the removal, the start revokes it again and says the store refused it, and the agent's token is refused

  # @test:TestAnAgentRemovedWhileTheServiceWasDownIsRevokedAtTheStart
  Scenario: An agent removed while the service was down loses its tokens at the start
    Given an enrolled record naming two agents and a configuration that enrols one
    When the service starts
    Then the agent missing from the configuration is revoked and the record names the agent enrolled now

  # @test:TestTheFirstStartRevokesNobodyAndRecordsWhoIsEnrolled
  Scenario: The first start revokes nobody
    Given a revocation store with no enrolled record beside it
    When the service starts
    Then nobody is revoked and the record names every agent enrolled

  # @test:TestAStartWithNoAgentsConfiguredRevokesEveryAgentRecorded
  Scenario: A start with no agents configured revokes every agent recorded
    Given an enrolled record naming two agents and no agents configured
    When the service starts
    Then both agents are revoked

  # @test:TestAnEnrolledFileTheStartCannotReadRefusesIt
  Scenario: An enrolled record the start cannot read refuses the start
    Given an enrolled record that is not the record's form
    When the service starts
    Then the start is refused, naming the record

  # @test:TestTheEnrolledRecordRoundTripsAndLeavesNoTemporaryBehind
  Scenario: The enrolled record is written whole by rename and read back as written
    Given a record of agents and pending removals
    When it is written and read back
    Then it reads back sorted with its moments, an empty record is a list of no agents, nothing temporary is left, and only the owner can read it

  # @test:TestAnEnrolledRecordThatCannotBeReadIsAnError
  Scenario: An enrolled record that cannot be read in full is an error
    Given a record that is not JSON, names no list, has an unknown member, names a non-agent, or holds a pending removal with no moment
    When it is read
    Then reading it fails

  # @test:TestAnEnrolledRecordTheStartCannotReadRefusesIt
  Scenario: The process refuses to start on an enrolled record it cannot read
    Given a revocation store with an unreadable enrolled record beside it
    When the process starts
    Then it refuses to start and says why

  # @test:TestAPassThatRemovesAnAgentWritesTheEnrolledRecord
  Scenario: A reread that removes an agent writes the enrolled record
    Given a running service enrolling two agents from its agents file
    When one line is removed and the file is read again
    Then the enrolled record names the agent still enrolled

  # @test:TestAnAgentRemovedWhileTheBinaryWasDownLosesItsTokenAtTheStart
  Scenario: The built binary revokes an agent removed while it was stopped
    Given the built binary with a revocation store and two agents, each holding a token
    When the binary is stopped, one agent's line is removed, and it is started again
    Then that agent's token is refused by a door reading the public list and the other's is not

  # @test:TestARereadWhoseRetryTheStoreRefusedSaysItIsNotDurable
  Scenario: A reread whose retry the store refused says it is not durable
    Given a removal the full list refused, and a revocation store that now refuses writes
    When the list has room and the agents file is read again
    Then the reread revokes the removal and says the store refused it

  # @test:TestARemovalFoundAtTheStartIsOnTheEventStream
  Scenario: A removal found at the start is on the event stream
    Given the built service's start with an events file and a record naming an agent the configuration no longer enrols
    When the process starts
    Then the events file holds a revocation of that agent filed by the agents configuration

  # @test:TestADelegationIsNotMadeForAnAgentWhoseRemovalIsPending
  Scenario: No delegation is made for an agent whose removal is pending
    Given an agent removed while the revocation list was full, so its removal is pending
    When a delegation naming that agent as the actor is asked for
    Then the exchange refuses it

  # @test:TestAnAgentEnrolledAgainWhileItsRemovalIsPendingIsNotRefused
  Scenario: An agent enrolled again is refused only for what it held at its pending removal
    Given an agent whose earlier removal is pending and which is enrolled again
    When a delegation is asked for with a token it held at the removal, and then with one given after it
    Then the exchange refuses the first and issues the second

  # @test:TestAHandOffOfADelegationNamingAPendingRemovalIsRefused
  Scenario: A delegation naming a pending removal in its chain is not handed on
    Given a delegation whose chain names an agent whose removal is pending
    When it is handed on to another agent
    Then the exchange refuses it

  # @test:TestAnIdJagForAnAgentWhoseRemovalIsPendingIsRefused
  Scenario: Cross App Access refuses an agent whose removal is pending
    Given a Cross App Access client whose agent's removal is pending
    When it redeems an ID-JAG
    Then no access token is issued

  # @test:TestARemovalFromTheVariableNamesTheVariable
  Scenario: A removal names the configuration the agents came from
    Given agents enrolled from VOUCHRYX_AGENTS
    When one of them is removed
    Then the revocation's actor and reason name VOUCHRYX_AGENTS

  # @test:TestAPendingMomentInTheFutureIsTakenAsTheStart
  Scenario: A pending moment later than the start is taken as the start
    Given an enrolled record holding a removal dated an hour after the start
    When the service starts
    Then a token held at the start is refused and one given after it is not

  # @test:TestAnUndurableRemovalThatAgedOutLeavesTheRecord
  Scenario: A removal only the store missed leaves the record once it has aged out
    Given a removal the store refused, kept in the enrolled record
    When every token it could match has expired and the next pass runs
    Then the record no longer holds it

  # @test:TestARecordThatCouldNotBeWrittenIsWrittenByTheNextPass
  Scenario: A record that could not be written is written by the next pass
    Given an enrolled record whose write failed
    When a pass runs that changes nothing
    Then the record is written

  # @test:TestARecordThatCouldNotBeWrittenIsSaid
  Scenario: A failed write of the enrolled record is said
    Given a pass whose write of the enrolled record failed
    When the pass is logged
    Then the log says the record could not be written and why

  # @test:TestTheStartSweepsTemporariesACrashLeft
  Scenario: The start sweeps the temporaries a crashed write left
    Given a temporary beside the enrolled record from a write a crash cut short
    When the service starts
    Then the temporary is gone

  # @test:TestSweepingRemovesOnlyTheRecordsTemporaries
  Scenario: The sweep removes only the record's own temporaries
    Given the record's temporaries beside the store and another file's
    When the sweep runs
    Then only the record's temporaries are removed

  # @test:TestAnEnrolledRecordWithTrailingDataIsAnError
  Scenario: An enrolled record followed by more data is an error
    Given a record followed by a second JSON value
    When it is read
    Then reading it fails, and trailing whitespace alone does not

  # @test:TestWithNoWatchedFileAPendingRemovalIsStillRetried
  Scenario: A pending removal is retried with no watched file
    Given a service fed by VOUCHRYX_AGENTS with a revocation store, no watched file, and a pending removal
    When the list has room and the service is sent SIGHUP
    Then the removal is taken
