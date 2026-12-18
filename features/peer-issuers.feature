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
