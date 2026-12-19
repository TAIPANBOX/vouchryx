Feature: Who ended or gave back an authority, kept after the list forgets

  The revocation list is what the doors poll and the store is what a restart
  reads, and both forget: an entry expires, and a compaction drops it. The
  event stream files only what an agent did, so a revocation by token, a ban
  of a person and every lift never reach it. The audit journal is the record
  that outlives all three: one line per action, written before the action is
  answered, never compacted and never served.

  # @test:TestARevocationByJTIIsInTheAuditJournal
  Scenario: A token revoked by its id is recorded with who did it
    Given an operator holding a revoke key
    When they revoke one token by its id, naming themselves and a reason
    Then the journal holds a line naming the token, the operator, the reason
      and the key's fingerprint, and never the key itself

  # @test:TestABanOfAPersonIsInTheAuditJournalAndSaysItIsDurable
  Scenario: A person banned is recorded, though no agent event can be
    Given a person, who is not an agent and so has no event history here
    When an operator bans them
    Then the journal holds the ban, and says whether the store kept it

  # @test:TestARevocationTheStoreRefusedIsRecordedAsNotDurable
  Scenario: A revocation the disk refused is recorded as not kept
    Given a store that refuses the write
    When a revocation is made
    Then it is in force, and its line says a restart would forget it

  # @test:TestALiftIsInTheAuditJournal
  Scenario: A lift is recorded
    Given a banned agent
    When an operator lifts the ban
    Then the journal holds the lift, with who lifted it, why and with which key

  # @test:TestARefusedActionIsRecordedWithWhyAndAnUnauthenticatedOneIsNot
  Scenario: A refused action is recorded with why, an unauthenticated one is not
    Given a caller with a key that asks for something this service refuses
    When the refusal is answered
    Then the journal holds the request and the reason it was refused
    And a request that held no valid key leaves nothing in the journal

  # @test:TestARemovedAgentIsInTheAuditJournal
  Scenario: An agent removed from the configuration is recorded
    Given an enrolled agent
    When its line is removed from the configuration
    Then the revocation of what it held is in the journal, naming the
      configuration as who acted

  # @test:TestARemovalFoundAtTheStartIsInTheAuditJournal
  Scenario: A removal found when the service starts is recorded
    Given an agent removed while the service was down
    When the service starts and revokes what the agent held
    Then that revocation is in the journal, because the journal opened first

  # @test:TestARevocationTheJournalRefusedStaysInForceAndAnswers503
  Scenario: Ending an authority never waits on its record
    Given a journal that cannot take another line
    When an operator bans an agent
    Then the ban is in force and on the store
    And the operator is told the record was not kept

  # @test:TestALiftIsNotMadeWhileTheJournalIsBroken
  Scenario: An authority is not given back while nothing can record it
    Given a journal that has stopped taking lines
    When an operator lifts a ban
    Then the ban stands, and the operator is told why

  # @test:TestEveryOperatorActionIsInTheJournalAfterAKill
  Scenario: The record survives the process being killed
    Given the real service, a token revoked, a person banned and the ban lifted
    When the process is killed without warning and started again
    Then the journal holds all three lines unchanged and the next one after them

  # @test:TestAJournalCutAtEveryByteKeepsExactlyItsWholeLines
  Scenario: A line cut short by a crash is not kept
    Given a journal whose last write died before it reached the disk
    When the service starts
    Then that half line is cut off and every whole line is kept

  # @test:TestAJournalOthersCanReachIsRefusedAndGroupAccessIsSaid
  Scenario: A journal others can read refuses the start
    Given a journal file others can read or write
    When the service starts
    Then it refuses, because the journal names people and incidents

  # @test:TestAJournalItsGroupCanReachStartsAndSaysSo
  Scenario: A journal on a volume mounted with a group starts and says so
    Given a journal file its group can read and write, and others cannot
    When the service starts
    Then it starts, and its log says the group can reach the journal

  # @test:TestAJournalRemovedWhileTheBinaryRunsRefusesTheNextLift
  Scenario: A journal moved away while the service runs takes no more lines
    Given a running service whose journal is removed or rotated away
    When an operator bans a person and then lifts the ban
    Then the ban is in force and the answer says it was not recorded
    And the lift is refused, and nothing is written where nobody reads it

  # @test:TestAJournalThatIsTheStoreThroughALinkRefusesTheBinary
  Scenario: A journal that is another file of the service under another name refuses the start
    Given a journal path that reaches the store through a linked directory, a relative path or a hard link
    When the service starts
    Then it refuses, and the other file is left as it was

  # @test:TestARevocationNotRecordedSaysItIsInForceAndARepeatIsHeldOnce
  Scenario: A revocation that was not recorded says it is in force, and a repeat changes nothing
    Given a journal that cannot take the next line
    When an operator bans a person, and repeats the ban because the answer was an error
    Then every answer says the ban is in force beside the error
    And the list holds the ban once

  # @test:TestTwoLiftsAtOnceRecordOneLift
  Scenario: Two lifts of one ban at once lift it once
    Given a banned agent
    When two operators lift the ban at the same moment
    Then one lift is made and recorded, and the other is refused as not banned

  # @test:TestARefusedLineCutsItsFreeText
  Scenario: A refused request cannot write a line of any length
    Given a caller with a key that sends a refused request with a very long reason
    When the refusal is recorded
    Then its line keeps the start of the reason and says how long it was

  # @test:TestTheHealthRouteSaysTheJournalIsBroken
  Scenario: A broken journal is said by the health route
    Given a journal that stopped taking writes
    When the health route is asked
    Then it still answers ready and says the journal is not durable

  # @test:TestTheStartupLogSaysOperatorActionsHaveNoDurableRecordWithoutAJournal
  Scenario: Without a journal the service says so
    Given no journal is configured
    When the service starts
    Then its log says operator actions have no durable record
