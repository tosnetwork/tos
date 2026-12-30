add_executable(test-consensus test-consensus.cpp)
add_executable(test-health-actions test-health-actions.cpp)
add_executable(test-health-ledger test-health-ledger.cpp)
target_include_directories(test-health-ledger PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(test-health-ledger PRIVATE Threads::Threads)
add_test(NAME c04-health-ledger COMMAND test-health-ledger)
set_tests_properties(c04-health-ledger PROPERTIES TIMEOUT 30)
# Off-actor ledger cleanup: one key's holders released on separate threads at once.
add_test(NAME c04-health-ledger-concurrent COMMAND test-health-ledger concurrent)
set_tests_properties(c04-health-ledger-concurrent PROPERTIES TIMEOUT 300)
target_link_libraries(test-health-actions PRIVATE validator tos_validator tos_block adnl overlay dht tl_api
    tl-utils tos_crypto tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 tdactor tdutils)
foreach(mode success intent-failure no-signer sign-failure signed-failure apply-false duplicate replay-signed replay-intent close-error
             skip finalize journal-suppressed finality-suppressed post-terminal lease replay-intent-sign-failure replay-intent-signed-failure)
  add_test(NAME c04-health-action-${mode} COMMAND test-health-actions ${mode})
  set_tests_properties(c04-health-action-${mode} PROPERTIES TIMEOUT 30)
endforeach()
# Production consumers cleaned up after stop: the Pool's stopped duplicate requests, and the
# block producer's sleeping frame, whose cleanup must precede its session's close.
foreach(mode pool-stopped-duplicate producer-stop-ordering)
  add_test(NAME c04-health-action-${mode} COMMAND test-health-actions ${mode})
  set_tests_properties(c04-health-action-${mode} PROPERTIES TIMEOUT 120)
endforeach()
if(USE_QUIC)
  add_executable(test-twostep-wiring ../../test-td-main.cpp test-twostep-wiring.cpp
      ../../plumtree/transport.cpp ../../plumtree/scheduler.cpp ../../plumtree/util.cpp)
  target_include_directories(test-twostep-wiring PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/crypto)
  target_link_libraries(test-twostep-wiring PRIVATE validator validator-common validator-db full-node quic tos_validator tos_block tos_crypto
      tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 adnl adnltest overlay dht tl_api tdactor tdutils)
  add_test(NAME test-twostep-wiring COMMAND test-twostep-wiring)
endif()
target_link_libraries(test-consensus PRIVATE
    adnl
    adnltest
    dht
    overlay
    tdactor
    tdutils
    tl_api
    tos_validator
    validator
)

# The own-decision log: conflict rules, file formats and limits, bindings, and the serialized,
# failure-safe reservation path, on real files.
add_executable(test-signing-ledger test-signing-ledger.cpp)
target_include_directories(test-signing-ledger PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(test-signing-ledger PRIVATE validator tdactor tdutils)
target_compile_definitions(test-signing-ledger PRIVATE TOS_FORMAL_VECTORS_DIR="${CMAKE_SOURCE_DIR}/formal/vectors")
add_test(NAME signing-ledger COMMAND test-signing-ledger)
set_tests_properties(signing-ledger PROPERTIES TIMEOUT 120)

# The own-decision log at its ceiling: memory per record, the restart check's scaling, a
# full-size restart and every retained session at once.
add_executable(test-decision-log-scale test-decision-log-scale.cpp)
target_include_directories(test-decision-log-scale PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(test-decision-log-scale PRIVATE validator tdactor tdutils)
if (JEMALLOC_FOUND)
    # Match heap accounting to the allocator linked by this executable. Use the exact
    # header path so its installation prefix cannot shadow other dependency headers.
    target_link_libraries(test-decision-log-scale PRIVATE ${JEMALLOC_LIBRARIES})
    target_compile_definitions(test-decision-log-scale PRIVATE TOS_DECISION_LOG_USE_JEMALLOC=1
        TOS_DECISION_LOG_JEMALLOC_HEADER="${JEMALLOC_INCLUDE_DIR}/jemalloc/jemalloc.h")
endif()
foreach(mode memory reconcile-scaling full-restart retained)
    add_test(NAME decision-log-scale-${mode} COMMAND test-decision-log-scale ${mode})
    set_tests_properties(decision-log-scale-${mode} PROPERTIES TIMEOUT 300)
endforeach()
# A measurement, run by hand: the decision log's write latency against the journal write
# it replaces, with several sessions at once. Not a test.
add_executable(bench-decision-log EXCLUDE_FROM_ALL bench-decision-log.cpp)
target_include_directories(bench-decision-log PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(bench-decision-log PRIVATE validator tos_validator tos_block adnl overlay dht tl_api tl-utils
    tos_crypto tos_pq_consensus_signer tos_pq_consensus tos_mldsa44 tdactor tdutils tddb)

# A restarted validator signs no decision that conflicts with one it may already have signed,
# whatever happened to its session journal; the production actors over an admission from a
# real signing ledger.
add_executable(test-decision-log-restart test-decision-log-restart.cpp)
target_link_libraries(test-decision-log-restart PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode journal-loss journal-loss-without-log intact-restart log-rollback window-journal-rollback
             window-log-rollback window-log-rollback-without-journal-record log-rollback-leader
             stop-during-window-reservation production-default)
    add_test(NAME decision-log-restart-${mode} COMMAND test-decision-log-restart ${mode})
    set_tests_properties(decision-log-restart-${mode} PROPERTIES TIMEOUT 60)
endforeach()

# A drill tool, not a test: prints a session journal's vote records with the SHA-256 of each
# signature, so a drill can tell replayed signatures from new ones by their bytes.
add_executable(dump-consensus-journal dump-consensus-journal.cpp)
target_link_libraries(dump-consensus-journal PRIVATE validator tl_api tl-utils tddb tdutils)

# The live sign->verify round through PeerValidator::check_signature.
add_executable(test-consensus-verify test-consensus-verify.cpp)
set_target_properties(test-consensus-verify PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-consensus-verify PRIVATE
    validator
    tos_validator
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
add_test(NAME consensus-verify COMMAND test-consensus-verify)

# The structural and cryptographic guards on the live Simplex entrypoints, under
# post-quantum keys. It links the production sources through `validator`; nothing here
# re-implements quorum arithmetic or signature checking.
add_executable(test-certificate-conformance test-certificate-conformance.cpp)
set_target_properties(test-certificate-conformance PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)
target_link_libraries(test-certificate-conformance PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
add_test(NAME certificate-conformance COMMAND test-certificate-conformance)

# The same binary emits one transcript per signing domain. This rebuilds each preimage from
# the TL constructor schemas in Python and requires an exact match, so the C++ serializer
# cannot agree with itself about a change to what a validator signs.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME simplex-preimages
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/check-simplex-preimages.py
                     $<TARGET_FILE:test-certificate-conformance>)
endif()

# One validator node running the production Pool, CandidateResolver, StateResolver and Db,
# fed real quorum certificates in a controlled order: NotarCert(P) held in its database write
# while SkipCert(P.slot) and NotarCert(C) are installed and a leader window opens on C.
add_executable(test-merkle-prospective-notar test-merkle-prospective-notar.cpp)
target_link_libraries(test-merkle-prospective-notar PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)

# The red controls of that test: the same driver linked against a test-only mutant of the
# state resolver, generated from the production source with hooks that let the driver pick
# the wrong base. The production resolver is not changed; the mutant object takes the place
# of the library's state-resolver object in this executable only.
if(Python3_Interpreter_FOUND)
    set(STATE_RESOLVER_SOURCE ${CMAKE_SOURCE_DIR}/validator/consensus/simplex/state-resolver.cpp)
    set(STATE_RESOLVER_MUTANT ${CMAKE_CURRENT_BINARY_DIR}/state-resolver-mutant.cpp)
    add_custom_command(
        OUTPUT ${STATE_RESOLVER_MUTANT}
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/make-state-resolver-mutant.py
                ${STATE_RESOLVER_SOURCE} ${STATE_RESOLVER_MUTANT}
        DEPENDS ${STATE_RESOLVER_SOURCE} ${CMAKE_CURRENT_SOURCE_DIR}/make-state-resolver-mutant.py
        COMMENT "Generating the test-only state-resolver mutant")
    add_executable(test-merkle-prospective-notar-mutant test-merkle-prospective-notar.cpp ${STATE_RESOLVER_MUTANT})
    target_compile_definitions(test-merkle-prospective-notar-mutant PRIVATE TOS_STATE_RESOLVER_MUTANT=1)
    target_include_directories(test-merkle-prospective-notar-mutant PRIVATE
        ${CMAKE_SOURCE_DIR}/validator/consensus/simplex)
    target_link_libraries(test-merkle-prospective-notar-mutant PRIVATE
        validator
        tos_validator
        tos_block
        adnl
        overlay
        dht
        tl_api
        tl-utils
        tos_crypto
        tos_pq_consensus_signer
        tos_pq_consensus
        tos_mldsa44
        tdactor
        tdutils
    )
endif()

# A controlled transient ResolveState failure inside the production Consensus actor.
add_executable(test-notarize-after-transient-resolve test-notarize-after-transient-resolve.cpp)
# The two libraries need each other, and a linker that reads each archive once misses a part.
target_link_libraries(test-notarize-after-transient-resolve PRIVATE
    -Wl,--start-group
    validator
    tos_validator
    -Wl,--end-group
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode control genesis-notready genesis-timeout ancestor-notready permanent cancelled skip-before-recovery
             conflict-during-retry conflicting-cert-during-retry exhausted-notready refused-peers)
    add_test(NAME c05-notarize-${mode} COMMAND test-notarize-after-transient-resolve ${mode})
endforeach()
set_tests_properties(c05-notarize-refused-peers PROPERTIES LABELS "network-safety")

# A skip timeout that expires while finality is behind, inside the production Consensus and
# Pool actors: the backlog is toggled on the bus and every vote is observed by identity at
# its committed intent, its committed signed record and its verified broadcast.
add_executable(test-skip-after-finality-backlog test-skip-after-finality-backlog.cpp)
target_link_libraries(test-skip-after-finality-backlog PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode stall-recovers short-hold final-redrive superseded-deferral notar-rearm repeated-toggle
             shutdown-pending many-windows-behind race-refused-then-clear race-clear-before-refusal race-final-after-clear
             race-new-window race-notar-rearm bootstrap-suppressed shutdown-suppressed)
    add_test(NAME a142-backlog-${mode} COMMAND test-skip-after-finality-backlog ${mode})
    # The resolver's running count of unfinalized entries is checked against a full walk on
    # every change; these single-node modes produce few resolver transitions, so here it is a
    # general regression rather than coverage of the count.
    set_tests_properties(a142-backlog-${mode} PROPERTIES TIMEOUT 60
                         ENVIRONMENT "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1")
endforeach()

# A leader signs a candidate only once its leader window is durably recorded: the production
# Consensus, Pool, BlockProducer and Db actors over a backend that holds or loses the poolState
# write, across a crash and restart.
add_executable(test-candidate-window-durability test-candidate-window-durability.cpp)
target_link_libraries(test-candidate-window-durability PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode crash-restart release shutdown-waiting shutdown-waiting-control)
    add_test(NAME candidate-window-durability-${mode} COMMAND test-candidate-window-durability ${mode})
    set_tests_properties(candidate-window-durability-${mode} PROPERTIES TIMEOUT 60)
endforeach()

# Every transition of the running count of unfinalized finalization entries, deterministically
# and without an actor.
add_executable(test-counted-finalizations test-counted-finalizations.cpp)
target_include_directories(test-counted-finalizations PRIVATE ${CMAKE_SOURCE_DIR}/validator)
target_link_libraries(test-counted-finalizations PRIVATE tdutils)
add_test(NAME a142-counted-finalizations COMMAND test-counted-finalizations)

# The same count inside the production state resolver: a durable finalized marker read that
# returns while another attempt holds the entry in flight, and the ordered backlog events.
add_executable(test-unfinalized-count-resolver test-unfinalized-count-resolver.cpp)
target_link_libraries(test-unfinalized-count-resolver PRIVATE
    validator
    tos_validator
    smc-envelope
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
add_test(NAME a142-unfinalized-count-db-hit-overwrite COMMAND test-unfinalized-count-resolver db-hit-overwrite)
set_tests_properties(a142-unfinalized-count-db-hit-overwrite PROPERTIES TIMEOUT 60
                     ENVIRONMENT "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1")
# The ordered backlog events of this scenario, identical on the build before the running count
# (five runs each side): the count changed what is counted unfinalized, not the backlog.
add_test(NAME a142-unfinalized-count-backlog-sequence COMMAND test-unfinalized-count-resolver backlog-sequence)
set_tests_properties(a142-unfinalized-count-backlog-sequence PROPERTIES TIMEOUT 60
    ENVIRONMENT "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1;TOS_SIMPLEX_INJECT_TRANSIENT_FINALIZATION_FAILURES=4;TOS_SIMPLEX_PENDING_FINALIZATIONS_MAX=1"
    PASS_REGULAR_EXPRESSION "A142_BACKLOG_SEQUENCE \\(true,2\\)\\(false,1\\) pending_peak=3 pending_now=0\nA142_OK backlog-sequence")
# A finalized-marker read that fails on another thread: the finalization settles on the resolver.
add_test(NAME a142-unfinalized-count-marker-read-fails COMMAND test-unfinalized-count-resolver marker-read-fails)
set_tests_properties(a142-unfinalized-count-marker-read-fails PROPERTIES TIMEOUT 60
                     ENVIRONMENT "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1")

# A candidate that arrives after its slot is finalized, inside and outside the window in
# which the candidate resolver still retains the slot; and the resolver's lifetime pin for a
# resolve task that outlives the request it serves.
add_executable(test-late-candidate-window test-late-candidate-window.cpp)
target_link_libraries(test-late-candidate-window PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
tos_test(test-late-candidate-window)
set_tests_properties(test-late-candidate-window PROPERTIES TIMEOUT 300)

# The candidate resolver's node-wide budget for cached finalized payloads: the production
# resolver, one or two sessions in one process, over a database whose reads and writes the
# test holds, fails or corrupts.
add_executable(test-candidate-payload-budget test-candidate-payload-budget.cpp)
target_link_libraries(test-candidate-payload-budget PRIVATE
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode bound rehydrate pinned-resolve pinned-reply pinned-rehydrate reenforce oversized persist-cancelled persist-failed
             external-ref revoke-missing revoke-corrupt revoke-mismatch stale-read refill-missing refill-corrupt shared-budget concurrent
             session-exit session-overlap stop-cold-reads stop-slot-waiter stop-coalesced stop-bytes-guard
             stop-notar-write external-slice cold-same-id cold-many oversized-keeps-cache
             unreachable-room-keeps-cache)
    add_test(NAME candidate-payload-budget-${mode} COMMAND test-candidate-payload-budget ${mode})
    set_tests_properties(candidate-payload-budget-${mode} PROPERTIES TIMEOUT 120)
endforeach()

# The production state resolver replays a finalized chain whose payloads the node-wide budget
# dropped: they come back from the database, never from the network, and the state matches the
# default-budget run.
add_executable(test-candidate-cache-state-replay test-candidate-cache-state-replay.cpp)
target_link_libraries(test-candidate-cache-state-replay PRIVATE
    validator
    tos_validator
    smc-envelope
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
foreach(mode low-budget default-budget)
    add_test(NAME candidate-cache-state-replay-${mode} COMMAND test-candidate-cache-state-replay ${mode})
    set_tests_properties(candidate-cache-state-replay-${mode} PROPERTIES TIMEOUT 120)
endforeach()

# A group that stops while a finalization is in flight and callers wait on it must release
# the resolver, its waiters and the bus.
add_executable(test-state-resolver-teardown test-state-resolver-teardown.cpp)
target_link_libraries(test-state-resolver-teardown PRIVATE
    validator
    tos_validator
    smc-envelope
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
add_test(NAME c10-state-resolver-teardown COMMAND test-state-resolver-teardown)
# The group stops while a state resolution is suspended inside a held candidate read.
add_test(NAME c10-state-resolver-teardown-cold-read COMMAND test-state-resolver-teardown cold-read)
# An outer bound, so a harness deadlock fails instead of hanging the job.
set_tests_properties(c10-state-resolver-teardown c10-state-resolver-teardown-cold-read PROPERTIES TIMEOUT 120)

# When the state resolver may go ahead of a block's storage, and when it has to wait for it.
set(AHEAD_OF_STORAGE_LIBRARIES
    validator
    tos_validator
    tos_block
    adnl
    overlay
    dht
    tl_api
    tl-utils
    tos_crypto
    tos_pq_consensus_signer
    tos_pq_consensus
    tos_mldsa44
    tdactor
    tdutils
)
add_executable(test-state-ahead-of-storage test-state-ahead-of-storage.cpp)
target_link_libraries(test-state-ahead-of-storage PRIVATE ${AHEAD_OF_STORAGE_LIBRARIES})
foreach(mode steady empty-run cold empty-cold first-block evicted catch-up mc-certified
             mc-uncertified backlog backlog-refused newer-start)
    add_test(NAME state-ahead-of-storage-${mode} COMMAND test-state-ahead-of-storage ${mode})
    set_tests_properties(state-ahead-of-storage-${mode} PROPERTIES TIMEOUT 120)
endforeach()
# Red controls: the same test against resolvers whose wait was changed.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    foreach(mutant no-wait no-wait-start-base always-wait resolved-only late-backlog)
        set(AHEAD_MUTANT_SOURCE ${CMAKE_CURRENT_BINARY_DIR}/ahead-of-storage-${mutant}/state-resolver.cpp)
        add_custom_command(
            OUTPUT ${AHEAD_MUTANT_SOURCE}
            COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/make-ahead-of-storage-mutant.py ${mutant}
                    ${CMAKE_SOURCE_DIR}/validator/consensus/simplex/state-resolver.cpp ${AHEAD_MUTANT_SOURCE}
            DEPENDS ${CMAKE_SOURCE_DIR}/validator/consensus/simplex/state-resolver.cpp
                    ${CMAKE_CURRENT_SOURCE_DIR}/make-ahead-of-storage-mutant.py
            COMMENT "Generating the test-only ${mutant} state resolver")
        add_executable(test-state-ahead-of-storage-${mutant} test-state-ahead-of-storage.cpp ${AHEAD_MUTANT_SOURCE})
        target_include_directories(test-state-ahead-of-storage-${mutant} PRIVATE
            ${CMAKE_SOURCE_DIR}/validator/consensus/simplex)
        target_link_libraries(test-state-ahead-of-storage-${mutant} PRIVATE ${AHEAD_OF_STORAGE_LIBRARIES})
        set(AHEAD_MUTANT_MODE newer-start)
        if(mutant STREQUAL "always-wait")
            set(AHEAD_MUTANT_MODE steady)
        elseif(mutant STREQUAL "resolved-only")
            set(AHEAD_MUTANT_MODE catch-up)
        elseif(mutant STREQUAL "late-backlog")
            set(AHEAD_MUTANT_MODE backlog)
        endif()
        add_test(NAME state-ahead-of-storage-${mutant}-red
                 COMMAND test-state-ahead-of-storage-${mutant} ${AHEAD_MUTANT_MODE})
        set_tests_properties(state-ahead-of-storage-${mutant}-red PROPERTIES TIMEOUT 120)
    endforeach()
    # Not waiting is caught, although the exact replay base still gives the correct state.
    set_tests_properties(state-ahead-of-storage-no-wait-red PROPERTIES PASS_REGULAR_EXPRESSION
        "did not wait for the storage; the state it resolved is correct")
    # With the start state as the base as well, an old update meets a newer state.
    set_tests_properties(state-ahead-of-storage-no-wait-start-base-red PROPERTIES PASS_REGULAR_EXPRESSION
        "base state root hash")
    # Waiting for storage that a resolved predecessor makes unnecessary.
    set_tests_properties(state-ahead-of-storage-always-wait-red PROPERTIES PASS_REGULAR_EXPRESSION
        "waited for the storage")
    # One wait that makes every later block wait for its own storage too.
    set_tests_properties(state-ahead-of-storage-resolved-only-red PROPERTIES PASS_REGULAR_EXPRESSION
        "a later block waited for its own storage behind the first one")
    # A backlog counted only when a finalization settles, which none does on a stuck disk.
    set_tests_properties(state-ahead-of-storage-late-backlog-red PROPERTIES PASS_REGULAR_EXPRESSION
        "the backlog went over the limit unreported while the storage was stuck")
endif()

add_executable(test-validator-manager-resource-policy test-validator-manager-resource-policy.cpp)
target_link_libraries(test-validator-manager-resource-policy PRIVATE
    adnl
    adnltest
    dht
    overlay
    tdactor
    tdutils
    tl_api
    tos_validator
    validator
)

add_executable(test-liteserver-admission test-liteserver-admission.cpp)
target_link_libraries(test-liteserver-admission PRIVATE
    td-test-main
    tdutils
    tl_api
)
tos_test(test-liteserver-admission)

add_test(
    NAME test-consensus-simplex2-loss
    COMMAND test-consensus --duration 4 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --net-loss 0.15 --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-restart
    COMMAND test-consensus --duration 5 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --gremlin-period 0.5:0.8
            --gremlin-downtime 0.1:0.2 --gremlin-times 4 --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-partition
    COMMAND test-consensus --duration 5 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --net-gremlin-period 0.5:0.8
            --net-gremlin-downtime 0.1:0.2 --net-gremlin-times 4 --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-malicious-observer
    COMMAND test-consensus --duration 5 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --malicious-observer-attack
            --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-relay-loop
    COMMAND test-consensus --duration 5 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --relay-loop-test
            --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-adaptive-byzantine
    COMMAND test-consensus --duration 7 --n-nodes 7 --target-rate-ms 100
            --net-ping 0.005:0.02 --adaptive-byzantine-n 2
            --adaptive-byzantine-period 0.35 --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-manager-ingress-adversarial
    COMMAND test-consensus --duration 7 --n-nodes 7 --target-rate-ms 100
            --net-ping 0.005:0.02 --malicious-observer-attack
            --relay-loop-test --adaptive-byzantine-n 2
            --adaptive-byzantine-period 0.35 --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-candidate-relay-eviction
    COMMAND test-consensus --candidate-relay-eviction-test
)
add_test(
    NAME test-consensus-simplex2-state-resolver-cache-unit
    COMMAND test-consensus --state-resolver-cache-unit-test
)
add_test(
    NAME test-consensus-simplex2-state-resolver-inflight-admission-unit
    COMMAND test-consensus --state-resolver-inflight-admission-unit-test
)
add_test(
    NAME test-consensus-simplex2-merkle-exact-parent-height-control
    COMMAND test-consensus --merkle-exact-parent-height-control-test
)
add_test(
    NAME test-consensus-simplex2-candidate-resolver-retention-unit
    COMMAND test-consensus --candidate-resolver-retention-unit-test
)
add_test(
    NAME test-consensus-simplex2-candidate-resolver-interleaving-unit
    COMMAND test-consensus --candidate-resolver-interleaving-unit-test
)
add_test(
    NAME test-consensus-simplex2-db-finalized-slot-dedup-unit
    COMMAND test-consensus --simplex-db-finalized-slot-dedup-unit-test
)
add_test(
    NAME test-consensus-validator-manager-resource-policy-unit
    COMMAND test-consensus --validator-manager-resource-policy-unit-test
)
add_test(
    NAME test-validator-manager-resource-policy-actor
    COMMAND test-validator-manager-resource-policy
)
add_test(
    NAME test-consensus-simplex2-pq-state-resolver-catch-up
    COMMAND test-consensus --duration 8 --n-nodes 5 --target-rate-ms 50
            --net-ping 0.002:0.01 --catch-up-downtime 2.5
            --min-finalized-blocks 40 --pq-finality-e2e-test
            --require-unfinalized-transitions insert,to-finalized,evict
)
# The finalized cache is held to 8 entries, so finalized entries are evicted: the resolver's
# running count of unfinalized entries is cross-checked across evictions here.
set_tests_properties(
    test-consensus-simplex2-pq-state-resolver-catch-up
    PROPERTIES ENVIRONMENT
        "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1;TOS_SIMPLEX_STATE_CACHE_MAX_ENTRIES=8;TOS_SIMPLEX_FINALIZED_CACHE_MAX_ENTRIES=8;TOS_SIMPLEX_CANDIDATE_RETENTION_SLOTS=8"
)
# The post-quantum round end to end. It observes a verified FinalCert becoming the #13
# carrier and at least three consecutive accepted blocks, independently verifies every
# accepted proof under its trusted context, and compares one proof's carried signatures
# byte-for-byte with its signer journal, the FinalCert, a database round trip and a
# BlockProof load.
add_test(
    NAME test-consensus-simplex2-pq-finality-e2e-single
    COMMAND test-consensus --duration 40 --n-nodes 1 --target-rate-ms 100
            --net-ping 0:0 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-finality-e2e-multi
    COMMAND test-consensus --duration 40 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
)
# The block producer hands each collation the external messages taken earlier in the same leader
# window and starts every window empty. The floor makes the run span several windows.
add_test(
    NAME test-consensus-simplex2-pq-ext-window
    COMMAND test-consensus --duration 40 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test --min-finalized-blocks 15 --ext-window-test
)
# The structural scales the end-to-end gate asks for, at the two this harness can carry. Measured on one
# developer machine: 21 nodes in 0.4s, 100 in 2.5s. The measurements and the boundary above
# them are recorded in the plan document; the launch measurement set runs on real hosts.
add_test(
    NAME test-consensus-simplex2-pq-finality-e2e-21
    COMMAND test-consensus --duration 120 --n-nodes 21 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-finality-e2e-100
    COMMAND test-consensus --duration 300 --n-nodes 100 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
)
# The same gate with the finalization concurrency limit set to one, which is what lets the
# retry probe build the pressure it needs: a finalization refused before its attempt begins,
# and one that fails inside it. Both have to come back rather than disappear -- a certificate
# dropped with nothing left to ask for it again becomes a stuck chain once blocks are accepted.
add_test(
    NAME test-consensus-simplex2-pq-finality-retry
    COMMAND test-consensus --duration 40 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test --finalization-retry-probe
)
set_tests_properties(
    test-consensus-simplex2-pq-finality-retry
    PROPERTIES ENVIRONMENT "TOS_SIMPLEX_FINALIZED_INFLIGHT_MAX=1"
)
# The property the retry exists for, which a count of retries does not show: a transient
# condition that outlasts the first several attempts still ends with the certificate every
# node agreed on being finalized, and nothing re-announces it -- the event that carried it
# was consumed by the first attempt.
#
# Twelve injected failures, against the four the first version of this code gave up at. An
# implementation that gives up loses the certificate here and never finalizes it at
# all, which is what the gate reports. The condition is injected because a build that stops
# after one slot has no natural pressure that can be turned on and then off.
add_test(
    NAME test-consensus-simplex2-pq-finality-transient-recovery
    COMMAND test-consensus --duration 40 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
)
set_tests_properties(
    test-consensus-simplex2-pq-finality-transient-recovery
    PROPERTIES ENVIRONMENT "TOS_SIMPLEX_INJECT_TRANSIENT_FINALIZATION_FAILURES=12"
)
# Keeping every certificate and retrying it for as long as the group lives is what stops one
# being lost. It is also how a failure that does not clear turns into unbounded work: the
# pool advances the round the moment a quorum finalizes a slot, so every later slot adds
# another certificate to hold and another retry, while the one at the front never completes.
#
# Nothing is dropped to bound that. Production stops instead. With the hold set to one and
# failures injected past it, the group has to report the backlog, produce no candidate while
# it is over, and then -- once the injected failures run out -- report that it cleared and
# accept at least one block. This scenario deliberately throttles finalization, so it does
# not inherit the general gate's three-consecutive-block requirement; its lower progress
# count is valid only together with the explicit over-limit, no-production, and recovery
# assertions above.
add_test(
    NAME test-consensus-simplex2-pq-finality-backpressure
    COMMAND test-consensus --duration 80 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
            --finalization-backpressure-test
            --require-unfinalized-transitions insert,between,to-finalized,legacy-sample
)
set_tests_properties(
    test-consensus-simplex2-pq-finality-backpressure
    PROPERTIES ENVIRONMENT
        "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1;TOS_SIMPLEX_INJECT_TRANSIENT_FINALIZATION_FAILURES=12;TOS_SIMPLEX_PENDING_FINALIZATIONS_MAX=1"
)
# The same backpressure, held for longer than a skip timeout. A count of injected failures is
# used up by retries in well under a timeout, so the hold here is time-based. The gate
# requires proof that more than a third of the nodes were over the limit when their skip
# deadline expired, and new finalized slots after the last of them cleared: a timeout that
# expires while finality is behind must still be honoured once it catches up.
add_test(
    NAME test-consensus-simplex2-pq-finality-backlog-stall
    COMMAND test-consensus --duration 80 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test
            --finalization-backpressure-test --finalization-hold-stall-test
            --require-unfinalized-transitions insert,between,to-finalized,legacy-sample
)
set_tests_properties(
    test-consensus-simplex2-pq-finality-backlog-stall
    PROPERTIES ENVIRONMENT
        "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1;TOS_SIMPLEX_INJECT_FINALIZATION_HOLD_MS=10000;TOS_SIMPLEX_PENDING_FINALIZATIONS_MAX=1"
)
# The other half of the same policy: a failure retrying cannot mend. Nothing before the
# normal test traffic does not produce one, so it is injected -- and without that, the branch
# that handles it would be a guard no input can reach, which is the same as not having
# written it. The certificate is kept, because it is still evidence a quorum agreed; it is
# not retried, because that is what the classification says is pointless here; and one of
# them stops the group on its own, whatever the backlog limit says, because a chain that
# cannot pass this slot gains nothing from producing the next.
add_test(
    NAME test-consensus-simplex2-pq-finality-permanent
    COMMAND test-consensus --duration 40 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --permanent-finalization-test
            --require-unfinalized-transitions insert,between
)
set_tests_properties(
    test-consensus-simplex2-pq-finality-permanent
    PROPERTIES ENVIRONMENT
        "TOS_SIMPLEX_TEST_CROSSCHECK_UNFINALIZED=1;TOS_SIMPLEX_INJECT_PERMANENT_FINALIZATION_FAILURE=1"
)
# The same gate, with the adversarial scenarios turned on. Their attack machinery was never
# the part that needed the carrier -- only their `--min-finalized-blocks` assertion was -- so running
# them against the post-quantum gate restores the end-to-end half of the checklist: that
# traffic from outside the validator set does not become authority, that certificate gossip
# deduplicates, that an adaptive Byzantine membership does not stop the round, and that an
# agreed certificate is still reached under packet loss, node churn and partition. Each
# scenario has to inject its adversity before the round it is credited with.
#
# What these do NOT establish, despite the temptation to claim it: that a *valid* signature
# attributed to the wrong signer index is refused. The malicious observer sends a
# classical-length signature from outside the set, so a rejection here could be for the
# length rather than for the attribution. That property is proven where the inputs can be
# built exactly -- certificate-conformance, with real post-quantum signatures, covers a
# vote signed by one validator presented as another, an out-of-range index and a repeated
# signer; and consensus-verify covers a genuine transport-key signature carrying no
# consensus authority.
add_test(
    NAME test-consensus-simplex2-pq-malicious-observer
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --malicious-observer-attack --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-relay-loop
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --relay-loop-test --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-adaptive-byzantine
    COMMAND test-consensus --duration 40 --n-nodes 7 --target-rate-ms 100
            --net-ping 0.005:0.02 --adaptive-byzantine-n 2
            --adaptive-byzantine-period 0.35 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-manager-ingress-adversarial
    COMMAND test-consensus --duration 40 --n-nodes 7 --target-rate-ms 100
            --net-ping 0.005:0.02 --malicious-observer-attack --relay-loop-test
            --adaptive-byzantine-n 2 --adaptive-byzantine-period 0.35 --pq-finality-e2e-test
)
# One validator passes the others' signed votes on as its own, byte for byte, over its own
# correctly authenticated transport. Nothing is forged and a vote carries no signer field, so
# the only thing that could make a relayed vote count as the relayer's is the transport it
# arrived over. This is the end-to-end form of the property the certificate conformance test
# proves at unit level: attribution follows the signature, never the transport.
add_test(
    NAME test-consensus-simplex2-pq-byzantine-relay
    COMMAND test-consensus --duration 40 --n-nodes 7 --target-rate-ms 100
            --net-ping 0.005:0.02 --byzantine-relay-node 3 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-query-abuse
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --query-abuse-test --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-loss
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --net-loss 0.15 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-restart
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --gremlin-period 0.5:0.8
            --gremlin-downtime 0.1:0.2 --gremlin-times 4 --pq-finality-e2e-test
)
add_test(
    NAME test-consensus-simplex2-pq-partition
    COMMAND test-consensus --duration 40 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --net-gremlin-period 0.5:0.8
            --net-gremlin-downtime 0.1:0.2 --net-gremlin-times 4 --pq-finality-e2e-test
)
# A sub-test error ends the run at once, not at the deadline, even with the
# finalized-height floor still unmet: the forced error comes after 1 s, the
# deadline is 60 s, and the test times out after 15 s. It passes only on the
# forced error's own report.
add_test(
    NAME test-consensus-simplex2-pq-subtest-error-ends-wait
    COMMAND test-consensus --duration 60 --n-nodes 4 --target-rate-ms 100
            --net-ping 0.005:0.02 --pq-finality-e2e-test --min-finalized-blocks 1000000
)
set_tests_properties(
    test-consensus-simplex2-pq-subtest-error-ends-wait
    PROPERTIES ENVIRONMENT "TOS_TEST_FORCE_SUBTEST_ERROR=pq-finality:1"
               PASS_REGULAR_EXPRESSION "Test consensus error: .*forced pq-finality error"
               TIMEOUT 15
)

# Two of the no-fallback invariants are properties of the source that no run can observe:
# a legacy carrier built and thrown away, and a keyring signature produced and discarded.
# They are checked where they exist, in the code.
if(Python3_Interpreter_FOUND)
    # The exact-ancestor resolver under a controlled certificate order. The pre-fix
    # resolver fails the `green` expectation with the N/N-1 Merkle abort; see
    set(MERKLE_PROSPECTIVE_NOTAR_CHECK ${CMAKE_CURRENT_SOURCE_DIR}/check-merkle-prospective-notar.py)
    add_test(NAME test-consensus-simplex2-merkle-prospective-notar-exact-ancestor
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> green --n 5 --n 23)
    add_test(NAME test-consensus-simplex2-merkle-prospective-notar-bounded-refusal
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> bounded --n 5)
    set_tests_properties(test-consensus-simplex2-merkle-prospective-notar-bounded-refusal
                         PROPERTIES ENVIRONMENT "TOS_SIMPLEX_CANDIDATE_RESOLVE_MAX_ATTEMPTS=2")
    add_test(NAME test-consensus-simplex2-merkle-prospective-notar-control
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> control --n 5 --n 23)
    # NotarCert(P) only on a peer node without a Pool; the node under test resolves C from
    # the real Consensus::start_generation after Pool opens its leader window on C.
    add_test(NAME test-consensus-simplex2-merkle-peer-notar-leader-path
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> peer-green --n 5 --n 23)
    add_test(NAME test-consensus-simplex2-merkle-prospective-notar-gate-control
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> gate --n 5)
    # Two notarized siblings at one height; FinalizeCert(C) settles P's branch. Two observers
    # with different certificate orders finalize P, never P', and resolve C to the same block
    # and state, with P' resolved and cached first on one of them.
    add_test(NAME test-consensus-simplex2-merkle-sibling-finalized-branch
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> sibling --n 5 --n 23)
    # P finalized while the manager withholds its state until its masterchain reference
    # arrives: one observer reconstructs, one resolves from the anchor after release.
    add_test(NAME test-consensus-simplex2-merkle-delayed-anchor
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar> anchor --n 5 --n 23)
    # Red controls against the test-only mutant resolver: each must reproduce its exact abort.
    add_test(NAME test-consensus-simplex2-merkle-prospective-notar-red
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar-mutant> red --n 5 --n 23)
    add_test(NAME test-consensus-simplex2-merkle-peer-notar-leader-path-red
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar-mutant> peer-red --n 5 --n 23)
    add_test(NAME test-consensus-simplex2-merkle-sibling-red
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar-mutant> sibling-red --n 5 --n 23)
    add_test(NAME test-consensus-simplex2-merkle-delayed-anchor-red
             COMMAND ${Python3_EXECUTABLE} ${MERKLE_PROSPECTIVE_NOTAR_CHECK}
                     $<TARGET_FILE:test-merkle-prospective-notar-mutant> anchor-red --n 5 --n 23)
    add_test(NAME simplex-exact-ancestor-source-guard
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/scripts/check-simplex-exact-ancestor-resolution.py ${CMAKE_SOURCE_DIR})
    set_tests_properties(simplex-exact-ancestor-source-guard PROPERTIES LABELS "source-guard")
    add_test(NAME consensus-no-fallback
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/check-no-fallback.py)
    set_tests_properties(consensus-no-fallback PROPERTIES LABELS "source-guard")
endif()

# The two-phase own-vote journal: signed records replay byte for byte, an
# intent-only record is signed once, and a record this node cannot verify as its own
# stops the group instead of producing a second signature.
add_test(
    NAME test-consensus-simplex2-vote-journal
    COMMAND test-consensus --duration 30 --n-nodes 1 --target-rate-ms 50
            --net-ping 0:0 --vote-journal-test
)
add_test(
    NAME test-consensus-simplex2-pq-empty-chain-restart
    COMMAND test-consensus --duration 110 --n-nodes 1 --target-rate-ms 1
            --net-ping 0:0 --empty-chain-restart-test --min-finalized-blocks 1
            --pq-finality-e2e-test
)
# SR1: a restarted session may start at the latest accepted tip while its
# persisted candidate chain reaches back to genesis. A temporarily unavailable
# finalized anchor must not make the resolver replay an old update on that tip.
add_test(
    NAME test-consensus-simplex2-pq-restart-transient-anchor
    COMMAND test-consensus --duration 110 --n-nodes 1 --target-rate-ms 1
            --net-ping 0:0 --empty-chain-restart-test --min-finalized-blocks 1
            --pq-finality-e2e-test
)
set_tests_properties(test-consensus-simplex2-pq-restart-transient-anchor PROPERTIES
    ENVIRONMENT "TOS_TEST_RESTART_FROM_LAST_ACCEPTED_BLOCK=1;TOS_TEST_ANCHOR_TRANSIENT_FAILURES=2")
add_test(
    NAME test-consensus-simplex2-pq-restart-transient-anchor-zerostate-control
    COMMAND test-consensus --duration 110 --n-nodes 1 --target-rate-ms 1
            --net-ping 0:0 --empty-chain-restart-test --min-finalized-blocks 1
            --pq-finality-e2e-test
)
set_tests_properties(test-consensus-simplex2-pq-restart-transient-anchor-zerostate-control PROPERTIES
    ENVIRONMENT "TOS_TEST_ANCHOR_TRANSIENT_FAILURES=2")
add_test(
    NAME test-consensus-simplex2-pq-restart-transient-origin
    COMMAND test-consensus --duration 110 --n-nodes 1 --target-rate-ms 1
            --net-ping 0:0 --empty-chain-restart-test --min-finalized-blocks 1
            --pq-finality-e2e-test
)
set_tests_properties(test-consensus-simplex2-pq-restart-transient-origin PROPERTIES
    ENVIRONMENT "TOS_TEST_RESTART_FROM_LAST_ACCEPTED_BLOCK=1;TOS_TEST_ANCHOR_TRANSIENT_FAILURES=2;TOS_TEST_ORIGIN_TRANSIENT_FAILURES=2")
add_test(
    NAME test-consensus-simplex2-pq-restart-permanent-origin
    COMMAND test-consensus --duration 110 --n-nodes 1 --target-rate-ms 1
            --net-ping 0:0 --empty-chain-restart-test --min-finalized-blocks 1
            --pq-finality-e2e-test
)
set_tests_properties(test-consensus-simplex2-pq-restart-permanent-origin PROPERTIES
    ENVIRONMENT "TOS_TEST_RESTART_FROM_LAST_ACCEPTED_BLOCK=1;TOS_TEST_ORIGIN_PERMANENTLY_UNAVAILABLE=1")
add_test(
    NAME c05-notarize-simultaneous-recovery
    COMMAND test-consensus --duration 8 --n-nodes 4 --target-rate-ms 400
            --net-ping 0:0 --pq-finality-e2e-test --min-finalized-blocks 3
)
set_tests_properties(c05-notarize-simultaneous-recovery PROPERTIES
    ENVIRONMENT "TOS_TEST_C05_SIMULTANEOUS_FAULTS=3")
add_test(
    NAME c05-notarize-simultaneous-overbudget
    COMMAND test-consensus --duration 16 --n-nodes 4 --target-rate-ms 400
            --net-ping 0:0 --pq-finality-e2e-test --min-finalized-blocks 3
)
set_tests_properties(c05-notarize-simultaneous-overbudget PROPERTIES
    ENVIRONMENT "TOS_TEST_C05_SIMULTANEOUS_FAULTS=24")
add_test(
    NAME test-consensus-simplex2-query-abuse
    COMMAND test-consensus --duration 5 --n-nodes 5 --target-rate-ms 100
            --net-ping 0.005:0.02 --query-abuse-test
            --min-finalized-blocks 5
)
add_test(
    NAME test-consensus-simplex2-codec-boundary
    COMMAND test-consensus --configured-maximum-candidate-test
)
add_test(
    NAME test-consensus-simplex2-genesis-config
    COMMAND $<TARGET_FILE:create-state>
            -I ${CMAKE_SOURCE_DIR}/crypto/fift/lib
            -I ${CMAKE_BINARY_DIR}/crypto/smartcont
            -I ${CMAKE_SOURCE_DIR}/crypto/smartcont
            -s ${CMAKE_CURRENT_SOURCE_DIR}/simplex2-genesis-config.fif
)

# These legacy full-finalization scenarios remain only as historical regressions. Each has
# an enabled post-quantum counterpart above, including accepted-chain catch-up and the long
# empty-chain restart.
set_tests_properties(
    test-consensus-simplex2-loss
    test-consensus-simplex2-restart
    test-consensus-simplex2-partition
    test-consensus-simplex2-malicious-observer
    test-consensus-simplex2-relay-loop
    test-consensus-simplex2-adaptive-byzantine
    test-consensus-simplex2-manager-ingress-adversarial
    test-consensus-simplex2-query-abuse
    PROPERTIES DISABLED TRUE
)

add_test(NAME c04-native-pipeline COMMAND test-consensus --duration 8 --n-nodes 4 --target-rate-ms 50
    --net-ping 0.002:0.01 --min-finalized-blocks 3 --pq-finality-e2e-test --c04-health-test)
set_tests_properties(c04-native-pipeline PROPERTIES TIMEOUT 45)

add_executable(test-health-c04-publisher ../../test-health-c04-publisher.cpp)
target_include_directories(test-health-c04-publisher PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(test-health-c04-publisher PRIVATE metrics tdactor tdutils)
add_test(NAME c04-publisher-unit COMMAND test-health-c04-publisher)
foreach(mode nested deadline oversize family parent-family v1)
  add_test(NAME c04-collection-${mode} COMMAND test-health-c04-publisher ${mode})
  set_tests_properties(c04-collection-${mode} PROPERTIES TIMEOUT 15)
endforeach()
