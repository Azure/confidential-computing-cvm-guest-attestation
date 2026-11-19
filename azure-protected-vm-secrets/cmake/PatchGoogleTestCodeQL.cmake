if(NOT DEFINED GOOGLETEST_SOURCE_DIR)
    message(FATAL_ERROR "GOOGLETEST_SOURCE_DIR is required")
endif()

set(GTEST_DEATH_TEST_SOURCE
    "${GOOGLETEST_SOURCE_DIR}/googletest/src/gtest-death-test.cc")
set(UNSUPPRESSED_EXECV "  execv(args->argv[0], args->argv);")
set(SUPPRESSED_EXECV
    "  execv(args->argv[0], args->argv);  // CodeQL [SM01925] Test-only GoogleTest code re-executes the current test binary and is not shipped in product binaries.")

file(READ "${GTEST_DEATH_TEST_SOURCE}" GTEST_DEATH_TEST_CONTENT)
string(FIND "${GTEST_DEATH_TEST_CONTENT}" "${SUPPRESSED_EXECV}" SUPPRESSION_INDEX)
if(NOT SUPPRESSION_INDEX EQUAL -1)
    return()
endif()

string(FIND "${GTEST_DEATH_TEST_CONTENT}" "${UNSUPPRESSED_EXECV}" EXECV_INDEX)
if(EXECV_INDEX EQUAL -1)
    message(FATAL_ERROR
        "Expected GoogleTest execv call was not found in ${GTEST_DEATH_TEST_SOURCE}")
endif()

string(REPLACE "${UNSUPPRESSED_EXECV}" "${SUPPRESSED_EXECV}"
    GTEST_DEATH_TEST_CONTENT "${GTEST_DEATH_TEST_CONTENT}")
file(WRITE "${GTEST_DEATH_TEST_SOURCE}" "${GTEST_DEATH_TEST_CONTENT}")
