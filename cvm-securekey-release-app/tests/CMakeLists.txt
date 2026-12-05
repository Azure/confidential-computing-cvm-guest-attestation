# Unit tests for AzureAttestSKR. Built only when -DSKR_BUILD_TESTS=ON.
# Tests cover pure helpers only (no TPM, IMDS, MAA, network or Managed HSM).

# GoogleTest: prefer system package, fall back to FetchContent (same pinned
# commit and CodeQL patch as azure-protected-vm-secrets).
find_package(GTest QUIET)
if(NOT GTest_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/03597a01ee50ed33e9dfd640b249b4be3799d395.zip
        PATCH_COMMAND
          ${CMAKE_COMMAND}
          -DGOOGLETEST_SOURCE_DIR=<SOURCE_DIR>
          -P ${CMAKE_CURRENT_LIST_DIR}/../../azure-protected-vm-secrets/cmake/PatchGoogleTestCodeQL.cmake
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()
include(GoogleTest)

set(SKR_TEST_TARGET AzureAttestSKRTests)

add_executable(${SKR_TEST_TARGET}
    test_util.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../AttestationUtil.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../Logger.cpp
)

# Reuse the app target's include dirs and link settings so the tests build
# against exactly the same dependencies on every platform/mode.
target_include_directories(${SKR_TEST_TARGET} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},INCLUDE_DIRECTORIES>
)
target_link_directories(${SKR_TEST_TARGET} PRIVATE
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},LINK_DIRECTORIES>
)
target_link_libraries(${SKR_TEST_TARGET} PRIVATE
    GTest::gtest_main
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},LINK_LIBRARIES>
)

if(WIN32)
    # Place the test binary next to AzureAttestSKR.exe so it picks up the
    # runtime DLLs that the app's post-build steps copy there.
    set_target_properties(${SKR_TEST_TARGET} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    add_dependencies(${SKR_TEST_TARGET} ${CMAKE_PROJECT_TARGET})
endif()

gtest_discover_tests(${SKR_TEST_TARGET})
