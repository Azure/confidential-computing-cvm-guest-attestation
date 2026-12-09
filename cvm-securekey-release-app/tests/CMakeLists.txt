# Unit tests for AzureAttestSKR (enabled with -DSKR_BUILD_TESTS=ON); pure helpers only, no TPM or network.

# Use system GoogleTest on Linux; on Windows (or if none is installed) build the pinned copy statically.
if(NOT WIN32)
    find_package(GTest QUIET)
endif()
if(NOT GTest_FOUND)
    include(FetchContent)
    # Apply the repo's CodeQL suppression patch when the full repo is present (absent in app-only Docker copies).
    set(SKR_GTEST_PATCH ${CMAKE_CURRENT_LIST_DIR}/../../azure-protected-vm-secrets/cmake/PatchGoogleTestCodeQL.cmake)
    if(EXISTS ${SKR_GTEST_PATCH})
        set(SKR_GTEST_PATCH_ARGS PATCH_COMMAND ${CMAKE_COMMAND} -DGOOGLETEST_SOURCE_DIR=<SOURCE_DIR> -P ${SKR_GTEST_PATCH})
    endif()
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/03597a01ee50ed33e9dfd640b249b4be3799d395.zip
        ${SKR_GTEST_PATCH_ARGS}
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()
include(GoogleTest)

# CMake < 3.20 FindGTest exports GTest::Main; newer CMake and FetchContent export GTest::gtest_main.
if(TARGET GTest::gtest_main)
    set(SKR_GTEST_MAIN GTest::gtest_main)
else()
    set(SKR_GTEST_MAIN GTest::Main)
endif()

set(SKR_TEST_TARGET AzureAttestSKRTests)

add_executable(${SKR_TEST_TARGET}
    test_util.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../AttestationUtil.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/../Logger.cpp
)

# Build against exactly the same includes and libraries as the app target in every mode.
target_include_directories(${SKR_TEST_TARGET} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/..
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},INCLUDE_DIRECTORIES>
)
target_link_directories(${SKR_TEST_TARGET} PRIVATE
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},LINK_DIRECTORIES>
)
target_link_libraries(${SKR_TEST_TARGET} PRIVATE
    ${SKR_GTEST_MAIN}
    $<TARGET_PROPERTY:${CMAKE_PROJECT_TARGET},LINK_LIBRARIES>
)

if(WIN32)
    # Output next to AzureAttestSKR.exe so the runtime DLLs its post-build step copies are found.
    set_target_properties(${SKR_TEST_TARGET} PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
    add_dependencies(${SKR_TEST_TARGET} ${CMAKE_PROJECT_TARGET})
endif()

gtest_discover_tests(${SKR_TEST_TARGET})
