# Copyright (c) 2026 Peter Nicolai Alexis Kyaw
# SPDX-License-Identifier: BSD-3-Clause
#
# The Windows service host of the Tom Secrets Manager's secrets service:
# tom-secrets-service-host.exe on Windows, a stub that says it is for Windows
# only elsewhere, and the tests of the portable parts (ctest) everywhere.
cmake_minimum_required(VERSION 3.16)
project(tom_secrets_service_host VERSION 0.1.0 LANGUAGES C)

option(TSM_WERROR "Treat warnings as errors" OFF)

enable_testing()

function(tsh_settings target)
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_compile_definitions(${target} PRIVATE TSH_VERSION="${PROJECT_VERSION}")
  if(WIN32)
    target_compile_definitions(${target} PRIVATE UNICODE _UNICODE _WIN32_WINNT=0x0A00
      _CRT_SECURE_NO_WARNINGS)
  endif()
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 $<$<BOOL:${TSM_WERROR}>:/WX>)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion
      $<$<BOOL:${TSM_WERROR}>:-Werror>)
  endif()
endfunction()

# The portable parts: base64, the handover and status lines, paths.
add_library(tsh_logic STATIC src/host_logic.c)
target_include_directories(tsh_logic PUBLIC src)
tsh_settings(tsh_logic)

if(WIN32)
  add_executable(tom-secrets-service-host src/host_windows.c)
  target_link_libraries(tom-secrets-service-host PRIVATE tsh_logic advapi32 bcrypt)
  if(MINGW)
    target_link_options(tom-secrets-service-host PRIVATE -municode)
  endif()
else()
  add_executable(tom-secrets-service-host src/host_stub.c)
endif()
tsh_settings(tom-secrets-service-host)

add_executable(tsh_tests tests/host_tests.c)
target_link_libraries(tsh_tests PRIVATE tsh_logic)
tsh_settings(tsh_tests)

add_test(NAME host_tests COMMAND tsh_tests)
add_test(NAME host_version COMMAND tom-secrets-service-host --version)
set_tests_properties(host_version PROPERTIES
  PASS_REGULAR_EXPRESSION "tom-secrets-service-host ${PROJECT_VERSION}")
if(NOT WIN32)
  # The stub exits 2.
  add_test(NAME host_stub COMMAND tom-secrets-service-host)
  set_tests_properties(host_stub PROPERTIES WILL_FAIL TRUE)
endif()
