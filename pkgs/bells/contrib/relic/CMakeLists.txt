# Builds the BLS24-509 corpus program against RELIC.

cmake_minimum_required(VERSION 3.18)
project(bells_relic LANGUAGES C CXX)

set(RELIC_SRC "" CACHE PATH "RELIC source tree")
if(NOT EXISTS "${RELIC_SRC}/include/relic_conf.h.in")
  message(FATAL_ERROR "RELIC_SRC is not a RELIC source tree")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# BLS24-509 on the portable backend, with SHA-384 behind expand_message_xmd, a
# zero seed nothing draws from, and no tests, benchmarks or shared library.
set(ALLOC "AUTO" CACHE STRING "" FORCE)
set(ARITH "easy" CACHE STRING "" FORCE)
set(BENCH "0" CACHE STRING "" FORCE)
set(CHECK ON CACHE BOOL "" FORCE)
set(DOCUM OFF CACHE BOOL "" FORCE)
set(FP_PRIME "509" CACHE STRING "" FORCE)
set(FP_QNRES ON CACHE BOOL "" FORCE)
set(MD_METHD "SH384;B2XS" CACHE STRING "" FORCE)
set(RAND "HASHD" CACHE STRING "" FORCE)
set(SEED "NONE" CACHE STRING "" FORCE)
set(SHLIB OFF CACHE BOOL "" FORCE)
set(STBIN OFF CACHE BOOL "" FORCE)
set(STLIB ON CACHE BOOL "" FORCE)
set(TESTS "0" CACHE STRING "" FORCE)
set(VERBS OFF CACHE BOOL "" FORCE)
set(WSIZE "64" CACHE STRING "" FORCE)
set(RLC_CFLAGS "-O2" CACHE STRING "" FORCE)
add_subdirectory("${RELIC_SRC}" relic EXCLUDE_FROM_ALL)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(nlohmann_json 3 REQUIRED)

add_executable(gen_relic gen_relic.cpp)
target_link_libraries(gen_relic PRIVATE nlohmann_json::nlohmann_json relic_s)
