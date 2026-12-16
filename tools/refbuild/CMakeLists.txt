set(R "${HYPERICUM_REFERENCE_DIR}")
if(NOT EXISTS "${R}/wotsc.c")
  message(FATAL_ERROR "Reference not found; set HYPERICUM_REFERENCE_DIR or disable HYPERICUM_CROSSCHECK")
endif()
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/current-paramset.h" "#pragma once\n#include \"paramsets/params_b_256_64.h\"\n")
add_library(hypericum_reference STATIC
  "${R}/streebog/gost3411-2012-core.c" "${R}/streebog.c"
  "${R}/adrs.c" "${R}/hash.c" "${R}/wotsc.c" "${R}/utils.c" bridge.c)
target_sources(hypericum_reference PRIVATE "${R}/fors.c" "${R}/xmss.c" "${R}/xmssmt.c" "${R}/sign.c" "${R}/pack.c" "${R}/stack.c" full_bridge.c)

target_include_directories(hypericum_reference PRIVATE "${R}" "${R}/include" "${R}/streebog" "${CMAKE_CURRENT_BINARY_DIR}")
if(WIN32)
  target_compile_definitions(hypericum_reference PRIVATE WIN32 _CRT_SECURE_NO_WARNINGS)
endif()
add_executable(reference_vectors vectors.c)
target_link_libraries(reference_vectors PRIVATE hypericum_reference)
