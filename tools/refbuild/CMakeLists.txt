set(R "${HYPERICUM_REFERENCE_DIR}")
if(NOT EXISTS "${R}/wotsc.c")
  message(FATAL_ERROR "Reference not found at ${R}. From the repository root run: git submodule update --init --recursive. Alternatively set HYPERICUM_REFERENCE_DIR to an existing reference checkout or configure with -DHYPERICUM_CROSSCHECK=OFF")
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

# Separate executables isolate identically named C reference symbols per mode.
foreach(mode b_128_20 b_256_20)
  set(mode_dir "${CMAKE_CURRENT_BINARY_DIR}/${mode}")
  file(MAKE_DIRECTORY "${mode_dir}")
  file(WRITE "${mode_dir}/current-paramset.h" "#pragma once\n#include \"paramsets/params_${mode}.h\"\n")
  add_library(reference_${mode} STATIC
    "${R}/streebog/gost3411-2012-core.c" "${R}/streebog.c"
    "${R}/adrs.c" "${R}/hash.c" "${R}/wotsc.c" "${R}/utils.c"
    "${R}/fors.c" "${R}/xmss.c" "${R}/xmssmt.c" "${R}/sign.c"
    "${R}/pack.c" "${R}/stack.c" full_bridge.c)
  target_include_directories(reference_${mode} PRIVATE "${mode_dir}" "${R}" "${R}/include" "${R}/streebog")
  if(WIN32)
    target_compile_definitions(reference_${mode} PRIVATE WIN32 _CRT_SECURE_NO_WARNINGS)
  endif()
  add_executable(crosscheck_${mode} "${PROJECT_SOURCE_DIR}/tests/mode_tests.cpp")
  target_compile_definitions(crosscheck_${mode} PRIVATE HYPERICUM_MODE_REFERENCE=${mode})
  target_link_libraries(crosscheck_${mode} PRIVATE hypericum reference_${mode})
  add_test(NAME crosscheck_${mode} COMMAND crosscheck_${mode} ${mode})
  set_tests_properties(crosscheck_${mode} PROPERTIES TIMEOUT 1800 LABELS "modes;reference;slow")
endforeach()
