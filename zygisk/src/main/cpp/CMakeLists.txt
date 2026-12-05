cmake_minimum_required(VERSION 3.28)
project(hpsf_zygisk LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN YES)

add_compile_options(
    $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions>
    $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
    $<$<COMPILE_LANGUAGE:CXX>:-Wno-gnu-string-literal-operator-template>
)

find_package(cxx REQUIRED CONFIG)
find_package(dobby REQUIRED CONFIG)

set(LSPLANT_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/LSPlant")
set(XDL_ROOT "${LSPLANT_ROOT}/test/src/main/jni/external/xDL/xdl/src/main/cpp")

set(LSPLANT_STANDALONE ON CACHE BOOL "" FORCE)
set(LSPLANT_BUILD_SHARED OFF CACHE BOOL "" FORCE)
add_subdirectory("${LSPLANT_ROOT}/lsplant/src/main/jni" "${CMAKE_CURRENT_BINARY_DIR}/lsplant")

add_library(xdl_static STATIC
    xdl_wrap.c
    "${XDL_ROOT}/xdl_iterate.c"
    "${XDL_ROOT}/xdl_linker.c"
    "${XDL_ROOT}/xdl_lzma.c"
    "${XDL_ROOT}/xdl_util.c"
)
target_include_directories(xdl_static PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${XDL_ROOT}/include"
)
target_include_directories(xdl_static PRIVATE
    "${XDL_ROOT}"
)

add_library(hpsf_zygisk SHARED module.cpp)
set_target_properties(hpsf_zygisk PROPERTIES CXX_SCAN_FOR_MODULES ON)
target_include_directories(hpsf_zygisk PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${PAYLOAD_DEX_INCLUDE_DIR}"
)
target_link_options(hpsf_zygisk PRIVATE
    "-Wl,-z,max-page-size=16384"
    "-Wl,--exclude-libs,ALL"
    "-Wl,--gc-sections"
)
target_link_libraries(hpsf_zygisk PRIVATE
    lsplant_static
    dobby::dobby
    xdl_static
    cxx::cxx
    log
)
