cmake_minimum_required(VERSION 3.22)
project(hpsf_probe LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN YES)
add_compile_options(-fno-exceptions -fno-rtti)
add_link_options("-Wl,-z,max-page-size=16384" "-Wl,--exclude-libs,ALL")

add_library(hpsf_marker SHARED marker.cpp)
target_include_directories(hpsf_marker PRIVATE include)

# Use the standard JVMTI interface with the NDK's target-specific jni.h.
configure_file("${PROBE_JDK_INCLUDE}/jvmti.h" "${CMAKE_CURRENT_BINARY_DIR}/jvmti.h" COPYONLY)
add_library(hpsf_callback_probe SHARED callback_probe.cpp)
target_include_directories(hpsf_callback_probe PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
