cmake_minimum_required(VERSION 3.22.1)
project("proxitor_jni" C)

add_library(proxitor_core SHARED IMPORTED)
set_target_properties(proxitor_core PROPERTIES
    IMPORTED_LOCATION "${CMAKE_CURRENT_SOURCE_DIR}/../jniLibs/${ANDROID_ABI}/libproxitor_core.so"
    IMPORTED_SONAME "libproxitor_core.so"
)

add_library(proxitor_jni SHARED
    jni_bridge.c
)

target_link_options(proxitor_jni PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)

target_link_libraries(proxitor_jni
    proxitor_core
    ${log-lib}
)
