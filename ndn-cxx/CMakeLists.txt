cmake_minimum_required(VERSION 3.20)

# The ndn-cxx installation on this machine may be a single-architecture
# build.  Match its architecture so the linker does not pick a slice the
# library does not have.
if(APPLE)
  find_program(_PKG_CONFIG pkg-config)
  if(_PKG_CONFIG)
    execute_process(COMMAND ${_PKG_CONFIG} --variable=libdir libndn-cxx
                    OUTPUT_VARIABLE _NDN_LIBDIR OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_NDN_LIBDIR)
      execute_process(COMMAND file "${_NDN_LIBDIR}/libndn-cxx.dylib"
                      OUTPUT_VARIABLE _NDN_FILEINFO ERROR_QUIET)
      if(_NDN_FILEINFO MATCHES "x86_64" AND NOT _NDN_FILEINFO MATCHES "arm64")
        set(CMAKE_OSX_ARCHITECTURES "x86_64" CACHE STRING "Match ndn-cxx architecture" FORCE)
      endif()
    endif()
  endif()
endif()

project(ndn-herald VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

find_package(PkgConfig REQUIRED)
pkg_check_modules(NDN_CXX REQUIRED IMPORTED_TARGET libndn-cxx)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)

add_library(ndn-herald
  src/herald.cpp
  src/producer.cpp
  src/consumer.cpp
)
target_include_directories(ndn-herald PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(ndn-herald PUBLIC PkgConfig::NDN_CXX PkgConfig::OPENSSL)

foreach(tool herald-pub herald-sub)
  add_executable(${tool} tools/${tool}.cpp)
  target_link_libraries(${tool} PRIVATE ndn-herald)
endforeach()

enable_testing()
add_executable(herald-test tests/test_herald.cpp)
target_link_libraries(herald-test PRIVATE ndn-herald)
add_test(NAME herald-unit COMMAND herald-test)

install(TARGETS ndn-herald herald-pub herald-sub
        RUNTIME DESTINATION bin
        LIBRARY DESTINATION lib
        ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
