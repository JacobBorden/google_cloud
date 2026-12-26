cmake_minimum_required(VERSION 3.14)
project(google_cloud LANGUAGES CXX)
include(CTest)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
add_library(socket INTERFACE)
target_compile_features(socket INTERFACE cxx_std_20)
target_include_directories(socket INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(socket INTERFACE OpenSSL::SSL OpenSSL::Crypto Threads::Threads)
add_executable(main.exe main.cpp)
target_link_libraries(main.exe PRIVATE socket)
if(BUILD_TESTING)
  add_executable(socket_tests tests/socket_tests.cpp)
  target_link_libraries(socket_tests PRIVATE socket)
  target_compile_definitions(socket_tests PRIVATE TEST_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  target_compile_options(socket_tests PRIVATE -Wall -Wextra)
  foreach(group request lifecycle loopback tls_failure tls_timeout tls_io tls_verify)
    add_test(NAME socket_${group} COMMAND socket_tests ${group})
    set_tests_properties(socket_${group} PROPERTIES TIMEOUT 15)
  endforeach()
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_compile_definitions(socket_tests PRIVATE TEST_WRAP_POLL)
    target_link_options(socket_tests PRIVATE
      "-Wl,--wrap=SSL_CTX_new"
      "-Wl,--wrap=SSL_new"
      "-Wl,--wrap=SSL_free"
      "-Wl,--wrap=X509_STORE_new"
      "-Wl,--wrap=X509_STORE_free"
      "-Wl,--wrap=X509_STORE_load_file"
      "-Wl,--wrap=SSL_set1_host"
      "-Wl,--wrap=SSL_set_fd"
      "-Wl,--wrap=SSL_connect"
      "-Wl,--wrap=connect"
      "-Wl,--wrap=poll"
      "-Wl,--wrap=getaddrinfo"
      "-Wl,--wrap=freeaddrinfo"
      "-Wl,--wrap=getsockopt"
      "-Wl,--wrap=setsockopt")
    foreach(group connect_interrupt connect_timeout)
      add_test(NAME socket_${group} COMMAND socket_tests ${group})
      set_tests_properties(socket_${group} PROPERTIES TIMEOUT 15)
    endforeach()
  endif()
endif()
