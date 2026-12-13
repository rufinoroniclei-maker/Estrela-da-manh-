cmake_minimum_required(VERSION 3.21)
project(MW_Lobby_Admin_Roni VERSION 1.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 6.5 REQUIRED COMPONENTS Widgets)
find_package(Qt6 6.5 QUIET COMPONENTS Test)
find_path(NPCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)
find_library(NPCAP_LIBRARY NAMES wpcap REQUIRED)
find_library(PACKET_LIBRARY NAMES Packet REQUIRED)

set(PROJECT_SOURCES
    src/main.cpp
    src/protocol.hpp
    src/protocol.cpp
    src/memory.hpp
    src/memory.cpp
)

qt_add_executable(MW-Lobby-Admin-Roni
    ${PROJECT_SOURCES}
)

target_include_directories(MW-Lobby-Admin-Roni PRIVATE
    src
    "${NPCAP_INCLUDE_DIR}"
)

target_link_libraries(MW-Lobby-Admin-Roni PRIVATE
    Qt6::Widgets
    "${NPCAP_LIBRARY}"
    "${PACKET_LIBRARY}"
    ws2_32
    iphlpapi
    psapi
    shell32
)

if(MSVC)
    target_compile_options(MW-Lobby-Admin-Roni PRIVATE /W4 /permissive-)
endif()

include(CTest)
if(BUILD_TESTING AND Qt6Test_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_protocol.cpp")
    qt_add_executable(test_protocol
        tests/test_protocol.cpp
        src/protocol.hpp
        src/protocol.cpp
    )
    target_include_directories(test_protocol PRIVATE src)
    target_link_libraries(test_protocol PRIVATE Qt6::Test Qt6::Widgets)
    add_test(NAME ProtocolUnitTests COMMAND test_protocol)
endif()
