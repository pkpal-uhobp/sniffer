cmake_minimum_required(VERSION 4.2)
project(untitled)

set(CMAKE_CXX_STANDARD 20)

add_executable(untitled
		main.cpp
		src/app/SnifferApp.cpp
		src/capture/PacketCaptureEngine.cpp
		src/core/PacketManager.cpp
		src/packet/EthernetPacket.cpp
		src/packet/IPPacket.cpp
		src/packet/Packet.cpp
		src/packet/TcpUdpPacket.cpp
		src/util/AdminCheck.cpp
		src/util/ByteUtils.cpp
		src/util/CliOptions.cpp
		src/util/OutputWriters.cpp
		src/util/Stats.cpp
)

set_target_properties(untitled PROPERTIES OUTPUT_NAME target_exec)

target_include_directories(untitled PRIVATE include)

if (WIN32)
	set(NPCAP_SDK_PATH "C:/Program Files/Npcap-SDK" CACHE PATH "Path to Npcap SDK")

	target_include_directories(untitled PRIVATE
			"${NPCAP_SDK_PATH}/Include"
	)

	if (CMAKE_SIZEOF_VOID_P EQUAL 8)
		set(NPCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib/x64")
	else ()
		set(NPCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib")
	endif ()

	message(STATUS "Npcap SDK path: ${NPCAP_SDK_PATH}")
	message(STATUS "Npcap lib dir: ${NPCAP_LIB_DIR}")

	target_link_libraries(untitled PRIVATE
			"${NPCAP_LIB_DIR}/wpcap.lib"
			"${NPCAP_LIB_DIR}/Packet.lib"
			ws2_32
	)
else ()
	find_package(PCAP REQUIRED)
	target_link_libraries(untitled PRIVATE PCAP::PCAP)
endif ()