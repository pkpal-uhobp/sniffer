cmake_minimum_required(VERSION 4.2)

project(untitled LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(target_exec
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

target_include_directories(target_exec PRIVATE
		"${CMAKE_CURRENT_SOURCE_DIR}/include"
)

set_target_properties(target_exec PROPERTIES
		RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
		RUNTIME_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}"
		RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}"
		RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}"
		RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}"
)

if (WIN32)
	set(NPCAP_SDK_PATH "C:/Program Files/Npcap-SDK" CACHE PATH "Path to Npcap SDK")

	target_include_directories(target_exec PRIVATE
			"${NPCAP_SDK_PATH}/Include"
	)

	if (CMAKE_SIZEOF_VOID_P EQUAL 8)
		set(NPCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib/x64")
	else ()
		set(NPCAP_LIB_DIR "${NPCAP_SDK_PATH}/Lib")
	endif ()

	message(STATUS "Npcap SDK path: ${NPCAP_SDK_PATH}")
	message(STATUS "Npcap lib dir: ${NPCAP_LIB_DIR}")

	target_link_libraries(target_exec PRIVATE
			"${NPCAP_LIB_DIR}/wpcap.lib"
			"${NPCAP_LIB_DIR}/Packet.lib"
			ws2_32
	)
else ()
	find_package(PCAP REQUIRED)

	target_link_libraries(target_exec PRIVATE
			PCAP::PCAP
	)
endif ()