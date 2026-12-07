cmake_minimum_required(VERSION 3.10)

project(xkcptun C)

# Generate build version header in binary dir so out-of-source builds never dirty the git tree
set(XKCP_GEN_VERSION_H "${CMAKE_CURRENT_BINARY_DIR}/xkcp_version_gen.h")
execute_process(
	COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/update_version.sh "${XKCP_GEN_VERSION_H}"
	WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
	OUTPUT_QUIET
	ERROR_QUIET
)
add_custom_target(update_version ALL
	COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/update_version.sh "${XKCP_GEN_VERSION_H}"
	WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
	COMMENT "Updating generated version header"
)
include_directories("${CMAKE_CURRENT_BINARY_DIR}")
add_definitions(-DXKCP_HAVE_GEN_VERSION_H)

option(AUTO_INSTALL_DEPS
	"Install missing Debian/Ubuntu packages via apt during configure"
	ON)

# Packages needed on Debian/Ubuntu (pkg-config is used to locate libevent).
set(XKCP_DEBIAN_PACKAGES pkg-config libevent-dev)

function(xkcp_apt_install)
	if(NOT AUTO_INSTALL_DEPS)
		message(FATAL_ERROR
			"Missing packages: ${ARGN}\n"
			"On Ubuntu/Debian run:\n"
			"  sudo apt-get install -y ${XKCP_DEBIAN_PACKAGES}\n"
			"Or re-run cmake with -DAUTO_INSTALL_DEPS=ON")
	endif()

	find_program(XKCP_APT_GET apt-get)
	if(NOT XKCP_APT_GET)
		message(FATAL_ERROR
			"Missing packages: ${ARGN}\n"
			"apt-get not found; install them manually:\n"
			"  ${XKCP_DEBIAN_PACKAGES}")
	endif()

	execute_process(COMMAND id -u OUTPUT_VARIABLE XKCP_UID OUTPUT_STRIP_TRAILING_WHITESPACE)
	if(XKCP_UID STREQUAL "0")
		set(XKCP_SUDO "")
	else()
		find_program(XKCP_SUDO sudo)
		if(NOT XKCP_SUDO)
			message(FATAL_ERROR
				"Need root to install: ${ARGN}\n"
				"Re-run cmake as root, or install:\n"
				"  sudo apt-get install -y ${XKCP_DEBIAN_PACKAGES}")
		endif()
	endif()

	message(STATUS "Installing missing packages with apt: ${ARGN}")
	execute_process(
		COMMAND ${XKCP_SUDO} ${XKCP_APT_GET} update
		RESULT_VARIABLE XKCP_APT_UPDATE)
	if(NOT XKCP_APT_UPDATE EQUAL 0)
		message(WARNING "apt-get update failed (continuing with install)")
	endif()

	execute_process(
		COMMAND ${XKCP_SUDO} env DEBIAN_FRONTEND=noninteractive
			${XKCP_APT_GET} install -y ${ARGN}
		RESULT_VARIABLE XKCP_APT_INSTALL)
	if(NOT XKCP_APT_INSTALL EQUAL 0)
		message(FATAL_ERROR "Failed to install packages: ${ARGN}")
	endif()
endfunction()

find_package(PkgConfig QUIET)
if(NOT PKG_CONFIG_FOUND)
	xkcp_apt_install(pkg-config)
	unset(PKG_CONFIG_EXECUTABLE CACHE)
	find_package(PkgConfig REQUIRED)
endif()

pkg_search_module(Libevent QUIET libevent)
if(NOT Libevent_FOUND)
	xkcp_apt_install(libevent-dev)
	pkg_search_module(Libevent REQUIRED libevent)
endif()
include_directories(${Libevent_INCLUDE_DIRS})

set(src_xkcp_spy
	xkcp_spy.c)

set(src_xkcp_server
	xkcp_server.c
	tcp_client.c
	udp_server.c
	debug.c
	ikcp.c
	jwHash.c
	commandline.c
	xkcp_util.c
	xkcp_auth.c
	xkcp_config.c
	toml.c
	xkcp_mon.c
	fec.c
	xkcp_sockbuf.c)

set(src_xkcp_client
	tcp_proxy.c
	udp_proxy.c
	xkcp_client.c
	xkcp_config.c
	xkcp_util.c
	xkcp_auth.c
	commandline.c
	debug.c
	ikcp.c
	jwHash.c
	toml.c
	xkcp_mon.c
	fec.c
	xkcp_sockbuf.c)

set(libs
    m
	${Libevent_LIBRARIES})

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.githooks/commit-msg")
	find_program(XKCP_GIT_EXECUTABLE git)
	if(XKCP_GIT_EXECUTABLE)
		execute_process(
			COMMAND ${XKCP_GIT_EXECUTABLE} config core.hooksPath .githooks
			WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
			OUTPUT_QUIET
			ERROR_QUIET
		)
	endif()
endif()

option(XKCP_SANITIZE "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_compile_options(-Wall -Wextra -Werror -O2 --std=gnu99 -Wmissing-declarations)
if(XKCP_SANITIZE)
	add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
	add_link_options(-fsanitize=address,undefined)
endif()

add_executable(xkcp_spy ${src_xkcp_spy})
target_link_libraries(xkcp_spy ${link_flag} ${libs})

add_executable(xkcp_client ${src_xkcp_client})
target_link_libraries(xkcp_client ${link_flag} ${libs})

add_executable(xkcp_server ${src_xkcp_server})
target_link_libraries(xkcp_server ${link_flag} ${libs})

if(TARGET update_version)
	add_dependencies(xkcp_client update_version)
	add_dependencies(xkcp_server update_version)
endif()

option(BUILD_TESTING "Build tests" ON)
if(BUILD_TESTING)
	enable_testing()

	add_executable(test_fec test_fec.c fec.c)
	target_compile_options(test_fec PRIVATE -UNDEBUG)
	add_test(NAME fec COMMAND test_fec)

	add_executable(test_toml test_toml.c xkcp_config.c xkcp_auth.c toml.c debug.c)
	target_compile_options(test_toml PRIVATE -UNDEBUG)
	target_compile_definitions(test_toml PRIVATE XKCP_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
	add_test(NAME toml COMMAND test_toml)

	add_executable(test_sockbuf test_sockbuf.c xkcp_sockbuf.c debug.c)
	target_compile_options(test_sockbuf PRIVATE -UNDEBUG)
	add_test(NAME sockbuf COMMAND test_sockbuf)

	add_executable(test_security
		test_security.c
		fec.c
		ikcp.c
		jwHash.c
		xkcp_auth.c
		xkcp_config.c
		xkcp_util.c
		commandline.c
		toml.c
		debug.c)
	target_compile_options(test_security PRIVATE -UNDEBUG)
	target_link_libraries(test_security ${link_flag} ${libs})
	add_test(NAME security COMMAND test_security)

	add_executable(test_mon_and_udp
		test_mon_and_udp.c
		xkcp_mon.c
		udp_proxy.c
		udp_server.c
		xkcp_sockbuf.c
		fec.c
		ikcp.c
		jwHash.c
		xkcp_auth.c
		xkcp_config.c
		xkcp_util.c
		commandline.c
		toml.c
		debug.c)
	target_compile_options(test_mon_and_udp PRIVATE -UNDEBUG)
	target_link_libraries(test_mon_and_udp ${link_flag} ${libs})
	add_test(NAME mon_and_udp COMMAND test_mon_and_udp)

	add_executable(test_prop_xkcptun
		test_prop_xkcptun.c
		xkcp_mon.c
		udp_proxy.c
		udp_server.c
		xkcp_sockbuf.c
		fec.c
		ikcp.c
		jwHash.c
		xkcp_auth.c
		xkcp_config.c
		xkcp_util.c
		commandline.c
		toml.c
		debug.c)
	target_compile_options(test_prop_xkcptun PRIVATE -UNDEBUG)
	target_link_libraries(test_prop_xkcptun ${link_flag} ${libs})
	add_test(NAME prop_xkcptun COMMAND test_prop_xkcptun)

	find_program(PYTHON3_EXECUTABLE python3 REQUIRED)
	add_test(
		NAME egress_fallback
		COMMAND ${PYTHON3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_egress_fallback.py --build-dir ${CMAKE_CURRENT_BINARY_DIR}
	)
	add_test(
		NAME invariants
		COMMAND ${PYTHON3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/check_invariants.py
	)

	if(TARGET update_version)
		add_dependencies(test_security update_version)
		add_dependencies(test_mon_and_udp update_version)
		add_dependencies(test_prop_xkcptun update_version)
	endif()
endif()

install(TARGETS xkcp_client xkcp_server xkcp_spy
        RUNTIME DESTINATION bin
)
