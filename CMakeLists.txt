cmake_minimum_required(VERSION 3.28)
project(pe_view)


add_definitions(-DUNICODE -D_UNICODE)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(SOURCES
        main.cpp
)

set(CXX_MODULE_SOURCES
        raii.ixx
        file.ixx
        read_pe.ixx
)

add_executable(pe_view ${SOURCES})

target_sources(pe_view
        PUBLIC FILE_SET CXX_MODULES FILES
        ${CXX_MODULE_SOURCES})

target_compile_features(pe_view PRIVATE cxx_std_20)

target_precompile_headers(pe_view PRIVATE pch.h)

