cmake_minimum_required(VERSION 3.16)
project(miclip_purpose VERSION 0.1.4 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

include(GNUInstallDirs)

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Qml)
find_package(KF6CoreAddons REQUIRED)
find_package(KF6Purpose REQUIRED)

add_library(miclip_purpose MODULE
    miclip_purpose.cpp
    miclip_purpose.json
)
set_target_properties(miclip_purpose PROPERTIES PREFIX "")
target_link_libraries(miclip_purpose PRIVATE
    Qt6::Core
    KF6::CoreAddons
    KF6::Purpose
)
install(TARGETS miclip_purpose
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}/qt6/plugins/kf6/purpose"
)
