# Rootless Theos toolchain
export THEOS=/var/jb/var/mobile/theos
SHELL := /var/jb/bin/bash

ARCHS = arm64
TARGET = iphone:clang:latest:15.0

DEBUG = 0
FINALPACKAGE = 1
FOR_RELEASE = 1

THEOS_PACKAGE_SCHEME = rootless
THEOS_LEAN_AND_MEAN = 1

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = DARK

DARK_FILES = \
ImGuiDrawView.mm \
AntiBan/AntiBan.mm \
Esp/ImGuiLoad.m \
Esp/JHUIViewControllerDecoupler.m \
Esp/DTTJailbreakDetection.m \
Esp/FTNotificationIndicator.m \
Esp/JHDragView.m \
Esp/JHPP.m \
Esp/LoadView.mm \
IMGUI/imgui.cpp \
IMGUI/imgui_draw.cpp \
IMGUI/imgui_tables.cpp \
IMGUI/imgui_widgets.cpp \
IMGUI/imgui_impl_metal.mm \
hook/hook.c \
hook/mach_excServer.c

DARK_CFLAGS = -fobjc-arc \
-Wall \
-Wno-deprecated-declarations \
-Wno-unused-variable \
-Wno-unused-value \
-Wno-unused-function \
-fvisibility=hidden

DARK_CCFLAGS = -std=c++17 \
-fno-rtti \
-DNDEBUG \
-fvisibility=hidden

DARK_FRAMEWORKS = \
UIKit \
Foundation \
Security \
QuartzCore \
CoreGraphics \
CoreText \
AVFoundation \
Accelerate \
GLKit \
SystemConfiguration \
GameController \
Metal \
MetalKit


DARK_LDFLAGS += JRMemory.framework/JRMemory

include $(THEOS)/makefiles/tweak.mk
