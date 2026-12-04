THEOS_DEVICE_IP ?=
TARGET := iphone:clang:latest:15.0
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := gk_bypass

gk_bypass_FILES := gk_bypass.mm fishhook.c
gk_bypass_FRAMEWORKS := Foundation AudioToolbox
gk_bypass_LDFLAGS := -install_name @rpath/gk_bypass.dylib \
                     -Wl,-undefined,dynamic_lookup

include $(THEOS_MAKE_PATH)/tweak.mk
