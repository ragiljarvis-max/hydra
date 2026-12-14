# Android.mk for hev-socks5-tunnel JNI wrapper

MY_LOCAL_PATH := $(call my-dir)

# Include hev-socks5-tunnel
include $(MY_LOCAL_PATH)/hev-socks5-tunnel-src/Android.mk

# Build JNI wrapper
LOCAL_PATH := $(MY_LOCAL_PATH)
include $(CLEAR_VARS)

LOCAL_MODULE := hev-tunnel-jni
LOCAL_SRC_FILES := hev-socks5-tunnel/hev_jni.c
LOCAL_C_INCLUDES := $(LOCAL_PATH)/hev-socks5-tunnel-src/include
LOCAL_SHARED_LIBRARIES := hev-socks5-tunnel
LOCAL_LDLIBS := -llog
LOCAL_LDFLAGS += -Wl,-z,max-page-size=16384
LOCAL_LDFLAGS += -Wl,-z,common-page-size=16384
LOCAL_LDFLAGS += -Wl,--gc-sections -s

include $(BUILD_SHARED_LIBRARY)

# Build SNI-spoofing socket ops (TTL + vmsplice fake send)
LOCAL_PATH := $(MY_LOCAL_PATH)
include $(CLEAR_VARS)

LOCAL_MODULE := slipnet-sockops
LOCAL_SRC_FILES := socket_ops/socket_ops_jni.c
LOCAL_LDLIBS := -llog
LOCAL_LDFLAGS += -Wl,-z,max-page-size=16384
LOCAL_LDFLAGS += -Wl,-z,common-page-size=16384
LOCAL_LDFLAGS += -Wl,--gc-sections -s

include $(BUILD_SHARED_LIBRARY)

# Build the native crash logger.
# Separate module with its own STL: the rest of the JNI code is C and builds
# with APP_STL := none, but this file needs a C++ compiler for the ucontext
# handling. c++_static keeps it self-contained on Android.
LOCAL_PATH := $(MY_LOCAL_PATH)
include $(CLEAR_VARS)

LOCAL_MODULE := hydra-crash
LOCAL_CXX_STL := c++_static
LOCAL_SRC_FILES := native_crash_logger.cpp
LOCAL_CPPFLAGS := -std=c++17 -fno-exceptions -fno-rtti
LOCAL_LDLIBS := -llog
LOCAL_LDFLAGS += -Wl,-z,max-page-size=16384
LOCAL_LDFLAGS += -Wl,-z,common-page-size=16384
LOCAL_LDFLAGS += -Wl,--gc-sections -s

include $(BUILD_SHARED_LIBRARY)
