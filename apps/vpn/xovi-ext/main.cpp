// xovi entry points, same shape as qt-command-executor (rm-xovi-extensions).
#include <QQmlEngine>
#include <dlfcn.h>
#include <cstdio>

#include "RmVpn.h"

extern "C" void _xovi_construct()
{
    qmlRegisterType<RmVpn>("com.rmvpn", 1, 0, "RmVpn");
}

extern "C" char _xovi_shouldLoad()
{
    // Only attach to GUI applications (xochitl), not to every process that inherits LD_PRELOAD.
    if (dlsym(RTLD_DEFAULT, "_Z21qRegisterResourceDataiPKhS0_S0_") == nullptr) {
        std::puts("[rm-vpn]: Not a GUI application. Refusing to load.");
        return 0;
    }
    return 1;
}

extern "C" __attribute__((section(".xovi_info"))) const int EXTENSIONVERSION = 0x00000100;
__attribute__((section(".xovi"))) const char *LINKTABLENAMES = "Ephony\0\0";
__attribute__((section(".xovi"))) const void *LINKTABLEVALUES[] = {(void *)1, (void *)0};
