// xovi entry points, same shape as qt-command-executor (rm-xovi-extensions).
#include <QQmlEngine>
#include <cerrno>
#include <cstdio>

#include "Gate.h"
#include "RmVpn.h"

extern "C" void _xovi_construct()
{
    qmlRegisterType<RmVpn>("com.rmvpn", 1, 0, "RmVpn");
}

extern "C" char _xovi_shouldLoad()
{
    if (!rmvpnShouldAttach(program_invocation_short_name)) {
        // stderr, never stdout: xochitl's child CLIs (e.g. the userauth one) inherit LD_PRELOAD and their stdout is
        // parsed as JSON, so any output there breaks sign-in and sync.
        std::fputs("[rm-vpn]: Not xochitl. Refusing to load.\n", stderr);
        return 0;
    }
    return 1;
}

extern "C" __attribute__((section(".xovi_info"))) const int EXTENSIONVERSION = 0x00000100;
__attribute__((section(".xovi"))) const char *LINKTABLENAMES = "Ephony\0\0";
__attribute__((section(".xovi"))) const void *LINKTABLEVALUES[] = {(void *)1, (void *)0};
