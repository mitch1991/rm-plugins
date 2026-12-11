// xovi entry points, same shape as qt-command-executor (rm-xovi-extensions).
#include <QQmlEngine>
#include <cerrno>
#include <cstring>

#include "RmVpn.h"

extern "C" void _xovi_construct()
{
    qmlRegisterType<RmVpn>("com.rmvpn", 1, 0, "RmVpn");
}

extern "C" char _xovi_shouldLoad()
{
    // Only attach to xochitl, not to every process that inherits LD_PRELOAD. A Qt symbol check would not do: this
    // library itself pulls QtCore and QtGui into any process, including Qt console tools.
    if (std::strcmp(program_invocation_short_name, "xochitl") != 0) {
        // Stay silent: xochitl's child CLIs (e.g. the userauth one) inherit LD_PRELOAD and their stdout is parsed as
        // JSON, so any output here breaks sign-in and sync.
        return 0;
    }
    return 1;
}

extern "C" __attribute__((section(".xovi_info"))) const int EXTENSIONVERSION = 0x00000100;
__attribute__((section(".xovi"))) const char *LINKTABLENAMES = "Ephony\0\0";
__attribute__((section(".xovi"))) const void *LINKTABLEVALUES[] = {(void *)1, (void *)0};
