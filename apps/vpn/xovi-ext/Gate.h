// The process gate of _xovi_shouldLoad, kept apart from the xovi entry points so tests can link it.
#pragma once
#include <cstring>

// Only attach to xochitl, not to every process that inherits LD_PRELOAD. A Qt symbol check would not do: this
// library itself pulls QtCore and QtGui into any process, including Qt console tools.
inline bool rmvpnShouldAttach(const char *programName)
{
    return programName && std::strcmp(programName, "xochitl") == 0;
}
