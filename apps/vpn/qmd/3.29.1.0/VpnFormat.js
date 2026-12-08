// Text formatting shared by the quick settings tile and the Settings → VPN page.
.pragma library

function ageText(secs) {
    if (secs < 60)
        return qsTr("%1 s").arg(secs);
    if (secs < 3600)
        return qsTr("%1 min").arg(Math.floor(secs / 60));
    return qsTr("%1 h").arg(Math.floor(secs / 3600));
}

function bytesText(n) {
    if (n < 1024)
        return qsTr("%1 B").arg(n);
    if (n < 1048576)
        return qsTr("%1 KiB").arg((n / 1024).toFixed(1));
    return qsTr("%1 MiB").arg((n / 1048576).toFixed(1));
}
