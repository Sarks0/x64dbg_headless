// Debuggee for the plugin_compat test: a few recognisable strings and a short
// life, so findall and strref have something to report.
#include <windows.h>

static const char marker[] = "plugin-compat-marker";

int main()
{
    OutputDebugStringA(marker);
    Sleep(50);
    return 0;
}
