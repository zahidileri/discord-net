#include <windows.h>
#include <stddef.h>
#include <string.h>
#include "windivert.h"

_Static_assert(sizeof(WINDIVERT_ADDRESS) == 80, "address size");
_Static_assert(_Alignof(WINDIVERT_ADDRESS) == 8, "address alignment");
_Static_assert(offsetof(WINDIVERT_ADDRESS, Flow) == 16, "address union");
_Static_assert(sizeof(WINDIVERT_DATA_FLOW) == 64, "flow size");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, EndpointId) == 0, "endpoint offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, ParentEndpointId) == 8, "parent endpoint offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, ProcessId) == 16, "pid offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, LocalAddr) == 20, "local IP offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, RemoteAddr) == 36, "remote IP offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, LocalPort) == 52, "local port offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, RemotePort) == 54, "remote port offset");
_Static_assert(offsetof(WINDIVERT_DATA_FLOW, Protocol) == 56, "protocol offset");

int main(void)
{
    WINDIVERT_ADDRESS address = {0};
    address.Layer = WINDIVERT_LAYER_FLOW;
    address.Event = WINDIVERT_EVENT_FLOW_ESTABLISHED;
    address.Outbound = 1;
    address.Loopback = 1;
    unsigned int flags = 0;
    memcpy(&flags, (const unsigned char *)&address + 8, sizeof(flags));
    return flags == (2u | (1u << 8) | (1u << 17) | (1u << 18)) ? 0 : 1;
}
