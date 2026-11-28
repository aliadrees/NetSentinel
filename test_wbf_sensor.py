import ctypes
from ctypes import wintypes

winbio = ctypes.WinDLL("winbio.dll")

handle = ctypes.c_size_t()

open_session = winbio.WinBioOpenSession
open_session.argtypes = [
    wintypes.ULONG, wintypes.ULONG, wintypes.ULONG,
    ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)
]
open_session.restype = ctypes.c_long

hr = open_session(8, 1, 0, None, 0, None, ctypes.byref(handle))
print("OpenSession HRESULT:", hex(hr & 0xFFFFFFFF))

if hr != 0:
    raise SystemExit("Could not open Windows biometric session")

try:
    unit = wintypes.ULONG()

    locate = winbio.WinBioLocateSensor
    locate.argtypes = [
        ctypes.c_size_t,
        ctypes.POINTER(wintypes.ULONG)
    ]
    locate.restype = ctypes.c_long

    print("Touch your fingerprint sensor now...")
    hr = locate(handle, ctypes.byref(unit))

    print("LocateSensor HRESULT:", hex(hr & 0xFFFFFFFF))

    if hr == 0:
        print("SUCCESS: Windows detected the sensor touch!")
        print("Biometric Unit ID:", unit.value)
    else:
        print("FAILED: Windows could not locate the sensor.")

finally:
    close = winbio.WinBioCloseSession
    close.argtypes = [ctypes.c_size_t]
    close.restype = ctypes.c_long
    close(handle)
