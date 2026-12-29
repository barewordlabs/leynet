"""Architecture checks shared by native package and SDK qualification."""
import ctypes
from pathlib import Path
import platform
import subprocess

import package


def executable_here(target):
    here = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    machine = platform.machine().lower()
    processor = {"arm64": "aarch64", "amd64": "x86_64"}.get(machine, machine)
    return (package.system(target), target.split("-")[0]) == (here, processor)


def host_cpu(system):
    # platform.machine() alone can describe the translated Python process.
    if system == "Windows":
        process, native = ctypes.c_ushort(), ctypes.c_ushort()
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = ctypes.c_void_p
        probe = kernel.IsWow64Process2
        probe.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort))
        if not probe(kernel.GetCurrentProcess(), ctypes.byref(process), ctypes.byref(native)):
            raise ctypes.WinError(ctypes.get_last_error())
        return {0x8664: "x86_64", 0xAA64: "aarch64"}.get(native.value)
    if system == "Darwin":
        # hw.cputype can be virtualized by Rosetta. Translated processes
        # report sysctl.proc_translated=1. Intel kernels may lack that key.
        value = subprocess.check_output(["/usr/sbin/sysctl", "-in", "sysctl.proc_translated"],
                                        text=True, timeout=10).strip()
        if value not in ("", "0"):
            return None
        cpu = subprocess.check_output(["/usr/sbin/sysctl", "-n", "hw.cputype"],
                                      text=True, timeout=10).strip()
        return {"16777228": "aarch64", "16777223": "x86_64"}.get(cpu)
    if system == "Linux":
        lines = Path("/proc/cpuinfo").read_text().splitlines()
        fields = {line.partition(":")[0].strip() for line in lines}
        if "vendor_id" in fields and "flags" in fields:
            # Translated Linux guests can virtualize both uname and cpuinfo.
            if any(key.strip() == "vendor_id" and value.strip() == "VirtualApple"
                   for key, _, value in (line.partition(":") for line in lines)):
                return None
            return "x86_64"
        if "CPU architecture" in fields and "Features" in fields:
            return "aarch64"
    return None
