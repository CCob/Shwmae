# ShwmaeHook

`ShwmaeHook` is a native x64 instrumentation DLL for `NgcCtnrSvc`. It hooks the
public-PDB symbols for opening, importing, creating, authenticating, and closing
containers in `NgcIsoCtnr.dll` using MinHook.

The authentication RPC contains an opaque context handle rather than a container
GUID. The open/close hooks maintain the required context-to-GUID mapping. After a
successful protector authentication, the DLL duplicates the returned transaction
ticket and writes a tab-separated lowercase GUID, reusable cache ticket, and
duplicated transaction ticket to the configured local named pipe. Tickets are
formatted as 16-digit hexadecimal values. The duplicated transaction ticket
remains in NgcIso; no authentication data is transmitted.

Build the library with Visual Studio MSBuild:

```powershell
& "$env:ProgramFiles\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  .\ShwmaeHook\ShwmaeHook.vcxproj /t:Restore,Build `
  /p:Configuration=Release /p:Platform=x64
```

The DLL exports `ShwmaeHookInstall`, `ShwmaeHookUninstall`, and
`ShwmaeHookGetLastError`. The install export takes a pointer to
`HookConfiguration`; its `PipeName` member points to a null-terminated UTF-16
string. The six RVAs must come from the matching `NgcIsoCtnr.pdb`. The hook also
tracks contexts created through `c_NgcIsoAddExistingContainer` and
`c_NgcIsoAddNewContainer`. The exports use the Microsoft x64 calling convention.

The project statically links the compiler and C++ runtimes while importing the
Universal CRT supplied by Windows 10, which is the minimum platform. The hook
controller disables every detour, waits for active detour calls and the
publisher thread to finish, calls `FreeLibrary`, and verifies that the DLL has
disappeared from the service's module list.

This implementation cannot instrument an ARM64 `NgcCtnrSvc` process.
