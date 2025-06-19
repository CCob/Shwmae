# NgcIso ABI generator

`Build-NgcIsoAbi.ps1` builds the runtime operation-to-opnum map from historical
NgcIso images and the ARM64/AMD64 NgcSvc ticket-cache table RVA maps. It obtains image
metadata from Winbindex and resolves matching public symbols from Microsoft's
symbol server. The native host's installed `ngcsvc.dll` is also included when
Winbindex has not indexed that build yet.

The versions are searched by ABI boundary rather than downloaded exhaustively.
The oldest and newest layouts are compared, then the first layout change is
found by bisection. The process repeats after each change.

```powershell
.\tools\NgcIsoAbi\Build-NgcIsoAbi.ps1
```

The NgcIso RPC interface is architecture-independent. NgcSvc data RVAs are not,
so cache-table entries include their architecture.

The default output is `Shwmae\NgcIsoAbi.json`. It contains NgcIso version lists,
operation maps, feature flags, and architecture-qualified NgcSvc cache-table
RVAs. Downloaded binaries, PDBs, hashes, and other generator state stay under
`%LOCALAPPDATA%\Shwmae\NgcIsoAbiBuilder`.

The build also copies the generator beside `Shwmae.exe` as
`Update-NgcIsoAbi.ps1`. From a deployed directory it updates the adjacent ABI
file, so a local host can be refreshed with:

```powershell
.\Update-NgcIsoAbi.ps1
```

Use `-OutputPath` to target a different ABI file.

The script requires the x64 Debugging Tools for Windows copy of `dbghelp.dll`.
Use `-DbgHelpPath` if the Windows SDK is installed in a non-default location.

The bisection relies on the RPC layouts changing monotonically over the ordered
file versions. If Microsoft ever changes a layout and later restores an exact
earlier layout, run an exhaustive audit before assigning the intervening
versions.
