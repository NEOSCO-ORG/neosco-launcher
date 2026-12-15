Unicode true
Name "Neosco Launcher"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Neosco Launcher"
OutFile "..\dist\neosco-launcher-${VERSION}-windows-amd64-setup.exe"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section
  SetOutPath "$INSTDIR"
  File "..\desktop\src-tauri\target\release\neosco-launcher-desktop.exe"
  File /oname=neosco-launcher.exe "..\bin\owned\neosco-launcher-windows-amd64.exe"
  File "..\LICENSE"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Neosco Launcher.lnk" "$INSTDIR\neosco-launcher-desktop.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "DisplayName" "Neosco Launcher"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
SectionEnd

Section "Uninstall"
  Delete "$SMPROGRAMS\Neosco Launcher.lnk"
  Delete "$INSTDIR\neosco-launcher-desktop.exe"
  Delete "$INSTDIR\neosco-launcher.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher"
SectionEnd
