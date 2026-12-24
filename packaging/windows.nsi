Unicode true
!include LogicLib.nsh
Name "Neosco Launcher"
Icon "..\desktop\src-tauri\icons\icon.ico"
UninstallIcon "..\desktop\src-tauri\icons\icon.ico"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Neosco Launcher"
OutFile "..\dist\neosco-launcher-${VERSION}-windows-amd64-setup.exe"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

# Check both existing images before changing any files or registration.
# OPEN_EXISTING with exclusive write access never truncates the image.
!macro CheckImage name
  ${If} ${FileExists} "$INSTDIR\${name}"
    System::Call 'kernel32::CreateFileW(w "$INSTDIR\${name}", i 0x40000000, i 0, p 0, i 3, i 0, p 0) p.r0'
    StrCmp $0 -1 busy
    System::Call 'kernel32::CloseHandle(p r0)'
  ${EndIf}
!macroend

!macro RequireClosed
  !insertmacro CheckImage "neosco-launcher-desktop.exe"
  !insertmacro CheckImage "neosco-launcher.exe"
  Goto ready
  busy:
    MessageBox MB_ICONSTOP|MB_OK "Close Neosco Launcher and stop its engine before continuing. Check file permissions if both are already stopped." /SD IDOK
    SetErrorLevel 2
    Quit
  ready:
!macroend

Section
  !insertmacro RequireClosed
  ClearErrors
  SetOutPath "$INSTDIR"
  File "..\desktop\src-tauri\target\release\neosco-launcher-desktop.exe"
  IfErrors busy
  File /oname=neosco-launcher.exe "..\bin\owned\neosco-launcher-windows-amd64.exe"
  IfErrors busy
  File "..\LICENSE"
  IfErrors busy
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Neosco Launcher.lnk" "$INSTDIR\neosco-launcher-desktop.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "DisplayName" "Neosco Launcher"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "DisplayIcon" "$INSTDIR\neosco-launcher-desktop.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "Publisher" "Neosco"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "NoModify" 1
  WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "NoRepair" 1
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
SectionEnd

Section "Uninstall"
  !insertmacro RequireClosed
  ClearErrors
  Delete "$INSTDIR\neosco-launcher.exe"
  IfErrors busy
  Delete "$INSTDIR\neosco-launcher-desktop.exe"
  IfErrors busy
  Delete "$SMPROGRAMS\Neosco Launcher.lnk"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher"
SectionEnd
