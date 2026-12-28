Unicode true
!include LogicLib.nsh
!include FileFunc.nsh
Name "Neosco Launcher"
Icon "..\desktop\src-tauri\icons\icon.ico"
UninstallIcon "..\desktop\src-tauri\icons\icon.ico"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Neosco Launcher"
OutFile "..\dist\neosco-launcher-${VERSION}-windows-amd64-setup.exe"
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Var WaitAttempts
Var RelaunchAfter

Function .onInit
  StrCpy $WaitAttempts 5
  StrCpy $RelaunchAfter 0
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/WAIT" $1
  ${IfNot} ${Errors}
    StrCpy $WaitAttempts 75
  ${EndIf}
  ClearErrors
  ${GetOptions} $0 "/RELAUNCH" $1
  ${IfNot} ${Errors}
    StrCpy $RelaunchAfter 1
  ${EndIf}
FunctionEnd

# Check both existing images before changing any files or registration.
# OPEN_EXISTING with exclusive write access never truncates the image.
!macro CheckImage name attempts
  ${If} ${FileExists} "$INSTDIR\${name}"
    StrCpy $0 -1
    ${For} $1 1 ${attempts}
      System::Call 'kernel32::CreateFileW(w "$INSTDIR\${name}", i 0x40000000, i 0, p 0, i 3, i 0, p 0) p.r0'
      ${If} $0 != -1
        System::Call 'kernel32::CloseHandle(p r0)'
        ${ExitFor}
      ${EndIf}
      ${If} $1 < ${attempts}
        Sleep 200
      ${EndIf}
    ${Next}
    StrCmp $0 -1 busy
  ${EndIf}
!macroend

!macro RequireClosed attempts
  !insertmacro CheckImage "neosco-launcher-desktop.exe" ${attempts}
  !insertmacro CheckImage "neosco-launcher.exe" ${attempts}
  Goto ready
  busy:
    MessageBox MB_ICONSTOP|MB_OK "Close Neosco Launcher and stop its engine before continuing. Check file permissions if both are already stopped." /SD IDOK
    SetErrorLevel 2
    Quit
  ready:
!macroend

Section
  !insertmacro RequireClosed $WaitAttempts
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
  ${If} $RelaunchAfter == 1
    Exec '"$INSTDIR\neosco-launcher-desktop.exe"'
  ${EndIf}
SectionEnd

Section "Uninstall"
  !insertmacro RequireClosed 5
  ClearErrors
  Delete "$INSTDIR\neosco-launcher.exe"
  IfErrors busy
  Delete "$INSTDIR\neosco-launcher-desktop.exe"
  IfErrors busy
  Delete "$SMPROGRAMS\Neosco Launcher.lnk"
  Delete "$INSTDIR\LICENSE"
  ${For} $1 1 25
    ClearErrors
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
    ${IfNot} ${Errors}
      ${ExitFor}
    ${EndIf}
    ${If} $1 < 25
      Sleep 200
    ${EndIf}
  ${Next}
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\NeoscoLauncher"
SectionEnd
