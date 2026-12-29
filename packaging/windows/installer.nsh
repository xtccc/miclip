!macro customInstall
  WriteRegStr HKCU "Software\Classes\AllFilesystemObjects\shell\MiClipSend" "MUIVerb" "发送到手机 (MiClip)"
  WriteRegStr HKCU "Software\Classes\AllFilesystemObjects\shell\MiClipSend" "Icon" "$INSTDIR\MiClip.exe,0"
  WriteRegStr HKCU "Software\Classes\AllFilesystemObjects\shell\MiClipSend\command" "" '"$INSTDIR\MiClip.exe" --send-files "%1"'
!macroend

!macro customUnInstall
  DeleteRegKey HKCU "Software\Classes\AllFilesystemObjects\shell\MiClipSend"
!macroend
