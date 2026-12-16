; Хуки установщика smoky (NSIS, собирает tauri build).
; После установки — пункт «Проверить в smoky» в меню проводника на языке
; установщика; перед удалением — убрать его. Сам пункт пишет smoky.exe
; (ключи в HKCU\Software\Classes), чтобы установщик и переключатель в
; программе делали одно и то же.
; Перед удалением снимается и задание проверки по расписанию: оно
; запускает smoky.exe из папки установки. Деинсталлятор работает с правами
; администратора; нет задания — schtasks просто вернёт ошибку.

!macro NSIS_HOOK_POSTINSTALL
  StrCpy $0 "en"
  StrCmp $LANGUAGE 1049 0 +2
    StrCpy $0 "ru"
  ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --register-shell $0'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --unregister-shell'
  nsExec::Exec 'schtasks.exe /Delete /TN "\smoky\Scheduled check" /F'
  Pop $0
!macroend
