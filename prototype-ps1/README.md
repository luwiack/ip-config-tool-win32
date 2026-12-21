# Prototyp PowerShell (`.ps1`)

Ten katalog zawiera wcześniejszy prototyp narzędzia **IP Config Tool**, napisany w języku **PowerShell**.

Skrypt stanowił pierwszą iterację projektu — służył do szybkiego przetestowania koncepcji oraz logiki odczytu i zmiany ustawień sieciowych przed przeniesieniem rozwiązania do natywnej aplikacji okienkowej w **C/C++ (Win32 API)**.

## Dlaczego powstała wersja Win32 (C/C++)?

- Brak zależności od wersji PowerShella oraz polityki wykonywania skryptów (`ExecutionPolicy`)
- Szybsze uruchamianie i lekki, samodzielny plik `.exe`
- Bezpośrednia kompatybilność ze starszymi systemami (**Windows XP** oraz **Windows 7**)

## Status i użycie

- **Status:** ulepszony prototyp PowerShell — zachowuje prosty interfejs i dodaje walidację wejścia, potwierdzenia oraz przywracanie konfiguracji po błędzie.
- **Wymagania:** Windows z PowerShell 5.1+ oraz uprawnienia administratora do modyfikacji konfiguracji sieciowej i VLAN.
- **Uruchomienie:** `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\IP Config Tool.ps1"`
- **Uwaga:** VLAN zależy od właściwości udostępnionej przez sterownik karty, a konfigurację Hyper-V obsługują moduły platformy Hyper-V.
