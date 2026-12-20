# Prototyp PowerShell (`.ps1`)

Ten katalog zawiera wcześniejszy prototyp narzędzia **IP Config Tool**, napisany w języku **PowerShell**.

Skrypt stanowił pierwszą iterację projektu — służył do szybkiego przetestowania koncepcji oraz logiki odczytu i zmiany ustawień sieciowych przed przeniesieniem rozwiązania do natywnej aplikacji okienkowej w **C/C++ (Win32 API)**.

## Dlaczego powstała wersja Win32 (C/C++)?

- Brak zależności od wersji PowerShella oraz polityki wykonywania skryptów (`ExecutionPolicy`)
- Szybsze uruchamianie i lekki, samodzielny plik `.exe`
- Bezpośrednia kompatybilność ze starszymi systemami (**Windows XP** oraz **Windows 7**)

## Status i użycie

- **Status:** archiwalny / nie jest już rozwijany (aktywna wersja znajduje się w głównym katalogu repozytorium).
- **Wymagania:** Windows z PowerShellem oraz uprawnienia administratora do modyfikacji konfiguracji sieciowej.
- **Uruchomienie:** przed odpaleniem na nowszych systemach przejrzyj zawartość skryptu i dostosuj go do własnego środowiska (w razie potrzeby uruchom z obejściem polityki wykonywania: `powershell -ExecutionPolicy Bypass -File .\ip-config-tool.ps1`).