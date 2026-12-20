# IP Config Tool (Win32 / Legacy)

Lekkie, natywne narzędzie okienkowe napisane w C/C++ (Win32 API) do szybkiego podglądu i zmiany konfiguracji sieciowej sprawdzone w systemach **Windows XP**, **Windows 7**, **Windows 10**, **Windows 11**.

Projekt powstał z myślą o prostocie, minimalnym rozmiarze pliku wynikowego i braku zewnętrznych zależności (.NET, runtime'y, biblioteki zewnętrzne).

## Funkcje

- Podgląd wykrytych kart sieciowych oraz ich ustawień IPv4 (IP, maska, brama, DNS, status DHCP)
- Zmiana konfiguracji sieciowej za pomocą `netsh` (statyczne IP / DHCP)
- Wbudowany szybki test `ping` dla wpisanego adresu IPv4
- Kopiowanie wybranego adresu IP do schowka
- Zapis logu operacji do pliku tekstowego
- Natywny wygląd kontrolek systemowych dzięki manifestowi `ComCtl32` v6 (`app.rc` / `app.manifest`)

## Porównanie z innymi narzędziami

To **nie** jest zamiennik rozbudowanych menedżerów profili takich jak **NetSetMan** ani dopracowanych narzędzi użytkowych jak **Simple IP Config** — raczej świadomie uproszczona, archiwalno-warsztatowa alternatywa:

- **Środowisko i kompatybilność:** celowane w starsze systemy (Windows XP / Windows 7) i budowane w legacy MinGW/Win32 bez współczesnych zależności.
- **Zakres funkcji:** brak rozbudowanych profili, automatyzacji grup roboczych, drukarek czy wielu kart sieciowych w jednym scenariuszu — nacisk jest na szybkie przełączenie IP, ping i log.
- **Przejrzystość kodu:** mały, czytelny projekt pod Dev-C++ 4.9.9.2 z dołączonym prototypem w PowerShellu (`prototype-ps1/`).

## Środowisko i wymagania

- **IDE / Kompilator:** Dev-C++ 4.9.9.2 (MinGW / GCC 3.4.2)
- **Docelowe systemy:** Windows XP, Windows 7 (może wymagać drobnych korekt na nowszych wersjach ze względu na różnice w wyjściu `netsh`)
- **Uprawnienia:** do zmiany ustawień sieciowych wymagane są uprawnienia administratora

## Kompilacja (Dev-C++ 4.9.9.2)

1. Utwórz projekt Win32 GUI lub otwórz plik `.dev` (zalecana ścieżka bez spacji i znaków specjalnych, np. `C:\Dev\IPConfigTool`).
2. Dodaj do projektu pliki `main.cpp` oraz `app.rc` (z powiązanym `app.manifest`).
3. W **Project → Project Options → Parameters → Linker** dodaj biblioteki:
   ```text
   -liphlpapi -lshell32 -lcomdlg32

## Licencja

Projekt jest udostępniany na licencji MIT – szczegóły znajdują się w pliku [LICENSE](./LICENSE).
