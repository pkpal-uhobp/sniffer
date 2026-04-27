# Traffic Analyzer (MVP)

Легковесная CLI-утилита для пассивного перехвата и анализа сетевого трафика в реальном времени. Подходит для базовой диагностики сети, учебного изучения пакетов и мониторинга собственного трафика.

**Важно:** утилита предназначена **только** для анализа собственного трафика или сети, где у пользователя есть разрешение на мониторинг. Любые активные действия (инъекция/модификация трафика, обход защиты, скрытый сбор данных) не поддерживаются.

## Возможности
- Разбор Ethernet / IPv4 / TCP / UDP / ICMP
- Фильтрация по протоколу, IP-адресам и портам (источник/назначение)
- Вывод payload в Hex/ASCII (по запросу)
- Статистика в реальном времени + итоговый отчет при завершении
- Экспорт отчетов в TXT и CSV

## Сборка

### Требования
- Компилятор C++20 (MSVC или MinGW-w64)
- CMake
- Права администратора/root для запуска захвата
- Windows: установлен Npcap + Npcap SDK
- Linux: пакет `libpcap-dev`

### Windows (MSVC)
```powershell
cmake -S . -B build -G "NMake Makefiles"
cmake --build build
```

### Windows (MinGW)
```powershell
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build
```

### Linux (bash)
```bash
cmake -S . -B build
cmake --build build
```

## Пример запуска

### Windows (PowerShell от имени администратора)
```powershell
.\build\target_exec.exe --list-interfaces
.\build\target_exec.exe --interface "\Device\NPF_{GUID}" --protocol tcp --payload hex --count 10
```

### Linux (с sudo)
```bash
sudo ./build/target_exec --list-interfaces
sudo ./build/target_exec --interface "eth0" --protocol udp --payload ascii --count 10
```

## Сторонние библиотеки
- Npcap/WinPcap (Windows)
- libpcap (Linux/macOS)

Полный список параметров CLI см. в `COMMANDS.md`.
