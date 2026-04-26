# Packet Sniffer (MVP 1.0)

CLI‑сниффер пакетов на C++ (libpcap/Npcap). Умеет читать Ethernet/IPv4/TCP/UDP/ICMP, фильтровать трафик, показывать полезную нагрузку и сохранять захват в файл.

## Краткая суть проекта
- Захват сетевых пакетов с выбранного интерфейса.
- Фильтры по IP/портам/протоколам.
- Вывод в консоль и экспорт в `.pcap`/`.csv`/`.txt`.

## Сборка

### Требования
- Компилятор C++20 (MSVC или MinGW‑w64).
- CMake.
- Права администратора/root для запуска захвата.
- Windows: установлен Npcap + Npcap SDK (переменная `NPCAP_SDK`).
- Linux: пакет `libpcap-dev`.

### Универсальная схема (build/target_exec)
> Если CMake ругается на `nmake`, значит не активирован MSVC toolchain. В этом случае используй MinGW или запусти сборку из VS Developer Prompt.

#### Windows (PowerShell)
```powershell
cmake -S . -B build
cmake --build build
```

#### Linux (bash)
```bash
cmake -S . -B build
cmake --build build
```

## Пример запуска

### Windows (PowerShell от имени администратора)
1) Показать интерфейсы:
```powershell
.\build\target_exec.exe --list
```
2) Выбрать интерфейс из списка и запустить захват 10 TCP пакетов:
```powershell
.\build\target_exec.exe --iface "\Device\NPF_{YOUR_GUID}" --proto tcp --count 10
```

### Linux (с sudo)
```bash
sudo ./build/target_exec --list
sudo ./build/target_exec --iface "eth0" --proto tcp --count 10
```

## Сторонние библиотеки
- **Npcap** (Windows) — драйвер и SDK, совместимый с WinPcap API.
- **libpcap** (Linux) — библиотека захвата пакетов.

Для полного списка аргументов CLI см. `COMMANDS.md`.
