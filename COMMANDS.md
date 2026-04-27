# Команды и аргументы CLI

Документ описывает все поддерживаемые флаги/аргументы CLI и их назначение.

## Кратко о синтаксисе
```text
# Windows (PowerShell)
.\build\target_exec.exe --interface <name> [options]
.\build\target_exec.exe --list-interfaces

# Linux/macOS (bash)
./build/target_exec --interface <name> [options]
./build/target_exec --list-interfaces
```

- `--list-interfaces` работает без других параметров (печатает список интерфейсов).
- Для захвата нужен `--interface` (имя интерфейса из `--list-interfaces`).
- `--export` и `--export-csv` принимают путь к файлу.

## Полный список опций

### Справка
- `--help`, `-h`
  - Печатает справку и завершает работу.

### Выбор интерфейса
- `--list-interfaces`
  - Печатает список доступных интерфейсов.
- `--interface <name>`
  - Имя интерфейса захвата.
  - Windows: `\Device\NPF_{GUID}`
  - Linux: `eth0`, `wlan0`

### Фильтры
- `--protocol <tcp|udp|icmp>`
  - Фильтр по протоколу.
- `--src-ip <addr>`
  - Фильтр по IP-адресу источника.
- `--dst-ip <addr>`
  - Фильтр по IP-адресу назначения.
- `--src-port <n>`
  - Фильтр по порту источника (0..65535).
- `--dst-port <n>`
  - Фильтр по порту назначения (0..65535).

### Вывод payload
- `--payload <hex|ascii|none>`
  - Режим отображения полезной нагрузки.
- `--payload-len <n>`
  - Максимум байт payload для вывода.
  - По умолчанию: `128`.

### Экспорт
- `--export <file.txt>`
  - Экспорт отчета в TXT.
- `--export-csv <file.csv>`
  - Экспорт отчета в CSV.
  - Файлы содержат логи пакетов и итоговую статистику.

### Управление захватом
- `--count <n>`
  - Остановиться после N пакетов.
  - По умолчанию: без ограничения.
- `--snaplen <n>`
  - Размер среза захвата.
  - По умолчанию: `65535`.
- `--timeout <ms>`
  - Таймаут захвата в миллисекундах.
  - По умолчанию: `1000`.
- `--no-promisc`
  - Отключить promiscuous mode.
  - По умолчанию promiscuous mode включен.

## Типовые сценарии

### Показать интерфейсы
```text
.\build\target_exec.exe --list-interfaces
```
```text
./build/target_exec --list-interfaces
```

### Захват TCP трафика, 10 пакетов
```text
.\build\target_exec.exe --interface <name> --protocol tcp --count 10
```
```text
./build/target_exec --interface <name> --protocol tcp --count 10
```

### Фильтр по IP и порту
```text
.\build\target_exec.exe --interface <name> --src-ip 192.168.0.10 --dst-port 443
```
```text
./build/target_exec --interface <name> --src-ip 192.168.0.10 --dst-port 443
```

### Payload в ASCII, ограничить длину
```text
.\build\target_exec.exe --interface <name> --payload ascii --payload-len 128
```
```text
./build/target_exec --interface <name> --payload ascii --payload-len 128
```

### Экспорт в TXT и CSV
```text
.\build\target_exec.exe --interface <name> --export stats.txt --export-csv stats.csv
```
```text
./build/target_exec --interface <name> --export stats.txt --export-csv stats.csv
```

## Важные замечания
- Для ICMP параметры `--src-port` и `--dst-port` игнорируются.
- Для захвата нужны права администратора/root.
- Утилита предназначена только для анализа собственного трафика или сети с разрешением на мониторинг.
