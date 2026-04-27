# Команды и аргументы CLI

Документ описывает все поддерживаемые флаги/аргументы CLI и их назначение.

## Кратко о синтаксисе
```text
# Windows (PowerShell)
.\target_exec.exe --interface "\\Device\\NPF_{GUID}" [options]
.\target_exec.exe --list-interfaces

# Linux/macOS (bash)
./target_exec --interface "eth0" [options]
./target_exec --list-interfaces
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
.\target_exec.exe --list-interfaces
```
```text
./target_exec --list-interfaces
```

### Захват TCP трафика, 10 пакетов
```text
.\target_exec.exe --interface "\\Device\\NPF_{GUID}" --protocol tcp --count 10
```
```text
./target_exec --interface "eth0" --protocol tcp --count 10
```

### Фильтр по IP и порту
```text
.\target_exec.exe --interface "\\Device\\NPF_{GUID}" --src-ip 192.168.0.10 --dst-port 443
```
```text
./target_exec --interface "eth0" --src-ip 192.168.0.10 --dst-port 443
```

### Payload в ASCII, ограничить длину
```text
.\target_exec.exe --interface "\\Device\\NPF_{GUID}" --payload ascii --payload-len 128
```
```text
./target_exec --interface "eth0" --payload ascii --payload-len 128
```

### Экспорт в TXT и CSV
```text
.\target_exec.exe --interface "\\Device\\NPF_{GUID}" --export stats.txt --export-csv stats.csv
```
```text
./target_exec --interface "eth0" --export stats.txt --export-csv stats.csv
```

## Тест всех команд и опций (Windows, PowerShell)
Используй конкретный GUID из вывода `--list-interfaces`:
```text
$iface = "\\Device\\NPF_{54CF8FB3-4944-437E-A8A5-8DACD726A492}"

# Справка
.\target_exec.exe --help

# Список интерфейсов
.\target_exec.exe --list-interfaces

# Базовый запуск (без фильтров)
.\target_exec.exe --interface "$iface" --count 5

# Фильтр по протоколу
.\target_exec.exe --interface "$iface" --protocol tcp --count 5
.\target_exec.exe --interface "$iface" --protocol udp --count 5
.\target_exec.exe --interface "$iface" --protocol icmp --count 5

# Фильтры по IP
.\target_exec.exe --interface "$iface" --src-ip 192.168.0.10 --count 5
.\target_exec.exe --interface "$iface" --dst-ip 8.8.8.8 --count 5

# Фильтры по портам
.\target_exec.exe --interface "$iface" --src-port 443 --count 5
.\target_exec.exe --interface "$iface" --dst-port 443 --count 5

# Комбинированный фильтр
.\target_exec.exe --interface "$iface" --protocol tcp --src-ip 192.168.0.10 --dst-port 443 --count 5

# Payload режимы
.\target_exec.exe --interface "$iface" --payload hex --payload-len 64 --count 5
.\target_exec.exe --interface "$iface" --payload ascii --payload-len 64 --count 5
.\target_exec.exe --interface "$iface" --payload none --count 5

# Управление захватом
.\target_exec.exe --interface "$iface" --timeout 2000 --snaplen 1024 --count 5
.\target_exec.exe --interface "$iface" --no-promisc --count 5

# Экспорт (TXT и CSV)
.\target_exec.exe --interface "$iface" --export stats.txt --count 5
.\target_exec.exe --interface "$iface" --export-csv stats.csv --count 5
.\target_exec.exe --interface "$iface" --export stats.txt --export-csv stats.csv --count 5
```

## Важные замечания
- Для ICMP параметры `--src-port` и `--dst-port` игнорируются.
- Для захвата нужны права администратора/root.
- Утилита предназначена только для анализа собственного трафика или сети с разрешением на мониторинг.
- На Windows указывай полный путь интерфейса из `--list-interfaces`, например `\\Device\\NPF_{GUID}` (включая префикс и фигурные скобки).
