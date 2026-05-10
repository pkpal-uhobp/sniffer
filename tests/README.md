# Тесты

Этот каталог содержит unit-тесты и небольшие сценарные программы.

## Сборка

Из корня проекта:

```bash
cmake -S . -B build
cmake --build build
```

## Запуск unit-тестов

```bash
ctest --test-dir build --output-on-failure
```

Или запуск бинарника напрямую:

```bash
./build/tests/unit_tests
```

## Запуск сценариев

```bash
./build/tests/scenarios/scenario_cli
./build/tests/scenarios/scenario_packets
./build/tests/scenarios/scenario_stats
./build/tests/scenarios/scenario_export
```

## Windows/CLion (cmake-build-debug)

Используй каталог сборки, созданный CLion (Ninja):

```powershell
cmake --build .\cmake-build-debug --target unit_tests
ctest --test-dir .\cmake-build-debug --output-on-failure
```

Или запуск тестового бинарника напрямую:

```powershell
.\cmake-build-debug\tests\unit_tests.exe
```
