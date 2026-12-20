# Port Scanner

Port scanner for a host or subnet with service detection. Web interface on localhost.

Two implementations: **Python** (`python/`) and **Rust** single-exe (`rust/`, see Releases).

## Features
- target: IP, DNS name or CIDR subnet (up to /22);
- ports as a list, ranges (`1-1024`) or presets (Top-25, Web, Windows);
- up to 200 parallel threads, progress bar, live log;
- export results to CSV;
- **auto-shutdown**: close the tab - the process terminates itself after ~15 seconds.

## Run

### Python (`python/`)
Pure Python, no dependencies. `Запуск.bat` or double-click `port_scanner.py` - the browser opens at http://localhost:5010.

### Rust (`rust/`)
Download `port_scanner.exe` from Releases (or build with `cargo build --release`) and double-click it - the browser opens at http://localhost:5016. No dependencies, standard library only.

---

# Port Scanner

Сканер портов хоста или подсети с определением сервисов. Веб-интерфейс на localhost.

Две реализации: **Python** (`python/`) и **Rust** одним exe (`rust/`, см. Releases).

## Возможности
- цель: IP, DNS-имя или подсеть CIDR (до /22);
- порты списком, диапазонами (`1-1024`) или пресетами (Top-25, Web, Windows);
- до 200 параллельных потоков, прогресс-бар, живой лог;
- экспорт результатов в CSV;
- **автовыключение**: закрыли вкладку - процесс сам завершается через ~15 секунд.

## Запуск

### Python (`python/`)
Чистый Python, без зависимостей. `Запуск.bat` или двойной клик по `port_scanner.py` - откроется браузер (http://localhost:5010).

### Rust (`rust/`)
Скачайте `port_scanner.exe` из Releases (или сберите `cargo build --release`) и запустите двойным кликом - откроется браузер на http://localhost:5016. Без зависимостей.
