# Port Scanner

Port scanner for a host or subnet with service detection. Web interface on localhost, pure Python with no dependencies.

## Features
- target: IP, DNS name or CIDR subnet (up to /22);
- ports as a list, ranges (`1-1024`) or presets (Top-25, Web, Windows);
- up to 200 parallel threads, progress bar, live log;
- export results to CSV;
- **auto-shutdown**: close the tab — the process terminates itself after ~15 seconds.

## Run
`Запуск.bat` or double-click `port_scanner.py` → the browser opens (http://localhost:5010).

---

# Port Scanner

Сканер портов хоста или подсети с определением сервисов. Веб-интерфейс на localhost, чистый Python без зависимостей.

## Возможности
- цель: IP, DNS-имя или подсеть CIDR (до /22);
- порты списком, диапазонами (`1-1024`) или пресетами (Top-25, Веб, Windows);
- до 200 параллельных потоков, прогресс-бар, живой лог;
- экспорт результатов в CSV;
- **автовыключение**: закрыли вкладку — процесс сам завершается через ~15 секунд.

## Запуск
`Запуск.bat` или двойной клик по `port_scanner.py` → откроется браузер (http://localhost:5010).
