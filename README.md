# Wi-Fi Analyzer

Wi-Fi airtime analysis: nearby networks, signal strength, channels. Web interface on localhost.

Two implementations: **Python** (`python/`) and **Rust** single-exe (`rust/`, see Releases).

## Features
- network list: SSID, BSSID, security type, signal %, channel;
- 2.4 GHz channel load chart - see which channel to move to;
- automatic scan on open;
- **auto-shutdown**: close the tab - the process terminates itself after ~15 seconds.

## Run

### Python (`python/`)
Pure Python, no dependencies (uses `netsh`). `Запуск.bat` or double-click `wifi_analyzer.py` - the browser opens at http://localhost:5012.

### Rust (`rust/`)
Download `wifi_analyzer.exe` from Releases (or build with `cargo build --release`) and double-click it - the browser opens at http://localhost:5018. No dependencies.

---

# Wi-Fi Analyzer

Анализ Wi-Fi эфира: сети рядом, сила сигнала, каналы. Веб-интерфейс на localhost.

Две реализации: **Python** (`python/`) и **Rust** одним exe (`rust/`, см. Releases).

## Возможности
- список сетей: SSID, BSSID, тип защиты, сигнал %, канал;
- график загруженности каналов 2.4 ГГц - видно, куда переехать;
- автосканирование при открытии;
- **автовыключение**: закрыли вкладку - процесс сам завершается через ~15 секунд.

## Запуск

### Python (`python/`)
Чистый Python, без зависимостей (использует `netsh`). `Запуск.bat` или двойной клик по `wifi_analyzer.py` - откроется браузер (http://localhost:5012).

### Rust (`rust/`)
Скачайте `wifi_analyzer.exe` из Releases (или сберите `cargo build --release`) и запустите двойным кликом - откроется браузер на http://localhost:5018. Без зависимостей.
