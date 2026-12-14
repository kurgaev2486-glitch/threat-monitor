# Threat Monitor — мини-версия

## Запуск
pip install requests pandas matplotlib
python threat_monitor.py

## Что делает
1. **Сбор:** читает логи Suricata (`suricata_eve.json`), запрашивает уязвимости у Vulners API
   (без ключа — берёт демо-данные).
2. **Анализ:** ищет IP с частыми DNS (≥3), группирует IDS-алерты, фильтрует CVE с CVSS ≥ 8.
3. **Реагирование:** имитирует блокировку подозрительных IP и уведомление админа (print).
4. **Отчётность:** сохраняет `report.json`, `report.csv` и график `chart.png` (топ-5 IP).

## Требования
Python 3.8+, `requests`, `pandas`, `matplotlib`.
