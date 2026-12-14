"""
Автоматизированный мониторинг и реагирование на угрозы.
Мини-версия: 2 источника данных, анализ, реагирование, отчёт, график.
Запуск: python threat_monitor.py
"""
import json
import os
import matplotlib
matplotlib.use("Agg")              # чтобы график сохранялся без окна
import matplotlib.pyplot as plt
import pandas as pd

# ============================================================
# ЭТАП 1. СБОР ДАННЫХ (2 источника)
# ============================================================

def load_suricata_logs(path="suricata_eve.json"):
    """Источник 1: читаем логи Suricata (построчный JSON)."""
    events = []
    if not os.path.exists(path):
        print(f"[!] Файл {path} не найден — используем встроенный пример")
        return get_demo_events()

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events

def get_demo_events():
    """Встроенный пример логов — если файла нет."""
    return [
        {"timestamp": "2024-05-01T10:00:01", "src_ip": "185.220.101.5",
         "event_type": "dns", "dns_query": "malware-c2.example.com"},
        {"timestamp": "2024-05-01T10:00:02", "src_ip": "185.220.101.5",
         "event_type": "dns", "dns_query": "malware-c2.example.com"},
        {"timestamp": "2024-05-01T10:00:03", "src_ip": "185.220.101.5",
         "event_type": "dns", "dns_query": "exfil.example.com"},
        {"timestamp": "2024-05-01T10:00:04", "src_ip": "185.220.101.5",
         "event_type": "dns", "dns_query": "exfil.example.com"},
        {"timestamp": "2024-05-01T10:00:05", "src_ip": "185.220.101.5",
         "event_type": "dns", "dns_query": "exfil.example.com"},
        {"timestamp": "2024-05-01T10:01:10", "src_ip": "8.8.8.8",
         "event_type": "dns", "dns_query": "google.com"},
        {"timestamp": "2024-05-01T10:02:00", "src_ip": "45.155.205.233",
         "event_type": "alert", "alert_signature": "ET SCAN SSH Scan", "alert_severity": 2},
        {"timestamp": "2024-05-01T10:02:05", "src_ip": "45.155.205.233",
         "event_type": "alert", "alert_signature": "ET SCAN SSH Scan", "alert_severity": 1},
    ]

def get_vulns():
    """Источник 2: уязвимости. Пробуем API, при ошибке — демо-данные."""
    try:
        import requests
        api_key = os.getenv("VULNERS_API_KEY")
        if not api_key:
            raise RuntimeError("нет ключа VULNERS_API_KEY")

        resp = requests.post(
            "https://vulners.com/api/v3/search/lucene/",
            json={"query": "cvss:>7", "size": 20},
            headers={"X-Api-Key": api_key},
            timeout=10,
        )
        resp.raise_for_status()
        items = resp.json()["data"]["search"]
        vulns = []
        for it in items:
            src = it["_source"]
            vulns.append({
                "id": src["id"],
                "cvss": src.get("cvss", {}).get("score", 0),
                "title": src.get("title", ""),
            })
        print(f"[Vulners] Получено {len(vulns)} уязвимостей через API")
        return vulns
    except Exception as e:
        print(f"[Vulners] API недоступен ({e}) — берём демо-данные")
        return [
            {"id": "CVE-2021-44228", "cvss": 10.0, "title": "Log4Shell"},
            {"id": "CVE-2022-22965", "cvss": 9.8,  "title": "Spring4Shell"},
            {"id": "CVE-2020-1472",  "cvss": 9.8,  "title": "Zerologon"},
            {"id": "CVE-2019-0708",  "cvss": 9.8,  "title": "BlueKeep"},
            {"id": "CVE-2021-34527", "cvss": 8.8,  "title": "PrintNightmare"},
            {"id": "CVE-2023-0286",  "cvss": 7.4,  "title": "OpenSSL"},
        ]

# ============================================================
# ЭТАП 2. АНАЛИЗ (обычные словари и циклы, без lambda)
# ============================================================

def find_suspicious_dns(events, threshold=3):
    """IP, от которых слишком много DNS-запросов."""
    counters = {}
    for ev in events:
        if ev.get("event_type") == "dns":
            ip = ev["src_ip"]
            counters[ip] = counters.get(ip, 0) + 1

    suspicious = []
    for ip, count in counters.items():
        if count >= threshold:
            suspicious.append({"src_ip": ip, "dns_queries": count})
    suspicious.sort(key=lambda x: x["dns_queries"], reverse=True)
    return suspicious

def find_alerts(events):
    """Группируем IDS-алерты по IP."""
    counters = {}
    for ev in events:
        if ev.get("event_type") == "alert":
            ip = ev["src_ip"]
            if ip not in counters:
                counters[ip] = {"src_ip": ip, "alert_count": 0,
                                "signatures": set(), "min_severity": 99}
            counters[ip]["alert_count"] += 1
            counters[ip]["signatures"].add(ev.get("alert_signature", ""))
            sev = ev.get("alert_severity", 99)
            if sev < counters[ip]["min_severity"]:
                counters[ip]["min_severity"] = sev

    result = []
    for item in counters.values():
        item["signatures"] = ", ".join(item["signatures"])
        result.append(item)
    result.sort(key=lambda x: x["alert_count"], reverse=True)
    return result

def find_critical_vulns(vulns, threshold=8.0):
    """Фильтр уязвимостей по CVSS."""
    critical = [v for v in vulns if v["cvss"] >= threshold]
    critical.sort(key=lambda x: x["cvss"], reverse=True)
    return critical

# ============================================================
# ЭТАП 3. РЕАГИРОВАНИЕ (имитация через print)
# ============================================================

def react(dns_threats, alert_threats, critical_vulns):
    """Имитация блокировки и уведомлений. Просто print — как требует задание."""
    actions = []

    for item in dns_threats:
        msg = f"[BLOCK] IP {item['src_ip']} — частые DNS ({item['dns_queries']} запросов)"
        print(msg)
        actions.append({"type": "block_ip", "target": item["src_ip"],
                        "reason": "частые DNS-запросы"})

    for item in alert_threats:
        if item["min_severity"] <= 2:
            msg = f"[BLOCK] IP {item['src_ip']} — IDS: {item['signatures']}"
            print(msg)
            actions.append({"type": "block_ip", "target": item["src_ip"],
                            "reason": item["signatures"]})

    if critical_vulns:
        msg = (f"[NOTIFY] Найдено {len(critical_vulns)} критичных CVE. "
               f"Топ: {critical_vulns[0]['id']} (CVSS {critical_vulns[0]['cvss']})")
        print(msg)
        actions.append({"type": "notify", "target": "admin",
                        "reason": msg})

    return actions

# ============================================================
# ЭТАП 4. ОТЧЁТ И ГРАФИК
# ============================================================

def save_reports(dns_threats, alert_threats, critical_vulns, actions):
    """Сохраняем report.json и report.csv."""
    report = {
        "summary": {
            "dns_threats": len(dns_threats),
            "alerted_ips": len(alert_threats),
            "critical_vulns": len(critical_vulns),
            "actions": len(actions),
        },
        "dns_threats": dns_threats,
        "alert_threats": alert_threats,
        "critical_vulns": critical_vulns,
        "actions": actions,
    }
    with open("report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("[+] Сохранён report.json")

    df = pd.DataFrame(actions)
    df.to_csv("report.csv", index=False, encoding="utf-8")
    print("[+] Сохранён report.csv")

def make_chart(dns_threats, alert_threats):
    """Топ-5 IP по числу событий -> chart.png."""
    # объединяем данные из двух списков
    totals = {}
    for item in dns_threats:
        totals[item["src_ip"]] = totals.get(item["src_ip"], 0) + item["dns_queries"]
    for item in alert_threats:
        totals[item["src_ip"]] = totals.get(item["src_ip"], 0) + item["alert_count"]

    if not totals:
        print("[!] Нет данных для графика")
        return

    # берём топ-5
    sorted_items = sorted(totals.items(), key=lambda x: x[1], reverse=True)[:5]
    ips = [ip for ip, _ in sorted_items]
    counts = [c for _, c in sorted_items]

    plt.figure(figsize=(8, 5))
    plt.bar(ips, counts, color="#c0392b")
    plt.title("Топ-5 подозрительных IP по числу событий")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество событий")
    plt.xticks(rotation=30, ha="right")
    plt.tight_layout()
    plt.savefig("chart.png", dpi=150)
    plt.close()
    print("[+] Сохранён chart.png")

# ============================================================
# ГЛАВНАЯ ФУНКЦИЯ
# ============================================================

def main():
    print("=== Этап 1: Сбор данных ===")
    events = load_suricata_logs("suricata_eve.json")
    vulns = get_vulns()
    print(f"Событий Suricata: {len(events)}, уязвимостей: {len(vulns)}")

    print("\n=== Этап 2: Анализ ===")
    dns_threats = find_suspicious_dns(events)
    alert_threats = find_alerts(events)
    critical_vulns = find_critical_vulns(vulns)
    print(f"Подозрительных IP по DNS: {len(dns_threats)}")
    print(f"IP с IDS-алертами: {len(alert_threats)}")
    print(f"Критичных уязвимостей (CVSS >= 8): {len(critical_vulns)}")

    print("\n=== Этап 3: Реагирование ===")
    actions = react(dns_threats, alert_threats, critical_vulns)
    print(f"Выполнено действий: {len(actions)}")

    print("\n=== Этап 4: Отчёт и график ===")
    save_reports(dns_threats, alert_threats, critical_vulns, actions)
    make_chart(dns_threats, alert_threats)

    print("\nГотово. Файлы: report.json, report.csv, chart.png")

if __name__ == "__main__":
    main()

