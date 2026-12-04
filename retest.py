"""Повторная проверка устранения находки F-01 по фактическому состоянию, а не по статусу заявки.

Для каждого пункта рекомендации проверяется состояние в папке after и сравнивается с папкой before.
Вердикт по пункту: Устранено, Частично устранено, Не устранено.
Статус заявки используется только для сравнения: расхождение между заявкой и фактом выводится отдельно.
Результат: retest_report.md.
"""
import configparser
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).parent
ADMIN = {"db_admin", "create role", "drop", "superuser"}
SECRET_PREFIXES = ("${vault:", "${secret:", "file:", "env:")
REMEDIATION_START = "2026-04-20"


def read_csv(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def config(folder):
    cfg = configparser.ConfigParser()
    cfg.read(Path(folder) / "app.ini", encoding="utf-8")
    return cfg["database"]


def check_point1(folder):
    account = config(folder)["db_user"]
    left = [g["grant_name"] for g in read_csv(Path(folder) / "db_grants.csv")
            if g["grantee"] == account and g["grant_name"].lower() in ADMIN]
    if not left:
        return "Устранено", "Избыточных прав у учетной записи приложения нет"
    before_n = len([g for g in read_csv(ROOT / "before" / "db_grants.csv")
                    if g["grantee"] == account and g["grant_name"].lower() in ADMIN])
    if len(left) < before_n:
        return "Частично устранено", f"Осталось административных прав: {', '.join(left)}"
    return "Не устранено", f"Административные права сохранены: {', '.join(left)}"


def check_point2(folder):
    cfg = config(folder)
    in_vault = cfg["db_password"].lower().startswith(SECRET_PREFIXES)
    meta = {r["secret_name"]: r for r in read_csv(Path(folder) / "secret_meta.csv")}
    rotated = meta.get("procurement/app_svc", {}).get("last_rotated", "")
    if in_vault and rotated >= REMEDIATION_START:
        return "Устранено", f"Пароль в хранилище, последняя смена {rotated}"
    if in_vault:
        return "Частично устранено", "Пароль в хранилище, но не заменен после находки"
    return "Не устранено", "Пароль остается в файле настроек"


def check_point3(folder, closed_date):
    account = config(folder)["db_user"]
    later = [r for r in read_csv(Path(folder) / "db_logins.csv")
             if r["account"] == account and r["client_type"] == "interactive"
             and r["login_time"][:10] > closed_date]
    if later:
        hosts = ", ".join(sorted({r["client_host"] for r in later}))
        return "Не устранено", f"Интерактивные входы после закрытия заявки: {len(later)} ({hosts})"
    return "Устранено", "Интерактивных входов после закрытия заявки нет"


def check_point4(folder):
    rules = [r for r in read_csv(Path(folder) / "alert_rules.csv") if r["enabled"] == "yes"]
    if not rules:
        return "Не устранено", "Правило оповещения не включено"
    alerts = read_csv(Path(folder) / "alerts.csv")
    interactive = [r for r in read_csv(Path(folder) / "db_logins.csv") if r["client_type"] == "interactive"]
    fired = {(a["account"], a["client_host"]) for a in alerts}
    missed = [r for r in interactive if (r["account"], r["client_host"]) not in fired]
    if missed:
        return "Частично устранено", "Правило включено, но на часть входов оповещение не сработало"
    return "Устранено", f"Правило включено, сработавших оповещений: {len(alerts)}"


def run(folder=ROOT / "after"):
    tickets = {int(t["point"]): t for t in read_csv(ROOT / "tickets.csv")}
    closed = max(t["closed_date"] for t in tickets.values())
    checks = {1: check_point1(folder), 2: check_point2(folder),
              3: check_point3(folder, closed), 4: check_point4(folder)}
    rows = []
    for point, (verdict, basis) in checks.items():
        t = tickets[point]
        mismatch = t["ticket_status"] == "Закрыта" and verdict != "Устранено"
        rows.append({"point": point, "recommendation": t["recommendation"], "ticket": t["ticket_status"],
                     "verdict": verdict, "basis": basis, "mismatch": mismatch})
    verdicts = {r["verdict"] for r in rows}
    if verdicts == {"Устранено"}:
        overall = "Находка закрыта"
    elif verdicts == {"Не устранено"}:
        overall = "Находка остается открытой"
    else:
        overall = "Находка остается открытой, устранена частично"
    return rows, overall


def render(rows, overall):
    lines = ["# Отчет о повторной проверке находки F-01", "",
             "| Пункт | Рекомендация | Статус заявки | Фактическое состояние | Основание |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['point']} | {r['recommendation']} | {r['ticket']} | {r['verdict']} | {r['basis']} |")
    bad = [str(r["point"]) for r in rows if r["mismatch"]]
    lines += ["", f"Итог: **{overall}**."]
    if bad:
        lines.append(f"Заявки закрыты, но факт не подтвержден по пунктам: {', '.join(bad)}. Заявки подлежат возврату в работу.")
    return "\n".join(lines) + "\n"


def main():
    rows, overall = run()
    text = render(rows, overall)
    (ROOT / "retest_report.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
