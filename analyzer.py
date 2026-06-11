#!/usr/bin/env python3
"""
SSH Bruteforce Log Analyzer
Парсит лог auth.log, находит атаки, строит HTML-отчёт
"""

import re
import json
import argparse
from collections import defaultdict
from datetime import datetime
import os

try:
    import requests
except ImportError:
    print("Установи requests: pip install requests")
    exit(1)

# Попробуем импортировать для геолокации
try:
    from geolite2 import geolite2
    has_geoip = True
except ImportError:
    has_geoip = False
    print("Для геолокации: pip install geolite2")

def parse_auth_log(log_file):
    """Парсит auth.log и возвращает данные об атаках"""
    print(f"[*] Парсинг {log_file}...")
    
    # IP -> количество неудачных попыток
    attempts = defaultdict(int)
    # IP -> временная метка первой и последней попытки
    first_seen = {}
    last_seen = {}
    # IP -> список использованных логинов
    usernames = defaultdict(set)
    
    # Регулярные выражения для разных форматов логов
    patterns = [
        # Failed password for invalid user user from 192.168.1.1 port 1234 ssh2
        re.compile(r'Failed password for invalid user (\S+) from (\S+) port \d+'),
        # Failed password for user from 192.168.1.1 port 1234 ssh2
        re.compile(r'Failed password for (\S+) from (\S+) port \d+'),
        # Failed password for root from 192.168.1.1 port 1234 ssh2
        re.compile(r'Failed password for (\S+) from (\S+) port \d+'),
        # pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.1.1
        re.compile(r'rhost=(\S+)')
    ]
    
    try:
        with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                # Извлекаем временную метку
                timestamp = None
                try:
                    # Пример: Jan 1 00:00:00
                    ts_match = re.match(r'(\w+\s+\d+\s+\d+:\d+:\d+)', line)
                    if ts_match:
                        timestamp = ts_match.group(1)
                except:
                    pass
                
                # Ищем IP и логины
                ip = None
                user = None
                
                for pattern in patterns:
                    match = pattern.search(line)
                    if match:
                        if len(match.groups()) == 2:
                            user, ip = match.groups()
                        elif len(match.groups()) == 1:
                            ip = match.groups()[0]
                        break
                
                if ip:
                    # Проверяем, что IP выглядит как IPv4
                    if re.match(r'^\d+\.\d+\.\d+\.\d+$', ip):
                        attempts[ip] += 1
                        if user:
                            usernames[ip].add(user)
                        if timestamp:
                            if ip not in first_seen:
                                first_seen[ip] = timestamp
                            last_seen[ip] = timestamp
    
    except FileNotFoundError:
        print(f"[!] Файл {log_file} не найден. Использую тестовые данные.")
        # Тестовые данные для демонстрации
        test_data = [
            ("192.168.1.100", 156, "root,admin", "Jan 1 01:00:00", "Jan 1 03:00:00"),
            ("10.0.0.50", 45, "user,test", "Jan 1 02:00:00", "Jan 1 02:30:00"),
            ("203.0.113.5", 89, "admin,root", "Jan 1 00:00:00", "Jan 1 01:00:00"),
        ]
        for ip, cnt, users, first, last in test_data:
            attempts[ip] = cnt
            usernames[ip] = set(users.split(','))
            first_seen[ip] = first
            last_seen[ip] = last
    
    return attempts, usernames, first_seen, last_seen

def get_country(ip, reader=None):
    """Определяет страну по IP"""
    if not has_geoip or not reader:
        return "Unknown"
    try:
        info = reader.get(ip)
        if info and 'country' in info:
            return info['country']['names']['en']
    except:
        pass
    return "Unknown"

def generate_html(attackers, threshold=10):
    """Генерирует HTML-отчёт"""
    html = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>SSH Bruteforce Report</title>
    <style>
        body {{
            background: #0a0c10;
            color: #00ff9d;
            font-family: 'Courier New', monospace;
            padding: 20px;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        h1 {{
            color: #00ff9d;
            border-bottom: 2px solid #00ff9d;
            padding-bottom: 10px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            border: 1px solid #00ff9d;
            padding: 8px;
            text-align: left;
        }}
        th {{
            background: rgba(0, 255, 157, 0.2);
        }}
        tr:hover {{
            background: rgba(0, 255, 157, 0.1);
        }}
        .critical {{
            color: #ff5555;
            font-weight: bold;
        }}
        .high {{
            color: #ffaa00;
        }}
        .summary {{
            background: rgba(0, 255, 157, 0.05);
            padding: 15px;
            border-radius: 8px;
            margin-top: 20px;
        }}
        footer {{
            margin-top: 30px;
            text-align: center;
            color: #4a4e5c;
            font-size: 0.8rem;
        }}
    </style>
</head>
<body>
<div class="container">
    <h1>🛡️ SSH Bruteforce Attack Report</h1>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    
    <div class="summary">
        <strong>📊 Summary:</strong><br>
        Total attacking IPs: {len(attackers)}<br>
        Total attempts: {sum(a['attempts'] for a in attackers.values())}<br>
        Threshold: {threshold} attempts
    </div>
    
    <table>
        <tr>
            <th>IP Address</th>
            <th>Country</th>
            <th>Attempts</th>
            <th>Severity</th>
            <th>Usernames</th>
            <th>First Seen</th>
            <th>Last Seen</th>
        </tr>
"""
    
    for ip, data in sorted(attackers.items(), key=lambda x: x[1]['attempts'], reverse=True):
        severity_class = "critical" if data['attempts'] > 100 else "high" if data['attempts'] > 30 else ""
        severity_text = "🔴 CRITICAL" if data['attempts'] > 100 else "🟠 HIGH" if data['attempts'] > 30 else "🟡 MEDIUM"
        
        html += f"""
        <tr>
            <td><code>{ip}</code></td>
            <td>{data['country']}</td>
            <td class="{severity_class}">{data['attempts']}</td>
            <td class="{severity_class}">{severity_text}</td>
            <td>{', '.join(list(data['usernames'])[:5])}</td>
            <td>{data['first_seen']}</td>
            <td>{data['last_seen']}</td>
        </tr>"""
    
    html += """
    </table>
    <footer>
        REDRABBIT Security Toolkit | Log Analyzer v1.0
    </footer>
</div>
</body>
</html>"""
    return html

def main():
    parser = argparse.ArgumentParser(description='SSH Bruteforce Log Analyzer')
    parser.add_argument('-f', '--file', default='/var/log/auth.log', help='Path to auth.log')
    parser.add_argument('-t', '--threshold', type=int, default=10, help='Attempts threshold')
    parser.add_argument('-o', '--output', default='report.html', help='Output HTML file')
    parser.add_argument('--json', help='Save results to JSON file')
    args = parser.parse_args()
    
    print("=" * 50)
    print("🛡️ SSH Bruteforce Log Analyzer")
    print("=" * 50)
    
    # Парсим лог
    attempts, usernames, first_seen, last_seen = parse_auth_log(args.file)
    
    # Загружаем GeoIP (если доступно)
    reader = None
    if has_geoip:
        try:
            reader = geolite2.reader()
            print("[+] GeoIP loaded")
        except:
            pass
    
    # Фильтруем атакующих
    attackers = {}
    for ip, count in attempts.items():
        if count >= args.threshold:
            attackers[ip] = {
                'attempts': count,
                'usernames': usernames[ip],
                'first_seen': first_seen.get(ip, 'N/A'),
                'last_seen': last_seen.get(ip, 'N/A'),
                'country': get_country(ip, reader)
            }
    
    if not attackers:
        print("[!] No attackers found above threshold")
        return
    
    print(f"[+] Found {len(attackers)} attacking IPs")
    
    # Сохраняем JSON
    if args.json:
        with open(args.json, 'w') as f:
            json.dump(attackers, f, indent=2, default=str)
        print(f"[+] JSON saved to {args.json}")
    
    # Генерируем HTML
    html = generate_html(attackers, args.threshold)
    with open(args.output, 'w', encoding='utf-8') as f:
        f.write(html)
    print(f"[+] HTML report saved to {args.output}")
    
    # Вывод в консоль
    print("\n📊 Top 5 attackers:")
    for i, (ip, data) in enumerate(sorted(attackers.items(), key=lambda x: x[1]['attempts'], reverse=True)[:5]):
        print(f"  {i+1}. {ip} — {data['attempts']} attempts ({data['country']})")

if __name__ == "__main__":
    main()
