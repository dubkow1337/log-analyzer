# 🛡️ SSH Bruteforce Log Analyzer

Анализирует логи SSH (auth.log), находит IP-адреса с брутфорс-атаками и генерирует HTML-отчёт.

## 🚀 Возможности

- Парсинг `/var/log/auth.log` (и любых других логов)
- Определение IP-адресов с большим количеством неудачных попыток
- Группировка по пороговому значению (--threshold)
- Экспорт в JSON и HTML
- Цветовая индикация severity (CRITICAL / HIGH / MEDIUM)

## 📦 Установка

```bash
git clone https://github.com/dubkow1337/log-analyzer
cd log-analyzer
pip install requests
