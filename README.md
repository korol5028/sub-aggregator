# VPN subscription aggregator (learning project)

Собирает ссылки из `config.json -> sources`, убирает дубли, переименовывает
серверы по флагу/ключевым словам и пишет `output/sub.txt` и `output/sub_base64.txt`.
Обновление каждые 30 минут через GitHub Actions.

Ссылка для клиента:
`https://raw.githubusercontent.com/<user>/<repo>/main/output/sub_base64.txt`

## Автовыбор
`output/clash.yaml` — конфиг для Clash/Mihomo-клиентов с группами:
`⚡ Авто выбор` (самый быстрый из всех), `📶 Авто LTE` (только LTE-серверы),
`🚀 Выбор` (ручной выбор). Проверка задержки каждые 5 минут.

## JSON
`output/servers.json` — все серверы списком: name, protocol, server, port, lte, link.

## Работа с GitHub
```
git init
git add .
git commit -m "init"
git branch -M main
git remote add origin https://github.com/<user>/<repo>.git
git push -u origin main
```
Дальше: правишь `config.json` (источники, правила) -> commit -> push.
Запуск вручную: вкладка Actions -> update-subscription -> Run workflow.
Перед своими правками: `git pull` (бот коммитит в output/).
