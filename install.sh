#!/usr/bin/env bash
# Run manually on the target server, not on the build workstation.
set -euo pipefail
set +x
umask 077
cd -- "$(dirname -- "$0")"
if (( EUID != 0 )) || [[ ! -t 0 ]]; then
  echo 'Запустите sudo bash install.sh в терминале на VPS.' >&2
  exit 1
fi
if [[ ! -x ./journalctl-monitor || ! -x /usr/bin/journalctl ]]; then
  echo 'Нет исполняемого бинарника journalctl-monitor или journalctl.' >&2
  exit 1
fi
getent group systemd-journal >/dev/null
if [[ ! -x /usr/lib/update-notifier/apt-check ]]; then
  echo 'Нет apt-check (update-notifier-common). Будет доступна проверка перезагрузки, но не числа обновлений.' >&2
fi
dir=/etc/journalctl-monitor
install -d -m 700 -o root -g root "$dir"
if [[ ! -e "$dir/settings" ]]; then
  install -m 600 -o root -g root settings.example "$dir/settings"
fi
if [[ ! -s "$dir/token" || ! -s "$dir/chat-id" ]]; then
  read -rsp 'Токен нового бота JournalCtl Monitor (ввод скрыт): ' token
  printf '\n'
  read -rsp 'Ваш личный Telegram ID (ввод скрыт): ' recipient
  printf '\n'
  if [[ ! "$token" =~ ^[0-9]+:[a-zA-Z0-9_-]{20,128}$ || ! "$recipient" =~ ^[1-9][0-9]{0,17}$ ]]; then
    echo 'Проверьте формат токена и личного ID.' >&2
    exit 1
  fi
  printf '%s\n' "$token" > "$dir/token"
  printf '%s\n' "$recipient" > "$dir/chat-id"
  unset token recipient
fi
chmod 600 "$dir/token" "$dir/chat-id" "$dir/settings"
install -o root -g root -m 755 journalctl-monitor /usr/local/bin/journalctl-monitor
units=(journalctl-monitor.service journalctl-monitor-updates.service journalctl-monitor-updates.timer)
install -o root -g root -m 644 "${units[@]}" /etc/systemd/system/
systemd-analyze verify "${units[@]/#//etc/systemd/system/}"
systemctl daemon-reload
systemctl enable journalctl-monitor.service journalctl-monitor-updates.timer
systemctl restart journalctl-monitor.service journalctl-monitor-updates.timer
for unit in journalctl-monitor.service journalctl-monitor-updates.timer; do
  systemctl is-active "$unit"
done
