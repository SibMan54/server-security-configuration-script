#!/usr/bin/env bash
# Server Security Configuration Script
# Version: 2.0.0-dev.38
# Development branch: dev-2.0
# Initial scaffold: menu, environment checks, logging, read-only audit.

set -Eeuo pipefail

SCRIPT_VERSION="2.0.0-dev.38"
LOG_DIR="/var/log/server-security-script"
LOG_FILE="${LOG_DIR}/security-script.log"
UFW_BEFORE_RULES="${UFW_BEFORE_RULES:-/etc/ufw/before.rules}"
UFW_BACKUP_DIR="${UFW_BACKUP_DIR:-/var/backups/ufw}"
UFW_BIN="${UFW_BIN:-ufw}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; GRAY='\033[0;90m'; NC='\033[0m'

LANGUAGE="en"

ui() {
    local key="$1"
    case "$LANGUAGE:$key" in
        ru:app_title) printf 'СКРИПТ НАСТРОЙКИ БЕЗОПАСНОСТИ СЕРВЕРА' ;;
        ru:os_label) printf 'ОС' ;;
        ru:version_label) printf 'Версия' ;;
        ru:main_title) printf 'ГЛАВНОЕ МЕНЮ' ;;
        ru:main_1) printf 'Обзор безопасности (только чтение)' ;;
        ru:main_2) printf 'SSH и управление доступом' ;;
        ru:main_3) printf 'Firewall и сетевые настройки' ;;
        ru:main_4) printf 'Автоматические обновления безопасности' ;;
        ru:main_5) printf 'Защита от перебора паролей (Fail2Ban)' ;;
        ru:fail2ban_title) printf 'ЗАЩИТА FAIL2BAN' ;;
        ru:fail2ban_menu_settings) printf 'Настройки Fail2Ban' ;;
        ru:fail2ban_menu_install) printf 'Установить Fail2Ban' ;;
        ru:fail2ban_menu_remove) printf 'Удалить Fail2Ban (конфигурация будет сохранена)' ;;
        ru:fail2ban_not_installed) printf 'Fail2Ban не установлен' ;;
        ru:fail2ban_package_installed) printf 'Пакет Fail2Ban установлен' ;;
        ru:fail2ban_package_missing) printf 'Пакет Fail2Ban не установлен' ;;
        ru:fail2ban_service_active) printf 'Служба активна' ;;
        ru:fail2ban_service_inactive) printf 'Служба неактивна' ;;
        ru:fail2ban_service_disabled) printf 'Автозапуск службы выключен' ;;
        ru:fail2ban_config_valid) printf 'Конфигурация прошла проверку' ;;
        ru:fail2ban_label_config) printf 'Конфигурация Fail2Ban' ;;
        ru:fail2ban_label_jails) printf 'Активные модули защиты (jail)' ;;
        ru:fail2ban_config_invalid) printf 'Ошибка проверки конфигурации' ;;
        ru:fail2ban_jail_enabled) printf 'Jail SSH активен' ;;
        ru:fail2ban_jail_missing) printf 'Jail SSH не найден или неактивен' ;;
        ru:fail2ban_banned_count) printf 'Заблокировано IP' ;;
        ru:fail2ban_currently_banned) printf 'Текущие блокировки' ;;
        ru:fail2ban_banned_none) printf 'Нет заблокированных IP' ;;
        ru:fail2ban_audit_title) printf 'СОСТОЯНИЕ И ЗАЩИТА FAIL2BAN' ;;
        ru:fail2ban_install_confirm) printf 'Для установки Fail2Ban введите INSTALL:' ;;
        ru:fail2ban_remove_confirm) printf 'Для удаления Fail2Ban введите DELETE:' ;;
        ru:fail2ban_install_done) printf 'Fail2Ban установлен, автозапуск включён.' ;;
        ru:fail2ban_remove_done) printf 'Fail2Ban удалён. Конфигурационные файлы сохранены.' ;;
        ru:fail2ban_operation_failed) printf 'Операция Fail2Ban завершилась ошибкой. Проверьте вывод и журналы.' ;;
        ru:fail2ban_settings_stage) printf 'Основные параметры SSH-защиты Fail2Ban.' ;;
        ru:fail2ban_edit_bantime) printf 'Изменить время блокировки (bantime)' ;;
        ru:fail2ban_edit_findtime) printf 'Изменить окно подсчёта ошибок (findtime)' ;;
        ru:fail2ban_edit_maxretry) printf 'Изменить число ошибок до блокировки (maxretry)' ;;
        ru:fail2ban_edit_backend) printf 'Изменить механизм чтения журнала (backend)' ;;
        ru:fail2ban_edit_port) printf 'Изменить SSH-порт (port)' ;;
        ru:fail2ban_current_values) printf 'Текущие параметры SSH-защиты' ;;
        ru:fail2ban_setting_bantime) printf 'Время блокировки (секунды, -1 — навсегда)' ;;
        ru:fail2ban_setting_findtime) printf 'Окно подсчёта ошибок (секунды)' ;;
        ru:fail2ban_setting_maxretry) printf 'Число ошибок до блокировки' ;;
        ru:fail2ban_setting_backend) printf 'Механизм чтения журнала (systemd / auto / polling)' ;;
        ru:fail2ban_setting_port) printf 'SSH-порт (число или ssh)' ;;
        ru:fail2ban_setting_invalid) printf 'Недопустимое значение. Изменения не применены.' ;;
        ru:fail2ban_config_backup) printf 'Резервная копия конфигурации' ;;
        ru:fail2ban_config_apply_success) printf 'Настройки Fail2Ban сохранены и применены.' ;;
        ru:fail2ban_config_apply_failed) printf 'Не удалось применить настройки Fail2Ban. Выполнен откат.' ;;
        ru:fail2ban_config_apply_inactive) printf 'Конфигурация сохранена; служба неактивна, перезапуск не выполнялся.' ;;
        ru:fail2ban_email_stage) printf 'Настройка почтовых уведомлений будет добавлена на следующем этапе разработки.' ;;        ru:fail2ban_email_configure) printf 'Настроить или изменить SMTP-сервер' ;;
        ru:fail2ban_email_test) printf 'Отправить тестовое письмо' ;;
        ru:fail2ban_email_remove) printf 'Удалить SMTP-настройки' ;;
        ru:fail2ban_email_status_ready) printf 'SMTP настроен; тестовое письмо можно отправить.' ;;
        ru:fail2ban_email_status_missing) printf 'SMTP ещё не настроен.' ;;
        ru:fail2ban_email_host) printf 'Имя SMTP-сервера или IP-адрес' ;;
        ru:fail2ban_email_port) printf 'Порт SMTP (обычно 587 или 465)' ;;
        ru:fail2ban_email_tls) printf 'Режим TLS (starttls / tls / none)' ;;
        ru:fail2ban_email_sender) printf 'Адрес отправителя' ;;
        ru:fail2ban_email_recipient) printf 'Адрес получателя уведомлений' ;;
        ru:fail2ban_email_auth) printf 'Использовать SMTP-аутентификацию (yes/no)' ;;
        ru:fail2ban_email_username) printf 'Имя пользователя SMTP' ;;
        ru:fail2ban_email_password) printf 'Пароль SMTP (ввод скрыт)' ;;
        ru:fail2ban_email_invalid) printf 'Параметры SMTP некорректны. Проверьте введённые значения.' ;;
        ru:fail2ban_email_msmtp_missing) printf 'msmtp не установлен.' ;;
        ru:fail2ban_email_msmtp_install) printf 'Установить почтовый клиент msmtp? (yes/no)' ;;
        ru:fail2ban_email_config_saved) printf 'SMTP-настройки сохранены. Файл защищён правами 600.' ;;
        ru:fail2ban_email_config_failed) printf 'Не удалось сохранить или проверить SMTP-конфигурацию.' ;;
        ru:fail2ban_email_test_success) printf 'Тестовое письмо успешно отправлено.' ;;
        ru:fail2ban_email_test_failed) printf 'Не удалось отправить тестовое письмо. Проверьте SMTP-параметры и журнал.' ;;
        ru:fail2ban_email_remove_confirm) printf 'Для удаления SMTP-настроек введите DELETE:' ;;
        ru:fail2ban_email_removed) printf 'SMTP-настройки удалены. Резервные копии сохранены.' ;;
        ru:fail2ban_email_not_configured) printf 'Сначала настройте SMTP-сервер.' ;;
        ru:updates_title) printf 'АВТОМАТИЧЕСКИЕ ОБНОВЛЕНИЯ БЕЗОПАСНОСТИ' ;;
        ru:updates_section_apt) printf 'ПОЛИТИКА APT' ;;
        ru:updates_section_timers) printf 'РАСПИСАНИЕ ОБНОВЛЕНИЙ APT' ;;
        ru:updates_section_reboot) printf 'АВТОМАТИЧЕСКАЯ ПЕРЕЗАГРУЗКА' ;;
        ru:updates_menu_updates_enable) printf 'Включить автоматические обновления безопасности' ;;
        ru:updates_menu_updates_disable) printf 'Отключить автоматические обновления безопасности' ;;
        ru:updates_menu_3) printf 'Проверить обновления (только dry-run)' ;;
        ru:updates_menu_reboot_enable) printf 'Включить автоматическую перезагрузку' ;;
        ru:updates_menu_reboot_disable) printf 'Отключить автоматическую перезагрузку' ;;
        ru:updates_menu_4) printf 'Проверить обновления (только dry-run)' ;;
        ru:updates_package_installed) printf 'Пакет unattended-upgrades установлен' ;;
        ru:updates_package_missing) printf 'Пакет unattended-upgrades не установлен' ;;
        ru:updates_package_install_failed) printf 'Не удалось установить unattended-upgrades.' ;;
        ru:updates_lists_state) printf 'Автоматическое обновление списков APT' ;;
        ru:updates_upgrade_state) printf 'Автоматическая установка обновлений' ;;
        ru:updates_timer_state) printf 'Системный таймер' ;;
        ru:updates_policy_enabled) printf 'Включены' ;;
        ru:updates_policy_disabled) printf 'Отключены' ;;
        ru:updates_policy_partial) printf 'Настроены не полностью' ;;
        ru:updates_schedule_daily) printf 'Ежедневно в' ;;
        ru:updates_schedule_delay) printf 'Случайная задержка' ;;
        ru:updates_schedule_accuracy) printf 'Точность расписания' ;;
        ru:updates_schedule_missed) printf 'Пропущенный запуск' ;;
        ru:updates_schedule_no_delay) printf 'нет' ;;
        ru:updates_schedule_one_minute) printf '1 минута' ;;
        ru:updates_schedule_default) printf 'по умолчанию' ;;
        ru:updates_schedule_catch_up_yes) printf 'будет запущен после включения VPS' ;;
        ru:updates_schedule_catch_up_no) printf 'не компенсируется' ;;
        ru:updates_schedule_unknown) printf 'неизвестно' ;;
        ru:updates_timer_not_configured) printf 'Расписание не настроено' ;;
        ru:updates_timer_masked) printf 'Таймер APT замаскирован. Сначала снимите mask вручную; скрипт не будет менять это состояние.' ;;
        ru:updates_timer_failed) printf 'Не удалось активировать и проверить таймеры apt-daily.' ;;
        ru:updates_reboot_state) printf 'Автоматическая перезагрузка' ;;
        ru:updates_reboot_enabled) printf 'Включена в текущей конфигурации. Это не изменено скриптом.' ;;
        ru:updates_reboot_disabled) printf 'Выключена или не задана (стандартное значение Ubuntu — false).' ;;
        ru:updates_origins_note) printf 'Источники обновлений оставлены по умолчанию в 50unattended-upgrades; сторонние репозитории автоматически не добавляются.' ;;
        ru:updates_enable_warning) printf 'Будут включены ежедневное обновление списков APT и автоматическая установка обновлений из уже настроенных источников. Существующее расписание APT будет сохранено. Настройка автоматической перезагрузки не изменится.' ;;
        ru:updates_disable_warning) printf 'Будут выключены ежедневные задания APT и автоматическая установка обновлений. Установленные пакеты и ручное управление APT не затрагиваются. Настройка автоматической перезагрузки останется независимой.' ;;
        ru:updates_confirm_enable) printf 'Для включения введите ENABLE:' ;;
        ru:updates_confirm_disable) printf 'Для отключения введите DISABLE:' ;;
        ru:updates_reboot_enable_warning) printf 'ВНИМАНИЕ: если после обновлений потребуется перезагрузка, VPS будет перезапущен по заданному времени даже при активных SSH/VPN-подключениях. Все текущие соединения прервутся.' ;;
        ru:updates_reboot_disable_warning) printf 'Автоматическая перезагрузка после unattended-upgrades будет отключена. Установка обновлений и расписание APT продолжат работать.' ;;
        ru:updates_confirm_reboot_enable) printf 'Для включения введите ENABLE-REBOOT:' ;;
        ru:updates_confirm_reboot_disable) printf 'Для отключения введите DISABLE-REBOOT:' ;;
        ru:updates_reboot_enable_success) printf 'Автоматическая перезагрузка включена. Расписание и поведение при активных пользователях проверены.' ;;
        ru:updates_reboot_disable_success) printf 'Автоматическая перезагрузка отключена. Автоматические обновления не затронуты.' ;;
        ru:updates_enable_success) printf 'Автоматические обновления включены и проверены.' ;;
        ru:updates_disable_success) printf 'Автоматические обновления отключены и проверены.' ;;
        ru:updates_enable_failed) printf 'Не удалось безопасно включить автоматические обновления.' ;;
        ru:updates_disable_failed) printf 'Не удалось отключить автоматические обновления.' ;;
        ru:updates_lock_busy) printf 'Обнаружена активная операция APT/dpkg. Дождитесь её завершения и повторите действие.' ;;
        ru:updates_lock_check_failed) printf 'Не удалось проверить блокировки APT. Операция отменена.' ;;
        ru:updates_config_unmanaged) printf 'Файл управляемой политики уже существует, но не содержит маркер этого скрипта. Он не будет перезаписан.' ;;
        ru:updates_config_unsafe) printf 'Каталог или файл конфигурации APT имеет небезопасный тип, владельца или права.' ;;
        ru:updates_config_verify_failed) printf 'APT не подтвердил новые эффективные настройки. Предыдущая конфигурация восстановлена.' ;;
        ru:updates_backup_label) printf 'Резервная копия политики APT' ;;
        ru:updates_dryrun_missing) printf 'Команда unattended-upgrade не найдена. Установите пакет unattended-upgrades.' ;;
        ru:updates_dryrun_start) printf 'Запуск симуляции обновлений. Установка пакетов не выполняется.' ;;
        ru:updates_dryrun_success) printf 'Симуляция завершена. Реальных изменений пакетов не выполнялось.' ;;
        ru:updates_dryrun_failed) printf 'Симуляция завершилась с ошибкой. Проверьте вывод выше и журналы APT.' ;;
        ru:main_0) printf 'Выход' ;;
        ru:select_option) printf 'Выберите пункт' ;;
        ru:pause) printf 'Нажмите Enter для возврата в меню...' ;;
        ru:back) printf 'Назад' ;;
        ru:invalid_choice) printf 'Некорректный выбор.' ;;
        ru:exit_done) printf 'Работа завершена.' ;;

        ru:firewall_title) printf 'FIREWALL И СЕТЕВЫЕ НАСТРОЙКИ' ;;
        ru:firewall_ufw_status) printf 'Статус UFW' ;;
        ru:firewall_ufw_active) printf 'Активен' ;;
        ru:firewall_ufw_inactive) printf 'Неактивен' ;;
        ru:firewall_ufw_missing) printf 'UFW не установлен. Управление правилами недоступно.' ;;
        ru:firewall_ping_status) printf 'Ответы на IPv4 ping' ;;
        ru:firewall_ping_enabled) printf 'Разрешены' ;;
        ru:firewall_ping_disabled) printf 'Запрещены' ;;
        ru:firewall_rule_ambiguous) printf 'Не удалось однозначно определить правило ICMP echo-request в /etc/ufw/before.rules. Изменения заблокированы.' ;;
        ru:firewall_enable_ping) printf 'Включить ответы на ping (IPv4)' ;;
        ru:firewall_disable_ping) printf 'Отключить ответы на ping (IPv4)' ;;
        ru:firewall_ping_enable_hint) printf 'Будет активировано правило ICMP echo-request в /etc/ufw/before.rules.' ;;
        ru:firewall_ping_disable_hint) printf 'Правило ICMP echo-request будет закомментировано в /etc/ufw/before.rules.' ;;
        ru:firewall_apply_prompt) printf 'Для применения введите APPLY:' ;;
        ru:firewall_apply_success) printf 'Настройка ICMP изменена.' ;;
        ru:firewall_apply_failed) printf 'Не удалось изменить настройку ICMP. Конфигурация не применена.' ;;
        ru:firewall_reload_failed) printf 'UFW не смог применить изменение. Исходный файл восстановлен из резервной копии.' ;;
        ru:firewall_rollback_success) printf 'Исходная конфигурация восстановлена, UFW успешно перезагружен.' ;;
        ru:firewall_rollback_check) printf 'Проверьте UFW вручную: восстановление или перезагрузка исходной конфигурации не подтверждены.' ;;
        ru:firewall_reload_skipped) printf 'UFW неактивен: файл изменён, перезагрузка пропущена. Изменение вступит в силу после активации UFW.' ;;
        ru:firewall_backup_label) printf 'Резервная копия' ;;
        ru:firewall_no_change_needed) printf 'Выбранное состояние уже установлено. Изменений не было.' ;;
        en:firewall_title) printf 'FIREWALL AND NETWORK SETTINGS' ;;
        en:firewall_ufw_status) printf 'UFW status' ;;
        en:firewall_ufw_active) printf 'Active' ;;
        en:firewall_ufw_inactive) printf 'Inactive' ;;
        en:firewall_ufw_missing) printf 'UFW is not installed. Firewall management is unavailable.' ;;
        en:firewall_ping_status) printf 'IPv4 ping replies' ;;
        en:firewall_ping_enabled) printf 'Allowed' ;;
        en:firewall_ping_disabled) printf 'Blocked' ;;
        en:firewall_rule_ambiguous) printf 'Could not uniquely identify the ICMP echo-request rule in /etc/ufw/before.rules. Changes are blocked.' ;;
        en:firewall_enable_ping) printf 'Enable ping replies (IPv4)' ;;
        en:firewall_disable_ping) printf 'Disable ping replies (IPv4)' ;;
        en:firewall_ping_enable_hint) printf 'The ICMP echo-request rule in /etc/ufw/before.rules will be activated.' ;;
        en:firewall_ping_disable_hint) printf 'The ICMP echo-request rule in /etc/ufw/before.rules will be commented out.' ;;
        en:firewall_apply_prompt) printf 'Type APPLY to continue:' ;;
        en:firewall_apply_success) printf 'ICMP setting updated.' ;;
        en:firewall_apply_failed) printf 'Could not update the ICMP setting. The configuration was not applied.' ;;
        en:firewall_reload_failed) printf 'UFW could not apply the change. The original file was restored from backup.' ;;
        en:firewall_rollback_success) printf 'The original configuration was restored and UFW reloaded successfully.' ;;
        en:firewall_rollback_check) printf 'Check UFW manually: restoring or reloading the original configuration was not confirmed.' ;;
        en:firewall_reload_skipped) printf 'UFW is inactive: the file was updated without reload. The change will take effect when UFW is enabled.' ;;
        en:firewall_backup_label) printf 'Backup' ;;
        en:firewall_no_change_needed) printf 'The selected state is already configured. No changes were made.' ;;

        ru:firewall_network_info) printf 'СЕТЕВЫЕ ПАРАМЕТРЫ' ;;
        ru:firewall_hostname) printf 'Сервер' ;;
        ru:firewall_addresses) printf 'IP-адреса интерфейсов' ;;
        ru:firewall_route4) printf 'Шлюз IPv4' ;;
        ru:firewall_route6) printf 'Шлюз IPv6' ;;
        ru:firewall_dns) printf 'DNS-серверы' ;;
        ru:firewall_listeners) printf 'Локальные слушающие порты (TCP/UDP)' ;;
        ru:firewall_rules_title) printf 'ПРАВИЛА UFW' ;;
        ru:firewall_saved_rules) printf 'СОХРАНЁННЫЕ ПРАВИЛА (UFW ВЫКЛЮЧЕН)' ;;
        ru:firewall_saved_rules_empty) printf 'Сохранённых пользовательских правил нет.' ;;
        ru:firewall_add_port) printf 'Добавить разрешённый порт' ;;
        ru:firewall_remove_port) printf 'Удалить разрешённый порт' ;;
        ru:firewall_port_prompt) printf 'Введите номер порта (1–65535)' ;;
        ru:firewall_protocol_prompt) printf 'Протокол: 1 — TCP, 2 — UDP' ;;
        ru:firewall_protocol_invalid) printf 'Выбран недопустимый протокол.' ;;
        ru:firewall_port_invalid) printf 'Номер порта должен быть целым числом от 1 до 65535.' ;;
        ru:firewall_confirm_add) printf 'Для открытия порта введите APPLY:' ;;
        ru:firewall_confirm_remove) printf 'Для удаления правила введите DELETE:' ;;
        ru:firewall_port_public_warning) printf 'Правило откроет порт для любых источников. При необходимости дополнительно ограничьте доступ в firewall провайдера.' ;;
        ru:firewall_rule_exists) printf 'Глобальное разрешающее правило для этого порта уже существует.' ;;
        ru:firewall_rule_missing) printf 'Глобальное разрешающее правило для указанного порта не найдено.' ;;
        ru:firewall_rule_added) printf 'Разрешающее правило добавлено и проверено.' ;;
        ru:firewall_rule_removed) printf 'Разрешающее правило удалено и проверено.' ;;
        ru:firewall_port_operation_failed) printf 'Операция с правилом UFW завершилась ошибкой. Проверьте текущие правила.' ;;
        ru:firewall_port_still_present) printf 'После удаления правило всё ещё обнаруживается. Проверьте список правил UFW.' ;;
        ru:firewall_inactive_rules_notice) printf 'UFW неактивен: правила сохранены, но входящий трафик ими пока не фильтруется.' ;;
        ru:firewall_ssh_protected) printf 'Удаление отменено: этот TCP-порт используется SSH. Чтобы не потерять доступ, правило оставлено.' ;;
        ru:firewall_ssh_detection_failed) printf 'Не удалось надёжно определить текущий SSH-порт. Удаление TCP-правила заблокировано.' ;;
        ru:firewall_toggle_ping) printf 'Переключить ответы на ping (IPv4)' ;;
        ru:firewall_no_network_tools) printf 'Команда ip не найдена; сетевые адреса и маршруты недоступны.' ;;
        ru:firewall_no_listeners) printf 'Слушающие порты не обнаружены или команда ss недоступна.' ;;
        ru:firewall_not_installed) printf 'UFW не установлен. Управление правилами недоступно.' ;;
        ru:firewall_audit_host) printf 'Сервер' ;;
        ru:firewall_audit_interface) printf 'Интерфейс' ;;
        ru:firewall_audit_address_missing) printf 'IP-адреса интерфейсов' ;;
        ru:firewall_audit_gateway4) printf 'Шлюз IPv4' ;;
        ru:firewall_audit_gateway6) printf 'Шлюз IPv6' ;;
        ru:firewall_audit_dns) printf 'DNS-серверы' ;;
        ru:firewall_audit_listener) printf 'Слушатель' ;;
        ru:firewall_audit_listeners) printf 'Слушающие порты' ;;
        ru:firewall_listener_local_detail) printf 'Только локально' ;;
        ru:firewall_listener_all_detail) printf 'Все интерфейсы: firewall' ;;
        ru:firewall_listener_network_detail) printf 'Сетевой адрес: firewall' ;;
        ru:firewall_audit_ufw_rule) printf 'Правило UFW' ;;
        ru:firewall_audit_saved_rule) printf 'Сохранённое правило UFW' ;;
        ru:firewall_audit_no_rules) printf 'Правила не обнаружены' ;;
        ru:firewall_ufw_inactive_details) printf 'Неактивен: правила сохранены, но не применяются' ;;
        ru:firewall_section_network) printf 'СЕТЕВАЯ ИНФОРМАЦИЯ' ;;
        ru:firewall_section_listeners) printf 'СЛУШАЮЩИЕ СОКЕТЫ' ;;
        ru:firewall_section_ufw) printf 'ПРАВИЛА МЕЖСЕТЕВОГО ЭКРАНА UFW' ;;
        ru:firewall_section_ping) printf 'ОТВЕТЫ НА PING' ;;
        ru:firewall_enable_ufw) printf 'Включить Firewall (UFW)' ;;
        ru:firewall_disable_ufw) printf 'Отключить Firewall (UFW)' ;;
        ru:firewall_ufw_enable_warning) printf 'Перед включением будут проверены активные SSH-порты; при необходимости для них добавятся глобальные TCP-разрешения.' ;;
        ru:firewall_ufw_disable_warning) printf 'Отключение UFW прекратит фильтрацию входящего трафика. Службы на внешних интерфейсах могут стать доступны из сети.' ;;
        ru:firewall_ufw_ssh_ports) printf 'Проверенные SSH-порты' ;;
        ru:firewall_ufw_confirm_enable) printf 'Для включения Firewall введите ENABLE:' ;;
        ru:firewall_ufw_confirm_disable) printf 'Для отключения Firewall введите DISABLE:' ;;
        ru:firewall_ufw_enable_success) printf 'UFW включён, состояние проверено.' ;;
        ru:firewall_ufw_disable_success) printf 'UFW отключён, состояние проверено.' ;;
        ru:firewall_ufw_ssh_added) printf 'Добавлены TCP-разрешения для SSH-портов' ;;
        ru:firewall_ufw_ssh_detection_failed) printf 'Не удалось надёжно определить работающий SSH-порт. UFW не включён.' ;;
        ru:firewall_ufw_ssh_rule_failed) printf 'Не удалось сохранить разрешение для SSH-порта. UFW не включён.' ;;
        ru:firewall_ufw_enable_failed) printf 'Не удалось включить UFW или подтвердить его активное состояние.' ;;
        ru:firewall_ufw_disable_failed) printf 'Не удалось отключить UFW или подтвердить его неактивное состояние.' ;;
        ru:firewall_audit_ss_missing) printf 'Команда ss недоступна' ;;
        en:firewall_network_info) printf 'NETWORK PARAMETERS' ;;
        en:firewall_hostname) printf 'Hostname' ;;
        en:firewall_addresses) printf 'Active interfaces and IP addresses' ;;
        en:firewall_route4) printf 'IPv4 gateway' ;;
        en:firewall_route6) printf 'IPv6 gateway' ;;
        en:firewall_dns) printf 'DNS servers' ;;
        en:firewall_listeners) printf 'Local listening ports (TCP/UDP)' ;;
        en:firewall_rules_title) printf 'UFW RULES' ;;
        en:firewall_saved_rules) printf 'SAVED RULES (UFW DISABLED)' ;;
        en:firewall_saved_rules_empty) printf 'No saved user rules.' ;;
        en:firewall_add_port) printf 'Add an allowed port' ;;
        en:firewall_remove_port) printf 'Remove an allowed port' ;;
        en:firewall_port_prompt) printf 'Enter a port number (1–65535)' ;;
        en:firewall_protocol_prompt) printf 'Protocol: 1 — TCP, 2 — UDP' ;;
        en:firewall_protocol_invalid) printf 'Invalid protocol selection.' ;;
        en:firewall_port_invalid) printf 'Port must be an integer from 1 to 65535.' ;;
        en:firewall_confirm_add) printf 'Type APPLY to open the port:' ;;
        en:firewall_confirm_remove) printf 'Type DELETE to remove the rule:' ;;
        en:firewall_port_public_warning) printf 'This rule opens the port to any source. Restrict it separately in your provider firewall when needed.' ;;
        en:firewall_rule_exists) printf 'A global allow rule for this port already exists.' ;;
        en:firewall_rule_missing) printf 'No global allow rule was found for this port.' ;;
        en:firewall_rule_added) printf 'Allow rule added and verified.' ;;
        en:firewall_rule_removed) printf 'Allow rule removed and verified.' ;;
        en:firewall_port_operation_failed) printf 'The UFW rule operation failed. Review the current firewall rules.' ;;
        en:firewall_port_still_present) printf 'The rule is still present after deletion. Review the UFW rule list.' ;;
        en:firewall_inactive_rules_notice) printf 'UFW is inactive: the rules are saved but are not filtering incoming traffic.' ;;
        en:firewall_ssh_protected) printf 'Removal cancelled: this TCP port is used by SSH. The rule was retained to protect access.' ;;
        en:firewall_ssh_detection_failed) printf 'The current SSH port could not be determined reliably. TCP rule removal is blocked.' ;;
        en:firewall_toggle_ping) printf 'Toggle ping replies (IPv4)' ;;
        en:firewall_no_network_tools) printf 'The ip command is unavailable; network addresses and routes cannot be shown.' ;;
        en:firewall_no_listeners) printf 'No listening sockets found or the ss command is unavailable.' ;;
        en:firewall_not_installed) printf 'UFW is not installed. Rule management is unavailable.' ;;
        en:firewall_audit_host) printf 'Server' ;;
        en:firewall_audit_interface) printf 'Interface' ;;
        en:firewall_audit_address_missing) printf 'Interface addresses' ;;
        en:firewall_audit_gateway4) printf 'IPv4 gateway' ;;
        en:firewall_audit_gateway6) printf 'IPv6 gateway' ;;
        en:firewall_audit_dns) printf 'DNS servers' ;;
        en:firewall_audit_listener) printf 'Listener' ;;
        en:firewall_audit_listeners) printf 'Listening sockets' ;;
        en:firewall_listener_local_detail) printf 'Local only' ;;
        en:firewall_listener_all_detail) printf 'All interfaces: firewall applies' ;;
        en:firewall_listener_network_detail) printf 'Network address: firewall applies' ;;
        en:firewall_audit_ufw_rule) printf 'UFW rule' ;;
        en:firewall_audit_saved_rule) printf 'Saved UFW rule' ;;
        en:firewall_audit_no_rules) printf 'No rules found' ;;
        en:firewall_ufw_inactive_details) printf 'Inactive: saved rules are not in effect' ;;
        en:firewall_section_network) printf 'NETWORK INFORMATION' ;;
        en:firewall_section_listeners) printf 'LISTENING SOCKETS' ;;
        en:firewall_section_ufw) printf 'UFW FIREWALL RULES' ;;
        en:firewall_section_ping) printf 'PING REPLIES' ;;
        en:firewall_enable_ufw) printf 'Enable Firewall (UFW)' ;;
        en:firewall_disable_ufw) printf 'Disable Firewall (UFW)' ;;
        en:firewall_ufw_enable_warning) printf 'Active SSH ports will be checked; missing global TCP allow rules will be added before enabling UFW.' ;;
        en:firewall_ufw_disable_warning) printf 'Disabling UFW stops inbound traffic filtering. Services bound to external interfaces may become reachable.' ;;
        en:firewall_ufw_ssh_ports) printf 'Verified SSH ports' ;;
        en:firewall_ufw_confirm_enable) printf 'Type ENABLE to enable the Firewall:' ;;
        en:firewall_ufw_confirm_disable) printf 'Type DISABLE to disable the Firewall:' ;;
        en:firewall_ufw_enable_success) printf 'UFW is enabled and its state was verified.' ;;
        en:firewall_ufw_disable_success) printf 'UFW is disabled and its state was verified.' ;;
        en:firewall_ufw_ssh_added) printf 'Added SSH TCP allow rules for ports' ;;
        en:firewall_ufw_ssh_detection_failed) printf 'The active SSH port could not be verified. UFW was not enabled.' ;;
        en:firewall_ufw_ssh_rule_failed) printf 'An SSH port allow rule could not be saved. UFW was not enabled.' ;;
        en:firewall_ufw_enable_failed) printf 'UFW could not be enabled or its active state could not be verified.' ;;
        en:firewall_ufw_disable_failed) printf 'UFW could not be disabled or its inactive state could not be verified.' ;;
        en:firewall_audit_ss_missing) printf 'ss command is unavailable' ;;
        ru:system_audit_title) printf 'ОБЩИЙ АУДИТ БЕЗОПАСНОСТИ' ;;
        ru:ssh_menu_title) printf 'SSH И УПРАВЛЕНИЕ ДОСТУПОМ' ;;
        ru:ssh_1) printf 'Обзор безопасности SSH' ;;
        ru:ssh_2) printf 'Ключи доступа пользователей' ;;
        ru:ssh_3) printf 'Ключи самого сервера' ;;
        ru:ssh_4) printf 'Редактор конфигурации SSH' ;;
        ru:ssh_5) printf 'Резервная копия SSH' ;;
        ru:ssh_6) printf 'Управление пользователями и SSH-ключами' ;;
        ru:ssh_users_title) printf 'УПРАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯМИ И SSH-КЛЮЧАМИ' ;;
        ru:ssh_user_menu_1) printf 'Создать пользователя' ;;
        ru:ssh_user_menu_2) printf 'Добавить пользователя в группу sudo' ;;
        ru:ssh_user_menu_3) printf 'Добавить публичный SSH-ключ вручную' ;;
        ru:ssh_user_menu_4) printf 'Импортировать ключ из другого пользователя' ;;
        ru:ssh_user_menu_5) printf 'Просмотр ключей доступа' ;;
        ru:ssh_user_menu_6) printf 'Удалить существующего пользователя' ;;
        ru:ssh_user_delete_uid) printf 'UID' ;;
        ru:ssh_user_delete_group) printf 'Основная группа' ;;
        ru:ssh_user_delete_home) printf 'Домашний каталог' ;;
        ru:ssh_user_delete_shell) printf 'Оболочка' ;;
        ru:ssh_user_delete_mode_prompt) printf 'Выберите способ удаления' ;;
        ru:ssh_user_delete_keep_home) printf 'Удалить учётную запись, сохранить домашний каталог' ;;
        ru:ssh_user_delete_remove_home) printf 'Удалить учётную запись и домашний каталог' ;;
        ru:ssh_user_delete_cancelled) printf 'Удаление отменено.' ;;
        ru:ssh_user_delete_keep_confirm) printf 'Для подтверждения введите DELETE и имя пользователя:' ;;
        ru:ssh_user_delete_home_confirm) printf 'ВНИМАНИЕ: домашний каталог и почтовый ящик будут удалены. Введите DELETE-HOME и имя пользователя:' ;;
        ru:ssh_user_delete_done_keep) printf 'Учётная запись удалена. Домашний каталог сохранён.' ;;
        ru:ssh_user_delete_done_home) printf 'Учётная запись и домашний каталог удалены.' ;;
        ru:ssh_user_delete_protected) printf 'Удаление root, системной учётной записи или текущего администратора запрещено.' ;;
        ru:ssh_user_delete_processes) printf 'У пользователя есть активные процессы или SSH-сеансы. Завершите их штатно и повторите попытку.' ;;
        ru:ssh_user_delete_process_check) printf 'Не удалось проверить процессы пользователя. Удаление заблокировано.' ;;
        ru:ssh_user_delete_home_unsafe) printf 'Удаление домашнего каталога разрешено только для обычного каталога /home/ИМЯ_ПОЛЬЗОВАТЕЛЯ с правильным владельцем. Выберите сохранение данных.' ;;
        ru:ssh_user_delete_uid_min) printf 'Не удалось определить UID_MIN из /etc/login.defs. Удаление заблокировано.' ;;
        ru:ssh_user_delete_confirm_mismatch) printf 'Подтверждение не совпадает. Удаление не выполнено.' ;;
        ru:ssh_user_delete_failed) printf 'Не удалось удалить учётную запись или проверить результат.' ;;
        ru:ssh_user_delete_binary_missing) printf 'Команда userdel не найдена.' ;;
        ru:ssh_user_name_prompt) printf 'Введите имя пользователя' ;;
        ru:ssh_user_source_prompt) printf 'Имя пользователя, из которого импортировать ключ' ;;
        ru:ssh_user_key_prompt) printf 'Вставьте одну строку публичного SSH-ключа' ;;
        ru:ssh_user_key_index_prompt) printf 'Выберите номер ключа для импорта' ;;
        ru:ssh_user_create_sudo_prompt) printf 'Добавить нового пользователя в группу sudo? [y/N]' ;;
        ru:ssh_user_invalid) printf 'Недопустимое имя пользователя. Используйте строчные латинские буквы, цифры, _ и -.' ;;
        ru:ssh_user_exists) printf 'Пользователь уже существует.' ;;
        ru:ssh_user_not_found) printf 'Пользователь не найден.' ;;
        ru:ssh_user_created) printf 'Пользователь создан. Пароль задаётся в стандартном диалоге adduser.' ;;
        ru:ssh_user_create_failed) printf 'Не удалось создать или проверить учётную запись.' ;;
        ru:ssh_user_sudo_group_missing) printf 'Группа sudo не найдена.' ;;
        ru:ssh_user_sudo_exists) printf 'Пользователь уже состоит в группе sudo.' ;;
        ru:ssh_user_sudo_added) printf 'Пользователь добавлен в группу sudo и членство проверено.' ;;
        ru:ssh_user_sudo_failed) printf 'Не удалось добавить пользователя в группу sudo или проверить результат.' ;;
        ru:ssh_user_authkeys_unsupported) printf 'Настроен нестандартный AuthorizedKeysFile. Изменения заблокированы; поддерживается ~/.ssh/authorized_keys и ~/.ssh/authorized_keys2.' ;;
        ru:ssh_user_key_invalid) printf 'Публичный ключ не прошёл проверку ssh-keygen.' ;;
        ru:ssh_user_key_duplicate) printf 'Такой ключ уже добавлен (совпадает fingerprint).' ;;
        ru:ssh_user_key_added) printf 'Публичный ключ добавлен, права и владелец проверены.' ;;
        ru:ssh_user_key_imported) printf 'Выбранный ключ импортирован.' ;;
        ru:ssh_user_key_source_missing) printf 'У исходного пользователя нет доступного файла authorized_keys.' ;;
        ru:ssh_user_key_index_invalid) printf 'Номер ключа указан неверно.' ;;
        ru:ssh_user_key_operation_failed) printf 'Не удалось безопасно добавить или импортировать SSH-ключ.' ;;
        ru:ssh_user_key_backup_label) printf 'Резервная копия authorized_keys' ;;

        ru:effective_title) printf 'ОСНОВНЫЕ ЭФФЕКТИВНЫЕ НАСТРОЙКИ SSH' ;;
        ru:effective_port) printf 'Порт SSH' ;;
        ru:effective_empty_password) printf 'Пустые пароли' ;;
        ru:effective_alive_interval) printf 'Интервал проверки клиента' ;;
        ru:effective_alive_count) printf 'Количество проверок клиента' ;;
        ru:effective_root) printf 'Вход root' ;;
        ru:effective_password) printf 'Вход по паролю' ;;
        ru:effective_pubkey) printf 'Вход по ключу' ;;
        ru:effective_tries) printf 'Максимум попыток входа' ;;
        ru:effective_grace) printf 'Время на авторизацию' ;;
        ru:effective_x11) printf 'Перенаправление X11' ;;
        ru:effective_tcp) printf 'TCP-перенаправление' ;;
        ru:effective_keepalive) printf 'Интервал проверки соединения' ;;
        ru:effective_enabled) printf 'Включено' ;;
        ru:effective_disabled) printf 'Отключено' ;;
        ru:effective_allowed) printf 'Разрешён' ;;
        ru:effective_denied) printf 'Запрещён' ;;
        ru:effective_key_only) printf 'Только по ключу' ;;
        ru:effective_seconds) printf 'сек.' ;;
        ru:effective_unknown) printf 'не определено' ;;
        ru:audit_title) printf 'АУДИТ БЕЗОПАСНОСТИ SSH (ТОЛЬКО ЧТЕНИЕ)' ;;
        ru:audit_status) printf 'СТАТУС' ;;
        ru:audit_check) printf 'ПРОВЕРКА' ;;
        ru:audit_details) printf 'РЕЗУЛЬТАТ' ;;
        ru:audit_summary) printf 'ИТОГО' ;;
        ru:audit_ok) printf 'норма' ;;
        ru:audit_warnings) printf 'предупреждений' ;;
        ru:audit_errors) printf 'ошибок' ;;
        ru:audit_info) printf 'справочно' ;;
        ru:editor_unsupported) printf 'Структура Include/Match не поддерживается редактором. Просмотр доступен, запись заблокирована.' ;;
        ru:editor_title) printf 'РЕДАКТОР КОНФИГУРАЦИИ SSH' ;;
        ru:editor_current) printf 'Текущие эффективные параметры' ;;
        ru:editor_choice) printf 'Выберите параметр' ;;
        ru:editor_invalid_choice) printf 'Некорректный выбор. Изменения не внесены.' ;;
        ru:editor_port_disabled) printf 'Изменение порта SSH заблокировано проверками безопасности.' ;;
        ru:editor_candidate_failed) printf 'Не удалось подготовить или проверить кандидат. Исходная конфигурация не изменена.' ;;
        ru:editor_source_ambiguous) printf 'Не удалось однозначно определить источник параметра. Изменения не внесены.' ;;
        ru:editor_value_root) printf 'Значение (yes / no / prohibit-password)' ;;
        ru:editor_value_yesno) printf 'Значение (yes / no)' ;;
        ru:editor_value_tries) printf 'Количество попыток (1–10)' ;;
        ru:editor_value_grace) printf 'Время в секундах (1–600)' ;;
        ru:editor_value_integer) printf 'Введите целое число' ;;
        ru:editor_value_tcp_forward) printf 'Значение (yes / no / all / local / remote)' ;;
        ru:editor_value_port) printf 'Новый порт SSH (1–65535)' ;;
        ru:editor_port_firewall_hint) printf 'Скрипт автоматически добавит правило UFW. Сначала откройте TCP-порт в firewall провайдера.' ;;
        ru:editor_port_firewall_confirm) printf 'Порт разрешён в firewall провайдера? Введите YES:' ;;
        ru:editor_ufw_rule_added) printf 'Новое разрешающее правило UFW добавлено и проверено.' ;;
        ru:editor_ufw_rule_exists) printf 'Разрешающее правило UFW для этого порта уже существует.' ;;
        ru:editor_ufw_rule_retained) printf 'Правило UFW оставлено для восстановления доступа. Проверьте конфигурацию SSH и firewall.' ;;
        ru:editor_ufw_missing) printf 'UFW не установлен. Смена порта отменена: автоматическое изменение firewall невозможно.' ;;
        ru:editor_ufw_add_failed) printf 'Не удалось добавить или проверить разрешающее правило UFW. Конфигурация SSH не изменена.' ;;
        ru:editor_port_success_hint) printf 'Проверьте новое SSH-подключение во втором терминале. Старое правило firewall не удалялось; текущую сессию пока не закрывайте.' ;;
        ru:editor_alternate_auth_confirm) printf 'Проверили альтернативный вход по паролю в отдельном SSH-сеансе? Введите YES:' ;;
        ru:editor_key_confirm) printf 'Проверили вход по ключу в отдельном SSH-сеансе? Введите YES:' ;;
        ru:editor_admin_name) printf 'Имя альтернативного sudo/wheel администратора:' ;;
        ru:editor_admin_confirm) printf 'Проверили вход этого администратора в отдельном SSH-сеансе? Введите YES:' ;;
        ru:editor_apply_confirm) printf 'Для применения введите APPLY:' ;;
        ru:preflight_title) printf 'ПРОВЕРКА ГОТОВНОСТИ SSH (БЕЗ ИЗМЕНЕНИЙ)' ;;
        ru:socket_manual) printf 'Для использования редактора сначала вручную переведите SSH на обычный режим ssh.service. Не отключайте ssh.socket без доступа через консоль провайдера и проверки способа запуска SSH.' ;;
        ru:no_changes) printf 'Изменения не вносились.' ;;
        ru:editor_no_changes) printf 'Редактор не выполнил никаких изменений.' ;;
        ru:effective_full_hint) printf 'Показаны только основные параметры безопасности. Полный вывод sshd -T скрыт, чтобы не перегружать экран.' ;;
        ru:language_title) printf 'ВЫБОР ЯЗЫКА / LANGUAGE SELECTION' ;;
        ru:language_prompt) printf 'Выберите язык интерфейса:' ;;
        ru:language_ru) printf 'Русский' ;;
        ru:language_en) printf 'Английский' ;;
        en:app_title) printf 'SERVER SECURITY CONFIGURATION SCRIPT' ;;
        en:os_label) printf 'OS' ;;
        en:version_label) printf 'Version' ;;
        en:main_title) printf 'MAIN MENU' ;;
        en:main_1) printf 'Security overview (read-only)' ;;
        en:main_2) printf 'SSH and access management' ;;
        en:main_3) printf 'Firewall and network settings' ;;
        en:main_4) printf 'Automatic security updates' ;;
        en:main_5) printf 'Brute-force protection (Fail2Ban)' ;;
        en:fail2ban_title) printf 'FAIL2BAN PROTECTION' ;;
        en:fail2ban_menu_settings) printf 'Fail2Ban settings' ;;
        en:fail2ban_menu_install) printf 'Install Fail2Ban' ;;
        en:fail2ban_menu_remove) printf 'Remove Fail2Ban (keep configuration)' ;;
        en:fail2ban_not_installed) printf 'Fail2Ban is not installed' ;;
        en:fail2ban_package_installed) printf 'Fail2Ban package is installed' ;;
        en:fail2ban_package_missing) printf 'Fail2Ban package is not installed' ;;
        en:fail2ban_service_active) printf 'Service is active' ;;
        en:fail2ban_service_inactive) printf 'Service is inactive' ;;
        en:fail2ban_service_disabled) printf 'Service startup is disabled' ;;
        en:fail2ban_config_valid) printf 'Configuration validation passed' ;;
        en:fail2ban_edit_bantime) printf 'Change ban time (bantime)' ;;
        en:fail2ban_edit_findtime) printf 'Change failure window (findtime)' ;;
        en:fail2ban_edit_maxretry) printf 'Change retry limit (maxretry)' ;;
        en:fail2ban_edit_backend) printf 'Change log backend (backend)' ;;
        en:fail2ban_edit_port) printf 'Change SSH port (port)' ;;
        en:fail2ban_current_values) printf 'Current SSH protection settings' ;;
        en:fail2ban_label_config) printf 'Fail2Ban configuration' ;;
        en:fail2ban_label_jails) printf 'Configured jails' ;;
        en:fail2ban_config_invalid) printf 'Configuration validation failed' ;;
        en:fail2ban_jail_enabled) printf 'SSH jail is active' ;;
        en:fail2ban_jail_missing) printf 'SSH jail is missing or inactive' ;;
        en:fail2ban_banned_count) printf 'Banned IPs' ;;
        en:fail2ban_currently_banned) printf 'Current bans' ;;
        en:fail2ban_banned_none) printf 'No banned IPs' ;;
        en:fail2ban_audit_title) printf 'FAIL2BAN STATUS AND PROTECTION' ;;
        en:fail2ban_install_confirm) printf 'Type INSTALL to install Fail2Ban:' ;;
        en:fail2ban_remove_confirm) printf 'Type DELETE to uninstall Fail2Ban:' ;;
        en:fail2ban_install_done) printf 'Fail2Ban installed and enabled at boot.' ;;
        en:fail2ban_remove_done) printf 'Fail2Ban removed. Configuration files were preserved.' ;;
        en:fail2ban_operation_failed) printf 'Fail2Ban operation failed. Review the output and logs.' ;;
        en:fail2ban_settings_stage) printf 'Core SSH protection settings for Fail2Ban.' ;;
        en:fail2ban_setting_bantime) printf 'Ban duration (seconds, -1 means permanent)' ;;
        en:fail2ban_setting_findtime) printf 'Failure counting window (seconds)' ;;
        en:fail2ban_setting_maxretry) printf 'Failures before ban' ;;
        en:fail2ban_setting_backend) printf 'Log reader backend (systemd / auto / polling)' ;;
        en:fail2ban_setting_port) printf 'SSH port (number or ssh)' ;;
        en:fail2ban_setting_invalid) printf 'Invalid value. No changes were applied.' ;;
        en:fail2ban_config_backup) printf 'Configuration backup' ;;
        en:fail2ban_config_apply_success) printf 'Fail2Ban settings saved and applied.' ;;
        en:fail2ban_config_apply_failed) printf 'Could not apply Fail2Ban settings. Previous configuration restored.' ;;
        en:fail2ban_config_apply_inactive) printf 'Configuration saved; service is inactive, so it was not restarted.' ;;
        en:fail2ban_email_stage) printf 'Email notification setup will be added in the next development stage.' ;;        en:fail2ban_email_configure) printf 'Configure or change SMTP server' ;;
        en:fail2ban_email_test) printf 'Send test email' ;;
        en:fail2ban_email_remove) printf 'Remove SMTP settings' ;;
        en:fail2ban_email_status_ready) printf 'SMTP is configured; a test message can be sent.' ;;
        en:fail2ban_email_status_missing) printf 'SMTP is not configured yet.' ;;
        en:fail2ban_email_host) printf 'SMTP server hostname or IP address' ;;
        en:fail2ban_email_port) printf 'SMTP port (usually 587 or 465)' ;;
        en:fail2ban_email_tls) printf 'TLS mode (starttls / tls / none)' ;;
        en:fail2ban_email_sender) printf 'Sender email address' ;;
        en:fail2ban_email_recipient) printf 'Notification recipient email address' ;;
        en:fail2ban_email_auth) printf 'Use SMTP authentication (yes/no)' ;;
        en:fail2ban_email_username) printf 'SMTP username' ;;
        en:fail2ban_email_password) printf 'SMTP password (hidden input)' ;;
        en:fail2ban_email_invalid) printf 'Invalid SMTP settings. Check the values you entered.' ;;
        en:fail2ban_email_msmtp_missing) printf 'msmtp is not installed.' ;;
        en:fail2ban_email_msmtp_install) printf 'Install the msmtp mail client? (yes/no)' ;;
        en:fail2ban_email_config_saved) printf 'SMTP settings saved. Configuration file permissions are 600.' ;;
        en:fail2ban_email_config_failed) printf 'Could not save or validate SMTP configuration.' ;;
        en:fail2ban_email_test_success) printf 'Test email sent successfully.' ;;
        en:fail2ban_email_test_failed) printf 'Could not send test email. Check SMTP settings and logs.' ;;
        en:fail2ban_email_remove_confirm) printf 'Type DELETE to remove SMTP settings:' ;;
        en:fail2ban_email_removed) printf 'SMTP settings removed. Backups were preserved.' ;;
        en:fail2ban_email_not_configured) printf 'Configure an SMTP server first.' ;;
        en:updates_title) printf 'AUTOMATIC SECURITY UPDATES' ;;
        en:updates_section_apt) printf 'APT UPDATE POLICY' ;;
        en:updates_section_timers) printf 'APT UPDATE SCHEDULE' ;;
        en:updates_section_reboot) printf 'AUTOMATIC REBOOT' ;;
        en:updates_menu_updates_enable) printf 'Enable automatic security updates' ;;
        en:updates_menu_updates_disable) printf 'Disable automatic security updates' ;;
        en:updates_menu_3) printf 'Check updates (dry-run only)' ;;
        en:updates_menu_reboot_enable) printf 'Enable automatic reboot after updates' ;;
        en:updates_menu_reboot_disable) printf 'Disable automatic reboot after updates' ;;
        en:updates_menu_4) printf 'Check updates (dry-run only)' ;;
        en:updates_package_installed) printf 'unattended-upgrades package is installed' ;;
        en:updates_package_missing) printf 'unattended-upgrades package is not installed' ;;
        en:updates_package_install_failed) printf 'Could not install unattended-upgrades.' ;;
        en:updates_lists_state) printf 'Automatic APT package-list refresh' ;;
        en:updates_upgrade_state) printf 'Automatic package installation' ;;
        en:updates_timer_state) printf 'Systemd timer' ;;
        en:updates_policy_enabled) printf 'Enabled' ;;
        en:updates_policy_disabled) printf 'Disabled' ;;
        en:updates_policy_partial) printf 'Partially configured' ;;
        en:updates_schedule_daily) printf 'Daily at' ;;
        en:updates_schedule_delay) printf 'Random delay' ;;
        en:updates_schedule_accuracy) printf 'Schedule accuracy' ;;
        en:updates_schedule_missed) printf 'Missed run' ;;
        en:updates_schedule_no_delay) printf 'none' ;;
        en:updates_schedule_one_minute) printf '1 minute' ;;
        en:updates_schedule_default) printf 'default' ;;
        en:updates_schedule_catch_up_yes) printf 'runs after boot' ;;
        en:updates_schedule_catch_up_no) printf 'not replayed' ;;
        en:updates_schedule_unknown) printf 'unknown' ;;
        en:updates_timer_not_configured) printf 'Schedule is not configured' ;;
        en:updates_timer_masked) printf 'An APT timer is masked. Unmask it manually first; the script will not change this state.' ;;
        en:updates_timer_failed) printf 'Could not enable and verify the apt-daily timers.' ;;
        en:updates_reboot_state) printf 'Automatic reboot' ;;
        en:updates_reboot_enabled) printf 'Enabled in the current configuration. The script did not change it.' ;;
        en:updates_reboot_disabled) printf 'Disabled or unset (Ubuntu default is false).' ;;
        en:updates_origins_note) printf 'Update origins are inherited from 50unattended-upgrades; third-party repositories are not added automatically.' ;;
        en:updates_enable_warning) printf 'Daily APT package-list refresh and unattended installation from the already configured allowed origins will be enabled. Existing APT schedules will be preserved. The automatic-reboot policy will not change.' ;;
        en:updates_disable_warning) printf 'Daily APT timers and automatic package installation will be disabled. Installed packages and manual APT use are not affected. The independent automatic-reboot preference will be retained.' ;;
        en:updates_confirm_enable) printf 'Type ENABLE to continue:' ;;
        en:updates_confirm_disable) printf 'Type DISABLE to continue:' ;;
        en:updates_reboot_enable_warning) printf 'WARNING: if an update requires a reboot, the VPS will restart at the configured time even when SSH/VPN users are active. All current connections will be interrupted.' ;;
        en:updates_reboot_disable_warning) printf 'Automatic reboot after unattended-upgrades will be disabled. Automatic updates and their APT schedule will continue.' ;;
        en:updates_confirm_reboot_enable) printf 'Type ENABLE-REBOOT to continue:' ;;
        en:updates_confirm_reboot_disable) printf 'Type DISABLE-REBOOT to continue:' ;;
        en:updates_reboot_enable_success) printf 'Automatic reboot is enabled. Its schedule and logged-in-user behavior were verified.' ;;
        en:updates_reboot_disable_success) printf 'Automatic reboot is disabled. Automatic updates are not affected.' ;;
        en:updates_enable_success) printf 'Automatic updates are enabled and verified.' ;;
        en:updates_disable_success) printf 'Automatic updates are disabled and verified.' ;;
        en:updates_enable_failed) printf 'Could not safely enable automatic updates.' ;;
        en:updates_disable_failed) printf 'Could not disable automatic updates.' ;;
        en:updates_lock_busy) printf 'An APT/dpkg operation is running. Wait for it to finish and try again.' ;;
        en:updates_lock_check_failed) printf 'Could not check APT locks. The operation was cancelled.' ;;
        en:updates_config_unmanaged) printf 'The managed APT policy file already exists but has no script marker. It will not be overwritten.' ;;
        en:updates_config_unsafe) printf 'The APT configuration directory or file has an unsafe type, owner, or permissions.' ;;
        en:updates_config_verify_failed) printf 'APT did not confirm the requested effective settings. The previous configuration was restored.' ;;
        en:updates_backup_label) printf 'APT policy backup' ;;
        en:updates_dryrun_missing) printf 'unattended-upgrade command not found. Install unattended-upgrades first.' ;;
        en:updates_dryrun_start) printf 'Starting update simulation. No packages will be installed.' ;;
        en:updates_dryrun_success) printf 'Simulation completed. No package changes were made.' ;;
        en:updates_dryrun_failed) printf 'Simulation failed. Review the output and APT logs.' ;;
        en:main_0) printf 'Exit' ;;
        en:select_option) printf 'Select an option' ;;
        en:pause) printf 'Press Enter to return to the menu...' ;;
        en:back) printf 'Back' ;;
        en:invalid_choice) printf 'Invalid selection.' ;;
        en:exit_done) printf 'Exit complete.' ;;
        en:system_audit_title) printf 'SYSTEM SECURITY OVERVIEW' ;;
        en:ssh_menu_title) printf 'SSH AND ACCESS MANAGEMENT' ;;
        en:ssh_1) printf 'SSH security overview' ;;
        en:ssh_2) printf 'User access keys' ;;
        en:ssh_3) printf 'Server host keys' ;;
        en:ssh_4) printf 'SSH configuration editor' ;;
        en:ssh_5) printf 'SSH configuration backup' ;;
        en:ssh_6) printf 'User and SSH key management' ;;
        en:ssh_users_title) printf 'USER AND SSH KEY MANAGEMENT' ;;
        en:ssh_user_menu_1) printf 'Create a user' ;;
        en:ssh_user_menu_2) printf 'Add a user to the sudo group' ;;
        en:ssh_user_menu_3) printf 'Add a public SSH key manually' ;;
        en:ssh_user_menu_4) printf 'Import a key from another user' ;;
        en:ssh_user_menu_5) printf 'View access keys' ;;
        en:ssh_user_menu_6) printf 'Delete an existing user' ;;
        en:ssh_user_delete_uid) printf 'UID' ;;
        en:ssh_user_delete_group) printf 'Primary group' ;;
        en:ssh_user_delete_home) printf 'Home directory' ;;
        en:ssh_user_delete_shell) printf 'Shell' ;;
        en:ssh_user_delete_mode_prompt) printf 'Choose deletion mode' ;;
        en:ssh_user_delete_keep_home) printf 'Delete account, keep the home directory' ;;
        en:ssh_user_delete_remove_home) printf 'Delete account and home directory' ;;
        en:ssh_user_delete_cancelled) printf 'Deletion cancelled.' ;;
        en:ssh_user_delete_keep_confirm) printf 'To confirm, type DELETE followed by the username:' ;;
        en:ssh_user_delete_home_confirm) printf 'WARNING: the home directory and mail spool will be removed. Type DELETE-HOME followed by the username:' ;;
        en:ssh_user_delete_done_keep) printf 'Account deleted. Home directory was preserved.' ;;
        en:ssh_user_delete_done_home) printf 'Account and home directory deleted.' ;;
        en:ssh_user_delete_protected) printf 'Deleting root, a system account, or the current administrator is blocked.' ;;
        en:ssh_user_delete_processes) printf 'The user has running processes or SSH sessions. Stop them normally and try again.' ;;
        en:ssh_user_delete_process_check) printf 'Could not verify the user process list. Deletion is blocked.' ;;
        en:ssh_user_delete_home_unsafe) printf 'Home removal is allowed only for a normal /home/USERNAME directory with the correct owner. Choose to keep the data.' ;;
        en:ssh_user_delete_uid_min) printf 'Could not determine UID_MIN from /etc/login.defs. Deletion is blocked.' ;;
        en:ssh_user_delete_confirm_mismatch) printf 'Confirmation did not match. Nothing was deleted.' ;;
        en:ssh_user_delete_failed) printf 'Could not delete the account or verify the result.' ;;
        en:ssh_user_delete_binary_missing) printf 'The userdel command was not found.' ;;
        en:ssh_user_name_prompt) printf 'Enter username' ;;
        en:ssh_user_source_prompt) printf 'Username to import a key from' ;;
        en:ssh_user_key_prompt) printf 'Paste one line containing the public SSH key' ;;
        en:ssh_user_key_index_prompt) printf 'Select the key number to import' ;;
        en:ssh_user_create_sudo_prompt) printf 'Add the new user to the sudo group? [y/N]' ;;
        en:ssh_user_invalid) printf 'Invalid username. Use lowercase Latin letters, digits, _ and -.' ;;
        en:ssh_user_exists) printf 'The user already exists.' ;;
        en:ssh_user_not_found) printf 'User not found.' ;;
        en:ssh_user_created) printf 'User created. Set its password in the standard adduser prompt.' ;;
        en:ssh_user_create_failed) printf 'The account could not be created or verified.' ;;
        en:ssh_user_sudo_group_missing) printf 'The sudo group was not found.' ;;
        en:ssh_user_sudo_exists) printf 'The user is already a member of the sudo group.' ;;
        en:ssh_user_sudo_added) printf 'User added to the sudo group and membership verified.' ;;
        en:ssh_user_sudo_failed) printf 'Could not add the user to sudo or verify the result.' ;;
        en:ssh_user_authkeys_unsupported) printf 'A custom AuthorizedKeysFile is configured. Changes are blocked; only ~/.ssh/authorized_keys and ~/.ssh/authorized_keys2 are supported.' ;;
        en:ssh_user_key_invalid) printf 'The public key failed ssh-keygen validation.' ;;
        en:ssh_user_key_duplicate) printf 'This key is already installed (matching fingerprint).' ;;
        en:ssh_user_key_added) printf 'Public key added; ownership and permissions verified.' ;;
        en:ssh_user_key_imported) printf 'Selected public key imported.' ;;
        en:ssh_user_key_source_missing) printf 'The source user has no accessible authorized_keys file.' ;;
        en:ssh_user_key_index_invalid) printf 'The selected key number is invalid.' ;;
        en:ssh_user_key_operation_failed) printf 'The SSH key could not be added or imported safely.' ;;
        en:ssh_user_key_backup_label) printf 'authorized_keys backup' ;;

        en:effective_title) printf 'EFFECTIVE SSH SECURITY SETTINGS' ;;
        en:effective_port) printf 'SSH port(s)' ;;
        en:effective_empty_password) printf 'Empty passwords' ;;
        en:effective_alive_interval) printf 'Client keepalive interval' ;;
        en:effective_alive_count) printf 'Client keepalive count' ;;
        en:effective_root) printf 'Root login' ;;
        en:effective_password) printf 'Password authentication' ;;
        en:effective_pubkey) printf 'Public-key authentication' ;;
        en:effective_tries) printf 'Maximum authentication attempts' ;;
        en:effective_grace) printf 'Login grace time' ;;
        en:effective_x11) printf 'X11 forwarding' ;;
        en:effective_tcp) printf 'TCP forwarding' ;;
        en:effective_keepalive) printf 'Client keepalive interval' ;;
        en:effective_enabled) printf 'Enabled' ;;
        en:effective_disabled) printf 'Disabled' ;;
        en:effective_allowed) printf 'Allowed' ;;
        en:effective_denied) printf 'Denied' ;;
        en:effective_key_only) printf 'Key-only' ;;
        en:effective_seconds) printf 'sec.' ;;
        en:effective_unknown) printf 'unknown' ;;
        en:audit_title) printf 'SSH SECURITY AUDIT (READ-ONLY)' ;;
        en:audit_status) printf 'STATUS' ;;
        en:audit_check) printf 'CHECK' ;;
        en:audit_details) printf 'RESULT' ;;
        en:audit_summary) printf 'SUMMARY' ;;
        en:audit_ok) printf 'OK' ;;
        en:audit_warnings) printf 'warnings' ;;
        en:audit_errors) printf 'errors' ;;
        en:audit_info) printf 'info' ;;
        en:editor_unsupported) printf 'This Include/Match layout is not supported by the editor. Inspection is available, but writes are blocked.' ;;
        en:editor_title) printf 'SSH CONFIGURATION EDITOR' ;;
        en:editor_current) printf 'Current effective settings' ;;
        en:editor_choice) printf 'Select a setting' ;;
        en:editor_invalid_choice) printf 'Invalid choice. No changes were made.' ;;
        en:editor_port_disabled) printf 'SSH port change was blocked by the safety checks.' ;;
        en:editor_candidate_failed) printf 'Could not stage or validate the candidate. The original configuration was not changed.' ;;
        en:editor_source_ambiguous) printf 'Could not uniquely determine the directive source. No changes were made.' ;;
        en:editor_value_root) printf 'Value (yes / no / prohibit-password)' ;;
        en:editor_value_yesno) printf 'Value (yes / no)' ;;
        en:editor_value_tries) printf 'Authentication attempts (1–10)' ;;
        en:editor_value_grace) printf 'Time in seconds (1–600)' ;;
        en:editor_value_integer) printf 'Enter an integer' ;;
        en:editor_value_tcp_forward) printf 'Value (yes / no / all / local / remote)' ;;
        en:editor_value_port) printf 'New SSH port (1–65535)' ;;
        en:editor_port_firewall_hint) printf 'The script will add the UFW rule automatically. Open the TCP port in your provider firewall first.' ;;
        en:editor_port_firewall_confirm) printf 'Is the port allowed in your provider firewall? Type YES:' ;;
        en:editor_ufw_rule_added) printf 'A new UFW allow rule was added and verified.' ;;
        en:editor_ufw_rule_exists) printf 'A UFW allow rule for this port already exists.' ;;
        en:editor_ufw_rule_retained) printf 'The UFW rule was retained for recovery. Check SSH configuration and firewall state.' ;;
        en:editor_ufw_missing) printf 'UFW is not installed. Port change cancelled because firewall automation is unavailable.' ;;
        en:editor_ufw_add_failed) printf 'Could not add or verify the UFW allow rule. SSH configuration was not changed.' ;;
        en:editor_port_success_hint) printf 'Test a new SSH connection in a second terminal. The old firewall rule was not removed; keep this session open for now.' ;;
        en:editor_alternate_auth_confirm) printf 'Verified alternative password login in a separate SSH session? Type YES:' ;;
        en:editor_key_confirm) printf 'Verified key login in a separate SSH session? Type YES:' ;;
        en:editor_admin_name) printf 'Alternative sudo/wheel administrator username:' ;;
        en:editor_admin_confirm) printf 'Verified this administrator in a separate SSH session? Type YES:' ;;
        en:editor_apply_confirm) printf 'Type APPLY to continue:' ;;
        en:preflight_title) printf 'SSH EDITOR PREFLIGHT (READ-ONLY)' ;;
        en:socket_manual) printf 'To use the editor, first migrate SSH to regular ssh.service mode manually. Do not disable ssh.socket without provider-console access and a verified SSH startup path.' ;;
        en:no_changes) printf 'No changes were made.' ;;
        en:editor_no_changes) printf 'The editor did not make any changes.' ;;
        en:effective_full_hint) printf 'Only security-relevant settings are shown. Full sshd -T output is hidden to keep this screen readable.' ;;
        en:language_title) printf 'LANGUAGE SELECTION / ВЫБОР ЯЗЫКА' ;;
        en:language_prompt) printf 'Choose interface language:' ;;
        en:language_ru) printf 'Russian' ;;
        en:language_en) printf 'English' ;;

        ru:ssh_overview_title) printf 'ОБЗОР БЕЗОПАСНОСТИ SSH' ;;
        ru:ssh_keys_title) printf 'КЛЮЧИ ДОСТУПА ПОЛЬЗОВАТЕЛЕЙ' ;;
        ru:ssh_hostkeys_title) printf 'КЛЮЧИ САМОГО СЕРВЕРА' ;;
        ru:ssh_backup_title) printf 'РЕЗЕРВНАЯ КОПИЯ SSH' ;;
        ru:ssh_editor_title) printf 'РЕДАКТОР КОНФИГУРАЦИИ SSH' ;;
        ru:ssh_preflight_title) printf 'ПРОВЕРКА ГОТОВНОСТИ SSH' ;;
        ru:editor_group_auth) printf 'АУТЕНТИФИКАЦИЯ' ;;
        ru:editor_group_session) printf 'ПАРАМЕТРЫ СЕАНСА' ;;
        ru:editor_group_network) printf 'СЕТЕВЫЕ ПАРАМЕТРЫ' ;;
        ru:editor_option_root) printf 'Вход root' ;;
        ru:editor_option_password) printf 'Авторизация по паролю' ;;
        ru:editor_option_pubkey) printf 'Авторизация по ключу' ;;
        ru:editor_option_empty_password) printf 'Запрет пустых паролей' ;;
        ru:editor_option_tcp_forward) printf 'TCP-перенаправление' ;;
        ru:editor_option_x11) printf 'Перенаправление X11' ;;
        ru:editor_option_alive_interval) printf 'Интервал проверки активности' ;;
        ru:editor_option_alive_count) printf 'Количество проверок активности' ;;
        ru:editor_option_tries) printf 'Максимум попыток входа' ;;
        ru:editor_option_grace) printf 'Время на авторизацию' ;;
        ru:editor_option_port) printf 'Изменение порта SSH' ;;
        ru:editor_option_cancel) printf 'Отмена' ;;
        ru:editor_prompt_value) printf 'Новое значение' ;;
        ru:editor_prompt_choice) printf 'Выберите параметр' ;;
        ru:editor_prompt_apply) printf 'Для применения введите APPLY' ;;
        ru:editor_apply_success) printf 'Настройка применена, служба SSH перезагружена.' ;;
        ru:editor_backup_label) printf 'Резервная копия' ;;
        ru:editor_cancelled) printf 'Операция отменена. Изменения не внесены.' ;;
        ru:editor_preflight_blocked) printf 'Редактор не запущен. Сначала устраните причину ниже.' ;;
        ru:preflight_socket_active) printf 'Служба ssh.socket активна. Изменение конфигурации заблокировано, чтобы не нарушить socket activation.' ;;
        ru:preflight_socket_unknown) printf 'Не удалось определить состояние ssh.socket. Изменения заблокированы.' ;;
        ru:preflight_config_invalid) printf 'Текущая конфигурация не проходит проверку sshd -t.' ;;
        ru:preflight_config_missing) printf 'Файл /etc/ssh/sshd_config отсутствует, небезопасен или является ссылкой.' ;;
        ru:preflight_dropin_unsafe) printf 'Каталог sshd_config.d имеет небезопасный тип или является символической ссылкой.' ;;
        ru:preflight_sshd_missing) printf 'Не найден исполняемый файл OpenSSH sshd.' ;;
        ru:preflight_systemctl_missing) printf 'Не найден systemctl. Состояние ssh.socket проверить невозможно.' ;;
        ru:preflight_ready) printf 'Проверки пройдены. Можно открыть редактор.' ;;
        ru:preflight_generic) printf 'Предварительная проверка не пройдена. Файлы не изменялись.' ;;
        ru:backup_created) printf 'Резервная копия создана.' ;;
        ru:backup_failed) printf 'Не удалось создать резервную копию.' ;;
        en:ssh_overview_title) printf 'SSH SECURITY OVERVIEW' ;;
        en:ssh_keys_title) printf 'USER ACCESS KEYS' ;;
        en:ssh_hostkeys_title) printf 'SERVER HOST KEYS' ;;
        en:ssh_backup_title) printf 'SSH BACKUP' ;;
        en:ssh_editor_title) printf 'SSH CONFIGURATION EDITOR' ;;
        en:ssh_preflight_title) printf 'SSH READINESS CHECK' ;;
        en:editor_group_auth) printf 'AUTHENTICATION' ;;
        en:editor_group_session) printf 'SESSION SETTINGS' ;;
        en:editor_group_network) printf 'NETWORK SETTINGS' ;;
        en:editor_option_root) printf 'Root login' ;;
        en:editor_option_password) printf 'Password authentication' ;;
        en:editor_option_pubkey) printf 'Public-key authentication' ;;
        en:editor_option_empty_password) printf 'Disallow empty passwords' ;;
        en:editor_option_tcp_forward) printf 'TCP forwarding' ;;
        en:editor_option_x11) printf 'X11 forwarding' ;;
        en:editor_option_alive_interval) printf 'ClientAliveInterval' ;;
        en:editor_option_alive_count) printf 'ClientAliveCountMax' ;;
        en:editor_option_tries) printf 'Maximum authentication attempts' ;;
        en:editor_option_grace) printf 'Login grace time' ;;
        en:editor_option_port) printf 'Change SSH port' ;;
        en:editor_option_cancel) printf 'Cancel' ;;
        en:editor_prompt_value) printf 'New value' ;;
        en:editor_prompt_choice) printf 'Select a setting' ;;
        en:editor_prompt_apply) printf 'Type APPLY to commit the change' ;;
        en:editor_apply_success) printf 'Setting applied and SSH service reloaded.' ;;
        en:editor_backup_label) printf 'Backup' ;;
        en:editor_cancelled) printf 'Cancelled. No changes were made.' ;;
        en:editor_preflight_blocked) printf 'The editor was not started. Resolve the reason below first.' ;;
        en:preflight_socket_active) printf 'ssh.socket is active. Editing is blocked to avoid disrupting socket activation.' ;;
        en:preflight_socket_unknown) printf 'The state of ssh.socket could not be determined. Changes are blocked.' ;;
        en:preflight_config_invalid) printf 'The current configuration failed sshd -t validation.' ;;
        en:preflight_config_missing) printf '/etc/ssh/sshd_config is missing, unsafe, or a symlink.' ;;
        en:preflight_dropin_unsafe) printf 'The sshd_config.d directory has an unsafe type or is a symlink.' ;;
        en:preflight_sshd_missing) printf 'The OpenSSH sshd executable was not found.' ;;
        en:preflight_systemctl_missing) printf 'systemctl was not found; ssh.socket state cannot be checked.' ;;
        en:preflight_ready) printf 'Preflight checks passed. The editor can be opened.' ;;
        en:preflight_generic) printf 'Preflight failed. No files were changed.' ;;
        en:backup_created) printf 'Backup created.' ;;
        en:backup_failed) printf 'Backup creation failed.' ;;
        ru:root_required) printf 'Запустите скрипт от root (например: sudo bash script.sh).' ;;
        ru:os_release_missing) printf 'Файл /etc/os-release недоступен.' ;;
        ru:error_line) printf 'Команда завершилась с ошибкой (код, строка)' ;;
        en:error_line) printf 'Command failed (exit code, line)' ;;
        ru:interrupted) printf 'Получен сигнал прерывания. Выход без дальнейших изменений.' ;;
        en:interrupted) printf 'Interrupted. Exiting without making further changes.' ;;
        en:os_release_missing) printf 'The /etc/os-release file is not readable.' ;;
        ru:unsupported_os) printf 'Скрипт ориентирован на Ubuntu. Обнаружена ОС' ;;
        en:unsupported_os) printf 'This script is designed for Ubuntu. Detected OS' ;;
        ru:continue_os) printf 'Продолжить на неподтверждённой ОС?' ;;
        en:continue_os) printf 'Continue on an unverified operating system?' ;;
        en:root_required) printf 'Run this script as root (for example: sudo bash script.sh).' ;;
        ru:sshd_systemctl_required) printf 'Для редактора необходимы OpenSSH sshd и systemctl.' ;;
        en:sshd_systemctl_required) printf 'The editor requires OpenSSH sshd and systemctl.' ;;
        ru:sshd_resolve_failed) printf 'Не удалось определить безопасный путь к исполняемому файлу sshd.' ;;
        en:sshd_resolve_failed) printf 'Could not resolve a trusted path to the sshd executable.' ;;
        ru:sshd_path_unsafe) printf 'Определённый путь к sshd не является исполняемым абсолютным путём.' ;;
        en:sshd_path_unsafe) printf 'The resolved sshd path is not an executable absolute path.' ;;
        ru:unsupported_layout) printf 'Конфигурация содержит неподдерживаемые директивы Include/Match. Изменения заблокированы; доступен только просмотр.' ;;
        en:unsupported_layout) printf 'The configuration contains an unsupported Include/Match layout. Editing is blocked; read-only inspection is available.' ;;
        ru:match_layout_detected) printf 'Обнаружены блоки Match. Можно проверить контекст; запись доступна только для ограниченного набора условий.' ;;
        en:match_layout_detected) printf 'Match blocks detected. Context inspection is available; writes are limited to a narrow set of conditions.' ;;
        ru:current_effective) printf 'ТЕКУЩИЕ ЭФФЕКТИВНЫЕ ПАРАМЕТРЫ' ;;
        en:current_effective) printf 'CURRENT EFFECTIVE SETTINGS' ;;
        ru:proposed_change) printf 'ПРЕДЛАГАЕМОЕ ИЗМЕНЕНИЕ' ;;
        en:proposed_change) printf 'PROPOSED CHANGE' ;;
        ru:editor_diff_failed) printf 'Не удалось подготовить diff. Исходная конфигурация не изменена.' ;;
        en:editor_diff_failed) printf 'Could not create the proposed diff. The original configuration was not changed.' ;;
        ru:editor_validation_failed) printf 'Проверка безопасности или итогового значения не пройдена. Изменения не внесены.' ;;
        en:editor_validation_failed) printf 'Safety or effective-value validation failed. No changes were made.' ;;
        ru:editor_transaction_failed) printf 'Операция SSH не завершилась успешно. Проверьте сообщение выше и сохранённую резервную копию.' ;;
        en:editor_transaction_failed) printf 'The SSH transaction did not complete successfully. Review the message above and the retained backup.' ;;
        ru:editor_no_admin) printf 'Укажите имя альтернативного администратора.' ;;
        en:editor_no_admin) printf 'Enter the alternative administrator username.' ;;
        ru:editor_not_confirmed) printf 'Проверка не подтверждена. Изменения не внесены.' ;;
        en:editor_not_confirmed) printf 'Verification was not confirmed. No changes were made.' ;;
        ru:editor_value_invalid) printf 'Недопустимое значение. Изменения не внесены.' ;;
        en:editor_value_invalid) printf 'Invalid value. No changes were made.' ;;
        ru:editor_username_invalid) printf 'Недопустимое имя пользователя.' ;;
        en:editor_username_invalid) printf 'Invalid username.' ;;
        ru:editor_candidate_stage_failed) printf 'Не удалось подготовить временную конфигурацию.' ;;
        en:editor_candidate_stage_failed) printf 'Could not stage a temporary configuration.' ;;
        ru:editor_fingerprint_failed) printf 'Не удалось проверить контрольную сумму конфигурации.' ;;
        en:editor_fingerprint_failed) printf 'Could not fingerprint the configuration.' ;;
        ru:editor_tree_fingerprint_failed) printf 'Не удалось проверить Include-структуру конфигурации.' ;;
        en:editor_tree_fingerprint_failed) printf 'Could not fingerprint the Include configuration tree.' ;;
        ru:editor_config_changed) printf 'Конфигурация изменилась после предварительного просмотра. Откройте редактор заново.' ;;
        en:editor_config_changed) printf 'The configuration changed after preview. Reopen the editor.' ;;
        ru:editor_root_confirm) printf 'Подтвердите проверку отдельной учётной записи администратора.' ;;
        en:editor_root_confirm) printf 'Confirm that the separate administrator account has been verified.' ;;
        ru:editor_key_confirm_short) printf 'Проверен вход по ключу в отдельном SSH-сеансе? Введите YES:' ;;
        en:editor_key_confirm_short) printf 'Have you verified key login in a separate SSH session? Type YES:' ;;
        ru:editor_admin_confirm_short) printf 'Проверен вход альтернативного администратора в отдельном SSH-сеансе? Введите YES:' ;;
        en:editor_admin_confirm_short) printf 'Have you verified the alternative administrator in a separate SSH session? Type YES:' ;;
        ru:editor_apply_confirm_short) printf 'Введите APPLY для сохранения и перезагрузки SSH:' ;;
        en:editor_apply_confirm_short) printf 'Type APPLY to save the change and reload SSH:' ;;
        ru:editor_no_candidate) printf 'Не удалось создать временный файл для проверки.' ;;
        en:editor_no_candidate) printf 'Could not create a temporary inspection file.' ;;
        ru:ssh_command_missing) printf 'Команда sshd не найдена.' ;;
        en:ssh_command_missing) printf 'The sshd command was not found.' ;;
        ru:ssh_effective_failed) printf 'Не удалось получить эффективные настройки SSH.' ;;
        en:ssh_effective_failed) printf 'Could not read the effective SSH settings.' ;;
        ru:keys_readonly_hint) printf 'Содержимое приватных и публичных ключей не выводится.' ;;
        en:keys_readonly_hint) printf 'Private and public key contents are not displayed.' ;;

        ru:match_editor_title) printf 'РЕДАКТОР ПРАВИЛ MATCH' ;;
        en:match_editor_title) printf 'MATCH RULE EDITOR' ;;
        ru:match_editor_warning) printf 'Поддерживается один точный блок Match в основном файле. Include, шаблоны, отрицания, IPv6 и сложные условия не поддерживаются.' ;;
        en:match_editor_warning) printf 'Only one exact Match block in the main file is supported. Include, wildcards, negation, IPv6 and complex conditions are not supported.' ;;
        ru:match_condition_prompt) printf 'Выберите тип условия Match' ;;
        en:match_condition_prompt) printf 'Select Match condition type' ;;
        ru:match_condition_user) printf 'Точный пользователь' ;;
        en:match_condition_user) printf 'Exact user' ;;
        ru:match_condition_address) printf 'IPv4-сеть (CIDR)' ;;
        en:match_condition_address) printf 'IPv4 network (CIDR)' ;;
        ru:match_condition_both) printf 'Пользователь и IPv4-сеть' ;;
        en:match_condition_both) printf 'User and IPv4 network' ;;
        ru:match_exact_user_prompt) printf 'Имя пользователя для Match User' ;;
        en:match_exact_user_prompt) printf 'Username for Match User' ;;
        ru:match_address_prompt) printf 'Сеть IPv4 для Match Address (например, 192.0.2.0/24)' ;;
        en:match_address_prompt) printf 'IPv4 CIDR for Match Address (for example, 192.0.2.0/24)' ;;
        ru:match_effective_user_prompt) printf 'Пользователь для проверки эффективных настроек' ;;
        en:match_effective_user_prompt) printf 'Username for effective-configuration checks' ;;
        ru:match_hostname_prompt) printf 'Имя клиента, которое видит sshd' ;;
        en:match_hostname_prompt) printf 'Client hostname as seen by sshd' ;;
        ru:match_client_address_prompt) printf 'IP-адрес клиента для проверки' ;;
        en:match_client_address_prompt) printf 'Client IP address to evaluate' ;;
        ru:match_address_outside) printf 'Адрес клиента не входит в указанную сеть:' ;;
        en:match_address_outside) printf 'The client address is outside the specified network:' ;;
        ru:match_eval_failed) printf 'Не удалось рассчитать настройки для указанного контекста. Проверьте введённые данные и диагностику OpenSSH.' ;;
        en:match_eval_failed) printf 'Could not evaluate this connection context. Check the input and OpenSSH diagnostics.' ;;
        ru:match_context_report) printf 'ЭФФЕКТИВНЫЕ ПАРАМЕТРЫ ДЛЯ ВЫБРАННОГО КОНТЕКСТА' ;;
        en:match_context_report) printf 'EFFECTIVE SETTINGS FOR SELECTED CONTEXT' ;;
        ru:match_option_tries) printf 'Максимум попыток входа (3 / 4 / 5)' ;;
        en:match_option_tries) printf 'Maximum authentication attempts (3 / 4 / 5)' ;;
        ru:match_option_grace) printf 'Время на авторизацию (30 / 60 сек.)' ;;
        en:match_option_grace) printf 'Login grace time (30 / 60 sec.)' ;;
        ru:match_option_password) printf 'Авторизация по паролю (yes / no)' ;;
        en:match_option_password) printf 'Password authentication (yes / no)' ;;
        ru:match_choice_prompt) printf 'Выберите настройку' ;;
        en:match_choice_prompt) printf 'Select a setting' ;;
        ru:match_inspect_title) printf 'ПРОСМОТР КОНТЕКСТА MATCH (ТОЛЬКО ЧТЕНИЕ)' ;;
        en:match_inspect_title) printf 'MATCH CONTEXT INSPECTION (READ-ONLY)' ;;
        ru:match_inspect_hint) printf 'Будут показаны эффективные параметры для указанного подключения. Файлы не изменяются.' ;;
        en:match_inspect_hint) printf 'This shows effective settings for the selected connection. No files are modified.' ;;
        ru:match_connection_user) printf 'Имя пользователя подключения' ;;
        en:match_connection_user) printf 'Connection username' ;;
        ru:match_client_hostname) printf 'Имя клиента, которое видит sshd' ;;
        en:match_client_hostname) printf 'Client hostname as seen by sshd' ;;
        ru:match_client_ip) printf 'IP-адрес клиента' ;;
        en:match_client_ip) printf 'Client address' ;;
        ru:match_apply_success) printf 'Настройка Match применена, служба SSH перезагружена.' ;;
        en:match_apply_success) printf 'Match setting applied and SSH service reloaded.' ;;
        ru:match_condition_invalid) printf 'Условие Match или структура конфигурации не поддерживается.' ;;
        en:match_condition_invalid) printf 'This Match condition or configuration layout is not supported.' ;;
        ru:preflight_socket_mode) printf 'Обнаружен режим ssh.socket. Смена порта будет применяться через systemd.' ;;
        en:preflight_socket_mode) printf 'Socket activation detected. Port changes will be applied through systemd.' ;;
        ru:preflight_socket_port_supported) printf 'Поддержка смены порта подтверждена: sshd-socket-generator и KillMode=process.' ;;
        en:preflight_socket_port_supported) printf 'Port-change support confirmed: sshd-socket-generator and KillMode=process.' ;;
        ru:preflight_socket_port_unsupported) printf 'Смена порта отключена: генератор Ubuntu или KillMode=process не подтверждён.' ;;
        en:preflight_socket_port_unsupported) printf 'Port changes are disabled: Ubuntu generator or KillMode=process was not confirmed.' ;;
        ru:preflight_socket_unavailable) printf 'Сокет SSH активен, но состояние ssh.service или прослушивания не удалось подтвердить.' ;;
        en:preflight_socket_unavailable) printf 'SSH socket is active, but the ssh.service or listening state could not be verified.' ;;
        ru:preflight_socket_service_active) printf 'Служба SSH уже запущена: после сохранения она будет перечитана.' ;;
        en:preflight_socket_service_active) printf 'SSH service is already running; it will be reloaded after the change.' ;;
        ru:preflight_socket_service_inactive) printf 'Служба SSH сейчас не запущена: она не будет запущена принудительно, новые настройки применятся при следующем подключении.' ;;
        en:preflight_socket_service_inactive) printf 'SSH service is not running; it will not be started manually. New settings will be read on the next connection.' ;;
        ru:preflight_socket_reload) printf 'При активном сокете служба будет перезагружена только если уже запущена. Если она неактивна, новые настройки вступят в силу при следующем подключении.' ;;
        en:preflight_socket_reload) printf 'With socket activation, a running service is reloaded; if inactive, the new settings are read on the next connection.' ;;
        ru:preflight_runtime_dir_unsafe) printf 'Каталог /run или /run/sshd имеет небезопасные права, владельца или тип. Изменения заблокированы.' ;;
        en:preflight_runtime_dir_unsafe) printf '/run or /run/sshd has unsafe permissions, ownership, or type. Changes are blocked.' ;;
        ru:preflight_runtime_dir_created) printf 'Для проверки OpenSSH создан отсутствовавший runtime-каталог /run/sshd (права 0755).' ;;
        en:preflight_runtime_dir_created) printf 'Created the missing OpenSSH runtime directory /run/sshd (mode 0755) for validation.' ;;
        ru:editor_preview_file) printf 'Файл конфигурации' ;;
        en:editor_preview_file) printf 'Configuration file' ;;
        ru:editor_preview_parameter) printf 'Параметр' ;;
        en:editor_preview_parameter) printf 'Setting' ;;
        ru:editor_preview_current) printf 'Текущее значение' ;;
        en:editor_preview_current) printf 'Current value' ;;
        ru:editor_preview_new) printf 'Новое значение' ;;
        en:editor_preview_new) printf 'New value' ;;
        ru:editor_in_place_note) printf 'Существующая директива будет изменена на месте. Если найдена одна закомментированная строка, она будет активирована и обновлена; новая строка добавляться не будет.' ;;
        en:editor_in_place_note) printf 'The existing directive will be changed in place. A single matching commented line will be activated and updated; no new line will be appended.' ;;
        ru:editor_effective_mismatch) printf 'После сохранения OpenSSH не подтвердил ожидаемое эффективное значение. Изменение отменено, исходная конфигурация восстановлена.' ;;
        en:editor_effective_mismatch) printf 'OpenSSH did not report the expected effective value after saving. The change was cancelled and the original configuration restored.' ;;
        ru:editor_daemon_reloaded) printf 'Обнаружены изменения unit-файла systemd. Выполнен daemon-reload перед перечитыванием SSH.' ;;
        en:editor_daemon_reloaded) printf 'Systemd unit changes were detected. daemon-reload was run before reloading SSH.' ;;
        *) printf '%s' "$key" ;;
    esac
}

select_language() {
    local choice
    while true; do
        clear || true
        screen_title language_title
        printf '%s\n\n' "$(ui language_prompt)"
        printf '%s\n\n' 'Choose interface language / Выберите язык интерфейса:'
        printf '  [1] Русский / Russian\n'
        printf '  [2] English / Английский\n\n'
        read -r -p 'Select / Выбор [1-2]: ' choice || choice=2
        case "$choice" in
            1) LANGUAGE="ru"; return 0 ;;
            2) LANGUAGE="en"; return 0 ;;
            *) printf '\n'; warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
info()    { printf '%b' "${BLUE}[INFO]${NC} "; printf '%s\n' "$*"; }
success() { printf '%b' "${GREEN}[OK]${NC} "; printf '%s\n' "$*"; }
warning() { printf '%b' "${YELLOW}[WARNING]${NC} "; printf '%s\n' "$*"; }
error()   { printf '%b' "${RED}[ERROR]${NC} "; printf '%s\n' "$*" >&2; }
separator(){ printf '%b\n' "$GRAY──────────────────────────────────────────────────────────────$NC"; }

screen_title() {
    local title width
    title="$(ui "$1")"
    width=$(audit_terminal_width)
    printf '\n'
    printf '%b' "$CYAN"
    printf '  %s\n' "$title"
    printf '%b' "$NC"
    printf '%s\n' "$(printf '%*s' "$width" '' | sed 's/ /─/g')"
    printf '\n'
}

menu_item() {
    local number="$1" key="$2"
    printf '%b' "$CYAN"
    printf '  [%s]' "$number"
    printf '%b' "$NC"
    printf '  %s\n' "$(ui "$key")"
}


log_action() {
    [[ -d "$LOG_DIR" ]] || return 0
    printf '[%s] %s\n' "$(date '+%F %T')" "$*" >> "$LOG_FILE"
}

on_error() {
    local code=$? line=${1:-?}
    trap - ERR
    error "$(ui error_line) (${code}, ${line})."
    log_action "ERROR code=${code} line=${line}"
    return "$code"
}

on_interrupt() {
    printf '\n'
    warning "$(ui interrupted)"
    log_action "Interrupted by user"
    exit 130
}
pause_menu() {
    printf '\n'
    read -r -p "$(ui pause)" _ || true
}

confirm() {
    local prompt=${1:-$(ui continue_os)}
    local answer suffix
    if [[ "$LANGUAGE" == ru ]]; then suffix='[д/Н]'; else suffix='[y/N]'; fi
    read -r -p "$prompt $suffix: " answer || return 1
    [[ "$answer" =~ ^([Yy]|[Yy][Ee][Ss]|[Дд]|[Дд][Аа])$ ]]
}
check_root() {
    if (( EUID != 0 )); then
        error "$(ui root_required)"
        exit 1
    fi
}
check_os() {
    [[ -r /etc/os-release ]] || { error "$(ui os_release_missing)"; exit 1; }
    # shellcheck disable=SC1091
    source /etc/os-release
    OS_NAME=${NAME:-Linux}
    OS_VERSION=${VERSION_ID:-unknown}
    OS_ID=${ID:-unknown}
    if [[ "$OS_ID" != ubuntu ]]; then
        warning "$(ui unsupported_os): ${OS_NAME} ${OS_VERSION}."
        confirm "$(ui continue_os)" || exit 0
    fi
}
initialize() {
    install -d -m 700 "$LOG_DIR"
    touch "$LOG_FILE"
    chmod 600 "$LOG_FILE"
    log_action "Started v${SCRIPT_VERSION}"
}


show_header() {
    clear || true
    local title title_len left right
    title="$(ui app_title)"
    title_len=${#title}
    left=$(( (68 - title_len) / 2 ))
    right=$(( 68 - title_len - left ))
    (( left < 0 )) && left=0
    (( right < 0 )) && right=0

    printf '%b\n' "$CYAN╔════════════════════════════════════════════════════════════════════╗$NC"
    printf '%b' "$CYAN"
    printf '║'
    printf '%*s' "$left" ''
    printf '%s' "$title"
    printf '%*s' "$right" ''
    printf '║\n'
    printf '%b\n' "$CYAN╚════════════════════════════════════════════════════════════════════╝$NC"

    printf '%b' "$BLUE"
    printf '%s: ' "$(ui os_label)"
    printf '%s %s\n' "${OS_NAME:-Linux}" "${OS_VERSION:-unknown}"
    printf '%b' "$GRAY"
    printf '%s: ' "$(ui version_label)"
    printf '%b' "$NC"
    printf '%s\n\n' "$SCRIPT_VERSION"
    separator
}

# Audit result counters: audit is read-only; no remediation occurs here.
# Audit framework: structured results, strictly read-only.
AUDIT_OK=0; AUDIT_WARN=0; AUDIT_FAIL=0; AUDIT_INFO=0
AUDIT_ROWS=()

audit_reset() {
    AUDIT_OK=0; AUDIT_WARN=0; AUDIT_FAIL=0; AUDIT_INFO=0
    AUDIT_ROWS=()
}
audit_add() {
    local level="$1" label="$2" details="$3"
    case "$level" in
        OK) ((AUDIT_OK+=1)) ;;
        WARN) ((AUDIT_WARN+=1)) ;;
        FAIL) ((AUDIT_FAIL+=1)) ;;
        INFO) ((AUDIT_INFO+=1)) ;;
        *) level="INFO"; ((AUDIT_INFO+=1)) ;;
    esac
    AUDIT_ROWS+=("$level|$label|$details")
}
audit_add_section() {
    AUDIT_ROWS+=("SECTION|$1|")
}
status_ok()   { audit_add OK "$1" "$2"; }
status_warn()  { audit_add WARN "$1" "$2"; }
status_fail()  { audit_add FAIL "$1" "$2"; }
status_info()  { audit_add INFO "$1" "$2"; }
trim_display() {
    local value="$1" max_length="${2:-52}"
    if (( ${#value} > max_length )); then
        printf '%s…' "${value:0:max_length-1}"
    else
        printf '%s' "$value"
    fi
}

audit_localize_text() {
    local value="$1"
    [[ "$LANGUAGE" == ru ]] || { printf '%s' "$value"; return; }
    case "$value" in
        "SSH server") printf 'SSH-сервер' ;;
        "SSH service") printf 'Служба SSH' ;;
        "SSH boot startup") printf 'Автозапуск SSH' ;;
        "SSH configuration") printf 'Конфигурация SSH' ;;
        "SSH config validation") printf 'Проверка конфигурации SSH' ;;
        "Configured SSH port(s)") printf 'Настроенные порты SSH' ;;
        "Root SSH login") printf 'Вход root по SSH' ;;
        "SSH password auth") printf 'Вход по паролю SSH' ;;
        "SSH public-key auth") printf 'Вход по SSH-ключу' ;;
        "TCP listening endpoints") printf 'TCP-точки прослушивания' ;;
        "TCP listeners") printf 'TCP-порты прослушивания' ;;
        "Authorized keys files") printf 'Файлы ключей доступа' ;;
        "Authorized keys") printf 'Ключи доступа пользователей' ;;
        "SSH host keys") printf 'Ключи самого сервера' ;;
        "Host key: "*) printf 'Ключ сервера: %s' "${value#Host key: }" ;;
        "Authorized keys: "*) printf 'Ключи доступа: %s' "${value#Authorized keys: }" ;;
        "UFW firewall") printf 'Межсетевой экран UFW' ;;
        "Fail2Ban") printf 'Защита Fail2Ban' ;;
        "Swap") printf 'Файл подкачки Swap' ;;
        "Security updates") printf 'Обновления безопасности' ;;
        "Enabled") printf 'Включён' ;;
        "Not enabled") printf 'Не включён' ;;
        "Disabled") printf 'Отключён' ;;
        "No TCP listeners detected") printf 'TCP-порты не обнаружены' ;;
        "ss command not available") printf 'Команда ss недоступна' ;;
        "sshd -T completed successfully") printf 'Проверка sshd -T выполнена' ;;
        "OS") printf 'Операционная система' ;;
        "Firewall rules (sample)") printf 'Правила UFW (фрагмент)' ;;
        "UFW status") printf 'Состояние UFW' ;;
        "Fail2Ban service") printf 'Служба Fail2Ban' ;;
        "Fail2Ban jails") printf 'Фильтры Fail2Ban' ;;
        "Package updates") printf 'Обновления пакетов' ;;
        "Automatic security updates") printf 'Автоматические обновления безопасности' ;;
        "Automatic updates package") printf 'Пакет автоматических обновлений' ;;
        "APT package-list timer") printf 'Таймер обновления списков APT' ;;
        "APT security-upgrade timer") printf 'Таймер установки обновлений APT' ;;
        "APT timer schedule") printf 'Расписание systemd-таймера' ;;
        "APT periodic policy") printf 'Состояние политики APT' ;;
        "Automatic reboot") printf 'Автоматическая перезагрузка' ;;
        "Reboot time") printf 'Время перезагрузки' ;;
        "Reboot with logged-in users") printf 'Перезагрузка при активных пользователях' ;;
        "VPS time zone") printf 'Часовой пояс VPS' ;;
        "Update origins") printf 'Источники обновлений' ;;
        "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved") printf 'Существующие источники обновлений дистрибутива и настройки xPROMSx сохранены' ;;
        "enabled/active") printf 'включён/активен' ;;
        "disabled/inactive") printf 'отключён/не активен' ;;
        "enabled") printf 'включён' ;;
        "disabled") printf 'отключён' ;;
        "Yes; active sessions may be interrupted") printf 'Да; активные сеансы могут быть прерваны' ;;
        "No; active sessions are considered") printf 'Нет; активные сеансы учитываются' ;;
        "Not configured") printf 'Не настроено' ;;
        "Unknown") printf 'Неизвестно' ;;

        "Sysctl: "*) printf 'Параметр Sysctl: %s' "${value#Sysctl: }" ;;
        "Active (ssh)") printf 'Активна (ssh)' ;;
        "Active") printf 'Активен' ;;
        "Inactive (ssh)") printf 'Не активна (ssh)' ;;

        "UFW not installed") printf 'UFW не установлен' ;;
        "Status: active") printf 'Статус: активен' ;;
        "Status: inactive") printf 'Статус: не активен' ;;
        "APT metadata present; update check not run (read-only audit)") printf 'Списки APT доступны; обновление не запускалось (аудит без изменений)' ;;
        "APT detected; audit does not refresh package lists") printf 'Обнаружен APT; аудит не обновляет списки пакетов' ;;
        "unattended-upgrades installed") printf 'unattended-upgrades установлен' ;;
        "unattended-upgrades not installed") printf 'unattended-upgrades не установлен' ;;
        *) printf '%s' "$value" ;;
    esac
}



audit_terminal_width() {
    local columns
    columns=$(tput cols 2>/dev/null || true)
    [[ "$columns" =~ ^[0-9]+$ ]] || columns=${COLUMNS:-80}
    [[ "$columns" =~ ^[0-9]+$ ]] || columns=80
    (( columns < 80 )) && columns=80
    (( columns > 140 )) && columns=140
    printf '%s' "$columns"
}

audit_text_length() {
    local LC_CTYPE=C.UTF-8
    local value="${1:-}"
    printf '%s' "${#value}"
}

audit_truncate_label() {
    local LC_CTYPE=C.UTF-8
    local value="$1" max_length="$2" prefix
    if (( ${#value} <= max_length )); then
        printf '%s' "$value"
        return
    fi
    prefix="${value:0:max_length-1}"
    if [[ "$prefix" == *" "* ]]; then
        prefix="${prefix% *}"
    fi
    [[ -n "$prefix" ]] || prefix="${value:0:max_length-1}"
    printf '%s…' "$prefix"
}

audit_print_padded() {
    local LC_CTYPE=C.UTF-8
    local value="$1" width="$2" length
    length=${#value}
    printf '%s' "$value"
    if (( length < width )); then
        printf '%*s' "$((width - length))" ''
    fi
}

audit_print_separator() {
    local width="$1"
    printf '%s\n' "$(printf '%*s' "$width" '' | sed 's/ /─/g')"
}

audit_print_row() {
    local level="$1" label="$2" details="$3" terminal_width="$4"
    local LC_CTYPE=C.UTF-8
    local status_width=7 label_width=44 gap=2 details_width
    local color badge current="" token segment first=yes
    local -a words=()

    details_width=$((terminal_width - status_width - label_width - (gap * 2)))
    (( details_width < 20 )) && details_width=20
    label=$(audit_truncate_label "$label" "$label_width")

    case "$level" in
        OK) color="$GREEN"; badge="[OK]" ;;
        WARN) color="$YELLOW"; badge="[WARN]" ;;
        FAIL) color="$RED"; badge="[FAIL]" ;;
        *) color="$BLUE"; badge="[INFO]" ;;
    esac

    read -r -a words <<< "$details"
    if (( ${#words[@]} == 0 )); then
        words=("")
    fi

    for token in "${words[@]}"; do
        # A long path or identifier is split into display-width chunks rather than
        # silently cut off. Ordinary phrases wrap at word boundaries.
        while (( ${#token} > details_width )); do
            if [[ -n "$current" ]]; then
                if [[ "$first" == yes ]]; then
                    printf '%b' "$color"; printf '%-*s' "$status_width" "$badge"; printf '%b' "$NC"
                    printf '%s' '  '; audit_print_padded "$label" "$label_width"; printf '%s' '  '
                    first=no
                else
                    printf '%*s' "$((status_width + gap + label_width + gap))" ''
                fi
                printf '%s\n' "$current"
                current=""
            fi
            segment="${token:0:details_width}"
            token="${token:details_width}"
            if [[ "$first" == yes ]]; then
                printf '%b' "$color"; printf '%-*s' "$status_width" "$badge"; printf '%b' "$NC"
                printf '%s' '  '; audit_print_padded "$label" "$label_width"; printf '%s' '  '
                first=no
            else
                printf '%*s' "$((status_width + gap + label_width + gap))" ''
            fi
            printf '%s\n' "$segment"
        done

        if [[ -z "$current" ]]; then
            current="$token"
        elif (( ${#current} + 1 + ${#token} <= details_width )); then
            current+=" $token"
        else
            if [[ "$first" == yes ]]; then
                printf '%b' "$color"; printf '%-*s' "$status_width" "$badge"; printf '%b' "$NC"
                printf '%s' '  '; audit_print_padded "$label" "$label_width"; printf '%s' '  '
                first=no
            else
                printf '%*s' "$((status_width + gap + label_width + gap))" ''
            fi
            printf '%s\n' "$current"
            current="$token"
        fi
    done

    if [[ "$first" == yes ]]; then
        printf '%b' "$color"; printf '%-*s' "$status_width" "$badge"; printf '%b' "$NC"
        printf '%s' '  '; audit_print_padded "$label" "$label_width"; printf '%s' '  '
    else
        printf '%*s' "$((status_width + gap + label_width + gap))" ''
    fi
    printf '%s\n' "$current"
}

audit_print() {
    local row level label details terminal_width
    terminal_width=$(audit_terminal_width)

    printf '\n'
    audit_print_padded "$(ui audit_status)" 7
    printf '  '
    audit_print_padded "$(ui audit_check)" 44
    printf '  %s\n' "$(ui audit_details)"
    audit_print_separator "$terminal_width"

    for row in "${AUDIT_ROWS[@]}"; do
        IFS='|' read -r level label details <<< "$row"
        if [[ "$level" == SECTION ]]; then
            printf '\n%b  %s%b\n' "$CYAN" "$label" "$NC"
            continue
        fi
        label=$(audit_localize_text "$label")
        details=$(audit_localize_text "$details")
        audit_print_row "$level" "$label" "$details" "$terminal_width"
    done

    audit_print_separator "$terminal_width"
    printf '%s ' "$(ui audit_summary):"
    printf '%b' "$GREEN"; printf '%d %s' "$AUDIT_OK" "$(ui audit_ok)"; printf '%b' "$NC"; printf '  |  '
    printf '%b' "$YELLOW"; printf '%d %s' "$AUDIT_WARN" "$(ui audit_warnings)"; printf '%b' "$NC"; printf '  |  '
    printf '%b' "$RED"; printf '%d %s' "$AUDIT_FAIL" "$(ui audit_errors)"; printf '%b' "$NC"; printf '  |  '
    printf '%b' "$BLUE"; printf '%d %s\n' "$AUDIT_INFO" "$(ui audit_info)"; printf '%b' "$NC"
}

service_name_ssh() {
    if systemctl cat ssh.service >/dev/null 2>&1; then printf 'ssh'; return 0; fi
    if systemctl cat sshd.service >/dev/null 2>&1; then printf 'sshd'; return 0; fi
    return 1
}

audit_ssh() {
    local unit sshd_output ports root_login password_auth pubkey_auth listen_info
    if ! unit=$(service_name_ssh); then
        audit_add FAIL "SSH server" "OpenSSH server service unit not found"
        return
    fi
    if systemctl is-active --quiet "$unit"; then audit_add OK "SSH service" "Active ($unit)"; else audit_add WARN "SSH service" "Inactive ($unit)"; fi
    if systemctl is-enabled --quiet "$unit"; then audit_add OK "SSH boot startup" "Enabled"; else audit_add WARN "SSH boot startup" "Not enabled"; fi
    if ! command -v sshd >/dev/null 2>&1; then audit_add WARN "SSH configuration" "sshd binary unavailable"; return; fi
    if ! sshd_output=$(sshd -T 2>/dev/null); then audit_add FAIL "SSH configuration" "sshd -T failed; configuration needs investigation"; return; fi
    audit_add OK "SSH config validation" "sshd -T completed successfully"
    ports=$(awk '$1=="port" {print $2}' <<< "$sshd_output" | sort -nu | paste -sd " " -)
    audit_add INFO "Configured SSH port(s)" "${ports:-not reported}"
    root_login=$(awk '$1=="permitrootlogin" {print $2}' <<< "$sshd_output" | tail -n1)
    password_auth=$(awk '$1=="passwordauthentication" {print $2}' <<< "$sshd_output" | tail -n1)
    pubkey_auth=$(awk '$1=="pubkeyauthentication" {print $2}' <<< "$sshd_output" | tail -n1)
    if [[ "$root_login" == no ]]; then
        audit_add OK "Root SSH login" "Disabled"
    else
        audit_add WARN "Root SSH login" "${root_login:-unknown}"
    fi
    if [[ "$password_auth" == no ]]; then
        audit_add OK "SSH password auth" "Disabled"
    else
        audit_add WARN "SSH password auth" "${password_auth:-unknown}"
    fi
    if [[ "$pubkey_auth" == yes ]]; then
        audit_add OK "SSH public-key auth" "Enabled"
    else
        audit_add WARN "SSH public-key auth" "${pubkey_auth:-unknown}"
    fi
    if command -v ss >/dev/null 2>&1; then
        listen_info=$(ss -ltnH 2>/dev/null | wc -l | tr -d ' ')
        audit_add INFO "TCP listening endpoints" "${listen_info:-0} TCP listener(s) detected"
        local p
        for p in $ports; do
            if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:)${p}$"; then
                audit_add OK "Port ${p} listener" "TCP socket found"
            else
                audit_add WARN "Port ${p} listener" "No matching TCP listener detected (socket activation or service state may affect this)"
            fi
        done
    else
        audit_add INFO "TCP listeners" "ss command not available"
    fi
    audit_ssh_keys
}

audit_ssh_keys() {
    local sshd_output key_paths path expanded user uid home file_count=0 key_count=0
    if ! command -v sshd >/dev/null 2>&1 || ! sshd_output=$(sshd -T 2>/dev/null); then
        audit_add INFO "Authorized keys" "Skipped; effective SSH config unavailable"
        return
    fi
    key_paths=$(awk '$1=="authorizedkeysfile" {$1=""; sub(/^ /,""); print}' <<< "$sshd_output" | tail -n1)
    [[ -z "$key_paths" ]] && key_paths=".ssh/authorized_keys"
    # Enumerate accounts including root (UID 0). AuthorizedKeysFile paths are expanded
    # according to sshd's common %h/%u/%U tokens. Key content is never displayed.
    while IFS=: read -r user _ uid _ _ home _; do
        [[ -n "$home" && "$home" != "/" && -d "$home" ]] || continue
        for path in $key_paths; do
            expanded="$path"
            expanded=${expanded//%h/$home}
            expanded=${expanded//%u/$user}
            expanded=${expanded//%U/$uid}
            [[ "$expanded" == /* ]] || expanded="$home/$expanded"
            [[ -f "$expanded" ]] || continue
            if [[ -s "$expanded" ]]; then
                local count
                count=$(grep -Ec '(^|[[:space:]])(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)' "$expanded" 2>/dev/null || true)
                audit_add INFO "Authorized keys: $user" "$expanded ($count key-like line(s); contents not shown)"
                ((file_count+=1))
                ((key_count+=count))
            else
                audit_add WARN "Authorized keys: $user" "$expanded exists but is empty"
            fi
        done
    done < <(getent passwd)
    if (( file_count > 0 )); then
        audit_add OK "Authorized keys files" "Found $file_count file(s); approximately $key_count key entries detected (root included)"
    else
        audit_add WARN "Authorized keys files" "No populated authorized_keys files detected (root included)"
    fi
}

audit_ssh_host_keys() {
    local keyfile pubfile fingerprint found=0
    if [[ ! -d /etc/ssh ]]; then audit_add WARN "SSH host keys" "/etc/ssh directory missing"; return; fi
    shopt -s nullglob
    for keyfile in /etc/ssh/ssh_host_*_key; do
        [[ "$keyfile" == *.pub ]] && continue
        pubfile="${keyfile}.pub"
        if [[ -f "$keyfile" && -f "$pubfile" ]]; then
            if fingerprint=$(ssh-keygen -lf "$pubfile" 2>/dev/null); then
                audit_add OK "Host key: ${keyfile##*/}" "$(awk '{print $2}' <<< "$fingerprint")"
                ((found+=1))
            else
                audit_add WARN "Host key: ${keyfile##*/}" "Public key exists but fingerprint could not be read"
            fi
            if [[ "$(stat -c '%a' "$keyfile" 2>/dev/null)" =~ ^[0-7]+$ ]] && (( 10#$(stat -c '%a' "$keyfile") > 600 )); then
                audit_add WARN "Host key permissions" "${keyfile##*/}: mode should be restrictive (actual $(stat -c '%a' "$keyfile"))"
            fi
        elif [[ -f "$keyfile" ]]; then
            audit_add WARN "Host key: ${keyfile##*/}" "Private key present; matching public key file missing"
        fi
    done
    shopt -u nullglob
    if (( found > 0 )); then
        audit_add OK "SSH host keys" "${found} public fingerprints readable"
    else
        audit_add WARN "SSH host keys" "No usable host key pairs found"
    fi
}

ssh_audit_screen() {
    show_header
    screen_title ssh_overview_title
    audit_reset
    audit_ssh
    audit_ssh_host_keys
    audit_print
    printf '\n'
    info "$(ui keys_readonly_hint)"
    log_action "SSH-only audit complete: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}
ssh_effective_value() {
    local effective="$1" key="$2"
    awk -v key="${key,,}" '$1 == key { print $2 }' <<< "$effective" | sort -u | paste -sd ', ' -
}

effective_display_value() {
    local value="${1:-}" field="${2:-}"
    [[ -n "$value" ]] || { ui effective_unknown; return; }
    case "$field:$value" in
        root:yes) ui effective_allowed ;;
        root:no) ui effective_denied ;;
        root:prohibit-password) ui effective_key_only ;;
        password:yes|pubkey:yes|x11:yes|tcp:yes) ui effective_enabled ;;
        password:no|pubkey:no|x11:no|tcp:no) ui effective_disabled ;;
        *) printf '%s' "$value" ;;
    esac
}

ssh_show_effective_config() {
    show_header
    printf '%b\n\n' "$CYAN$(ui effective_title)$NC"
    local effective ports root_login password_auth pubkey_auth max_tries grace x11 tcp keepalive
    if ! command -v sshd >/dev/null 2>&1; then
        warning "sshd command not found."
        pause_menu
        return
    fi
    if ! effective=$(sshd -T 2>/dev/null); then
        error "Could not read effective sshd configuration. Review the config before proceeding."
        pause_menu
        return
    fi
    ports=$(ssh_effective_value "$effective" port)
    root_login=$(ssh_effective_value "$effective" permitrootlogin)
    password_auth=$(ssh_effective_value "$effective" passwordauthentication)
    pubkey_auth=$(ssh_effective_value "$effective" pubkeyauthentication)
    max_tries=$(ssh_effective_value "$effective" maxauthtries)
    grace=$(ssh_effective_value "$effective" logingracetime)
    x11=$(ssh_effective_value "$effective" x11forwarding)
    tcp=$(ssh_effective_value "$effective" allowtcpforwarding)
    keepalive=$(ssh_effective_value "$effective" clientaliveinterval)

    ssh_editor_print_setting "$(ui effective_port)" "${ports:-$(ui effective_unknown)}"
    ssh_editor_print_setting "$(ui effective_root)" "$(effective_display_value "$root_login" root)"
    ssh_editor_print_setting "$(ui effective_password)" "$(effective_display_value "$password_auth" password)"
    ssh_editor_print_setting "$(ui effective_pubkey)" "$(effective_display_value "$pubkey_auth" pubkey)"
    ssh_editor_print_setting "$(ui effective_tries)" "${max_tries:-$(ui effective_unknown)}"
    ssh_editor_print_setting "$(ui effective_grace)" "${grace:-$(ui effective_unknown)} $(ui effective_seconds)"
    ssh_editor_print_setting "$(ui effective_empty_password)" "$(ssh_effective_value "$effective" permitemptypasswords)"
    ssh_editor_print_setting "$(ui effective_tcp)" "$(effective_display_value "$tcp" tcp)"
    ssh_editor_print_setting "$(ui effective_x11)" "$(effective_display_value "$x11" x11)"
    ssh_editor_print_setting "$(ui effective_alive_interval)" "$(ssh_effective_value "$effective" clientaliveinterval) $(ui effective_seconds)"
    ssh_editor_print_setting "$(ui effective_alive_count)" "$(ssh_effective_value "$effective" clientalivecountmax)"
    ssh_editor_print_setting "$(ui effective_keepalive)" "${keepalive:-$(ui effective_unknown)} $(ui effective_seconds)"
    printf '\n%s\n' "$(ui effective_full_hint)"
    pause_menu
}

ssh_keys_audit_screen() {
    show_header
    screen_title ssh_keys_title
    audit_reset
    audit_ssh_keys
    audit_print
    printf '\n'
    info "$(ui keys_readonly_hint)"
    pause_menu
}
ssh_hostkeys_screen() {
    show_header
    screen_title ssh_hostkeys_title
    audit_reset
    audit_ssh_host_keys
    audit_print
    printf '\n'
    info "$(ui keys_readonly_hint)"
    pause_menu
}
ssh_config_prepare_backup_dir() {
    local backup_dir="${1:-${SSH_BACKUP_DIR:-/var/backups/ssh}}"
    local parent parent_owner parent_mode dir_owner dir_mode resolved_parent

    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    resolved_parent=$(realpath -e -- "$parent") || return 1
    [[ "$resolved_parent" == "$parent" ]] || return 1

    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    # A sticky shared parent such as /tmp is acceptable for isolated tests;
    # normal production parents must not be group/world writable.
    if (( (8#$parent_mode & 0022) != 0 && (8#$parent_mode & 01000) == 0 )); then
        return 1
    fi

    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then
        install -d -m 0700 -- "$backup_dir" || return 1
    fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    dir_mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" == 700 ]] || return 1
    SSH_BACKUP_DIR="$backup_dir"
    return 0
}

ssh_config_reserve_timestamped_path() {
    local directory="$1" prefix="$2" suffix="$3"
    local timestamp name path sequence=0

    [[ -d "$directory" && ! -L "$directory" ]] || return 1
    [[ "$prefix" != */* && "$suffix" != */* ]] || return 1
    timestamp=$(date '+%Y-%m-%d_%H-%M-%S') || return 1
    [[ "$timestamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}$ ]] || return 1

    # O_EXCL-style creation via noclobber prevents collisions without opaque random suffixes.
    while (( sequence < 1000 )); do
        if (( sequence == 0 )); then
            name="$prefix$timestamp$suffix"
        else
            name="$prefix$timestamp-$sequence$suffix"
        fi
        path="$directory/$name"
        if ( set -o noclobber; : > "$path" ) 2>/dev/null; then
            if ! chmod 600 -- "$path"; then
                rm -f -- "$path"
                return 1
            fi
            printf '%s\n' "$path"
            return 0
        fi
        ((sequence+=1))
    done
    return 1
}

SSH_BACKUP_DIR="${SSH_BACKUP_DIR:-/var/backups/ssh}"

ssh_preflight_screen() {
    show_header
    printf '%b' "${CYAN}SSH CONFIGURATION PREFLIGHT (READ-ONLY) ${NC}\n\n"
    local sshd_bin unit port_output ufw_state config_main
    config_main="/etc/ssh/sshd_config"
    sshd_bin=$(command -v sshd || true)
    if [[ -z "$sshd_bin" ]]; then
        status_warn "OpenSSH server binary" "sshd is not installed or not in PATH"
    else
        status_ok "OpenSSH server binary" "$sshd_bin"
        if sshd -t 2>/dev/null; then status_ok "SSH config syntax" "sshd -t passed"; else status_fail "SSH config syntax" "sshd -t failed; do not modify config until fixed"; fi
    fi
    if unit=$(service_name_ssh); then
        if systemctl is-active --quiet "$unit"; then status_ok "SSH service" "$unit is active"; else status_warn "SSH service" "$unit is not active"; fi
    else
        status_warn "SSH service unit" "Could not find ssh/sshd unit"
    fi
    if command -v sshd >/dev/null 2>&1 && port_output=$(sshd -T 2>/dev/null); then
        port_output=$(awk '$1=="port" {print $2}' <<< "$port_output" | sort -nu | paste -sd, -)
        status_info "Effective SSH ports" "${port_output:-not determined}"
    fi
    if systemctl is-active --quiet ssh.socket 2>/dev/null; then
        status_info "Socket activation" "ssh.socket is active; socket unit may control listening port"
    elif systemctl is-enabled --quiet ssh.socket 2>/dev/null; then
        status_info "Socket activation" "ssh.socket is enabled"
    else
        status_info "Socket activation" "No active/enabled ssh.socket detected"
    fi
    if command -v ss >/dev/null 2>&1; then
        local listeners
        listeners=$(ss -ltnH 2>/dev/null | awk '{print $4}' | paste -sd, -)
        status_info "Listening TCP endpoints" "${listeners:-none found}"
    fi
    if command -v ufw >/dev/null 2>&1; then
        ufw_state=$(ufw status 2>/dev/null | head -n1 || true)
        status_info "UFW status" "${ufw_state:-unknown}"
    else
        status_info "UFW status" "UFW not installed"
    fi
    if [[ -f "$config_main" ]]; then
        status_ok "Main config" "$config_main"
        local includes
        includes=$(grep -nE '^[[:space:]]*Include[[:space:]]+' "$config_main" 2>/dev/null || true)
        if [[ -n "$includes" ]]; then
            status_info "Include directives" "$includes"
        else
            status_info "Include directives" "No Include lines in main file"
        fi
    else
        status_fail "Main config" "$config_main not found"
    fi
    printf "\n"
    pause_menu
}

ssh_backup_configs() {
    show_header
    screen_title ssh_backup_title
    local archive
    if [[ ! -f /etc/ssh/sshd_config || -L /etc/ssh/sshd_config ]]; then
        error "$(ui preflight_config_missing)"
        pause_menu
        return
    fi
    if ! command -v tar >/dev/null 2>&1; then
        error "tar: $(ui backup_failed)"
        pause_menu
        return
    fi
    if ! ssh_config_prepare_backup_dir "$SSH_BACKUP_DIR"; then
        error "$(ui backup_failed)"
        pause_menu
        return
    fi
    archive=$(ssh_config_reserve_timestamped_path "$SSH_BACKUP_DIR" "ssh-config-" ".tar.gz") || {
        error "$(ui backup_failed)"; pause_menu; return;
    }
    local -a archive_paths=(sshd_config)
    [[ -d /etc/ssh/sshd_config.d && ! -L /etc/ssh/sshd_config.d ]] && archive_paths+=(sshd_config.d)
    if tar -czf "$archive" -C /etc/ssh "${archive_paths[@]}"; then
        chmod 600 "$archive"
        success "$(ui backup_created)"
        info "${archive}"
        log_action "SSH config backup: $archive"
    else
        rm -f -- "$archive"
        error "$(ui backup_failed)"
    fi
    pause_menu
}
# Ask OpenSSH itself for the effective configuration. sshd expands Include files
# and evaluates Match blocks; the optional connection context selects a Match context.
# The helper is read-only and accepts an injectable sshd binary for isolated tests.
ssh_config_effective_dump() {
    local config="${1:-/etc/ssh/sshd_config}" sshd_bin="${2:-sshd}"
    local user="${3:-}" host="${4:-}" addr="${5:-}"
    local -a args=(-T -f "$config")

    [[ -f "$config" && ! -L "$config" ]] || return 1
    if [[ "$sshd_bin" == */* ]]; then
        [[ -x "$sshd_bin" ]] || return 1
    else
        command -v "$sshd_bin" >/dev/null 2>&1 || return 1
    fi

    if [[ -n "$user" || -n "$host" || -n "$addr" ]]; then
        [[ -n "$user" && -n "$host" && -n "$addr" ]] || return 2
        [[ "$user" =~ ^[A-Za-z0-9._-]+[$]?$ ]] || return 2
        [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || return 2
        [[ "$addr" =~ ^[A-Fa-f0-9:.%]+$ ]] || return 2
        args+=(-C "user=$user,host=$host,addr=$addr")
    fi

    "$sshd_bin" "${args[@]}"
}

# Read-only source-map for sshd_config and its Include tree.
# This reports parse order and local Match scope; it does NOT decide effective values.
# OpenSSH remains authoritative for effective settings via ssh_config_effective_dump().
_ssh_config_tree_walk() {
    local file="$1" base_dir="$2"
    local canonical line line_number=0 trimmed key rest pattern resolved match
    local include_index found status=0
    local -a tokens=() matches=()

    if [[ -L "$file" || ! -f "$file" ]]; then
        SSH_CONFIG_TREE_ERRORS+=("Not a regular non-symlink config file: $file")
        return 1
    fi
    canonical=$(readlink -f -- "$file" 2>/dev/null) || {
        SSH_CONFIG_TREE_ERRORS+=("Unable to resolve config path: $file")
        return 1
    }
    if [[ -n "${SSH_CONFIG_TREE_ACTIVE[$canonical]:-}" ]]; then
        SSH_CONFIG_TREE_ERRORS+=("Include cycle detected at: $canonical")
        return 1
    fi

    SSH_CONFIG_TREE_ACTIVE["$canonical"]=1
    SSH_CONFIG_TREE_RECORDS+=("FILE"$'\t'"$canonical")

    while IFS= read -r line || [[ -n "$line" ]]; do
        ((line_number+=1))
        trimmed="${line#"${line%%[![:space:]]*}"}"
        [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
        trimmed="${trimmed%%#*}"
        trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
        [[ -z "$trimmed" ]] && continue
        read -r -a tokens <<< "$trimmed"
        ((${#tokens[@]} > 0)) || continue
        key="${tokens[0],,}"
        rest="${trimmed#"${tokens[0]}"}"
        rest="${rest#"${rest%%[![:space:]]*}"}"

        case "$key" in
            match)
                SSH_CONFIG_TREE_SCOPE="MATCH:${rest:-<missing criteria>}"
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("MATCH"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE")
                ;;
            include)
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("INCLUDE"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE"$'\t'"$rest")
                if [[ "$rest" == *\"* || "$rest" == *\\* ]]; then
                    SSH_CONFIG_TREE_ERRORS+=("Quoted or escaped Include pattern is not supported by source-map parser: $canonical:$line_number")
                    status=1
                    continue
                fi
                for ((include_index=1; include_index<${#tokens[@]}; include_index++)); do
                    pattern="${tokens[$include_index]}"
                    if [[ "$pattern" == /* ]]; then resolved="$pattern"; else resolved="$base_dir/$pattern"; fi
                    matches=()
                    while IFS= read -r match; do
                        [[ -n "$match" ]] && matches+=("$match")
                    done < <(compgen -G "$resolved" | LC_ALL=C sort)
                    found=0
                    for match in "${matches[@]}"; do
                        found=1
                        if [[ -L "$match" ]]; then
                            SSH_CONFIG_TREE_ERRORS+=("Symlinked Include target refused: $match (from $canonical:$line_number)")
                            status=1
                            continue
                        fi
                        if ! _ssh_config_tree_walk "$match" "$base_dir" "$SSH_CONFIG_TREE_SCOPE"; then status=1; fi
                    done
                    # OpenSSH permits an Include wildcard to match no files.
                    :
                done
                ;;
            *)
                ((SSH_CONFIG_TREE_ORDER+=1))
                SSH_CONFIG_TREE_RECORDS+=("DIRECTIVE"$'\t'"$SSH_CONFIG_TREE_ORDER"$'\t'"$canonical"$'\t'"$line_number"$'\t'"$SSH_CONFIG_TREE_SCOPE"$'\t'"${tokens[0]}"$'\t'"$rest")
                ;;
        esac
    done < "$canonical"

    unset 'SSH_CONFIG_TREE_ACTIVE[$canonical]'
    return "$status"
}

ssh_config_tree_analyze() {
    local config="${1:-/etc/ssh/sshd_config}"
    local base_dir="${2:-/etc/ssh}" status=0 record err

    [[ -d "$base_dir" && ! -L "$base_dir" ]] || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1

    declare -gA SSH_CONFIG_TREE_ACTIVE=()
    SSH_CONFIG_TREE_RECORDS=()
    SSH_CONFIG_TREE_ERRORS=()
    SSH_CONFIG_TREE_ORDER=0

    SSH_CONFIG_TREE_SCOPE="GLOBAL"
    if ! _ssh_config_tree_walk "$config" "$base_dir"; then status=1; fi
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do printf '%s\n' "$record"; done
    for err in "${SSH_CONFIG_TREE_ERRORS[@]}"; do printf 'SSH config tree warning: %s\n' "$err" >&2; done
    return "$status"
}

# Report source candidates separately from OpenSSH's effective value.
ssh_config_directive_report() {
    local config="$1" base_dir="$2" key="$3" sshd_bin="${4:-sshd}"
    local user="${5:-}" host="${6:-}" addr="${7:-}" tmp effective effective_value

    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 2
    tmp=$(mktemp) || return 1
    if ! ssh_config_tree_analyze "$config" "$base_dir" > "$tmp"; then
        rm -f -- "$tmp"
        return 2
    fi

    if [[ -n "$user" || -n "$host" || -n "$addr" ]]; then
        effective=$(ssh_config_effective_dump "$config" "$sshd_bin" "$user" "$host" "$addr") || {
            rm -f -- "$tmp"
            return 1
        }
    else
        effective=$(ssh_config_effective_dump "$config" "$sshd_bin") || {
            rm -f -- "$tmp"
            return 1
        }
    fi

    printf 'REPORT\t%s\n' "$key"
    awk -F '\t' -v key="$key" '
        $1 == "DIRECTIVE" && tolower($6) == tolower(key) {
            printf "SOURCE_CANDIDATE\t%s\t%s\t%s\t%s\t%s\n", $2, $3, $4, $5, $7
            found=1
        }
        END { if (!found) print "SOURCE_CANDIDATE\tNONE" }
    ' "$tmp"
    rm -f -- "$tmp"

    effective_value=$(awk -v key="$key" '
        tolower($1) == tolower(key) {
            $1=""
            sub(/^[[:space:]]+/, "")
            print
            found=1
        }
        END { if (!found) exit 1 }
    ' <<< "$effective") || return 1
    printf 'EFFECTIVE\t%s\n' "$effective_value"
}

# SSH config editor safety helpers. Designed to accept alternate paths for isolated tests.
ssh_config_ipv4_address_valid() {
    local address="$1" octet
    local -a octets=()
    [[ "$address" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
    IFS=. read -r -a octets <<< "$address"
    for octet in "${octets[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

ssh_config_ipv4_cidr_valid() {
    local cidr="$1" address prefix
    [[ "$cidr" == */* ]] || return 1
    address="${cidr%/*}"
    prefix="${cidr#*/}"
    [[ "$prefix" =~ ^([0-9]|[12][0-9]|3[0-2])$ ]] || return 1
    ssh_config_ipv4_address_valid "$address"
}

ssh_config_ipv4_in_cidr() {
    local address="$1" cidr="$2" network prefix address_int network_int mask
    local -a address_octets=() network_octets=()
    ssh_config_ipv4_address_valid "$address" || return 1
    ssh_config_ipv4_cidr_valid "$cidr" || return 1
    network="${cidr%/*}"
    prefix="${cidr#*/}"
    IFS=. read -r -a address_octets <<< "$address"
    IFS=. read -r -a network_octets <<< "$network"
    address_int=$(( (10#${address_octets[0]} << 24) | (10#${address_octets[1]} << 16) | (10#${address_octets[2]} << 8) | 10#${address_octets[3]} ))
    network_int=$(( (10#${network_octets[0]} << 24) | (10#${network_octets[1]} << 16) | (10#${network_octets[2]} << 8) | 10#${network_octets[3]} ))
    if (( prefix == 0 )); then mask=0; else mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF )); fi
    (( (address_int & mask) == (network_int & mask) ))
}

# Supported condition grammar is deliberately narrow:
#   User <exact-name>
#   Address <IPv4-CIDR>
#   User <exact-name> Address <IPv4-CIDR>
# Wildcards, negation, Groups, Host, IPv6 and Include trees remain read-only.
ssh_config_match_condition_supported() {
    local config="$1" criteria="$2"
    local -a parts=()
    [[ -f "$config" && ! -L "$config" ]] || return 1
    read -r -a parts <<< "$criteria"
    case "${#parts[@]}:${parts[0],,}" in
        2:user)
            [[ "${parts[1]}" =~ ^[A-Za-z_][A-Za-z0-9_.-]*[$]?$ ]] || return 1
            ;;
        2:address)
            ssh_config_ipv4_cidr_valid "${parts[1]}" || return 1
            ;;
        4:user)
            [[ "${parts[1]}" =~ ^[A-Za-z_][A-Za-z0-9_.-]*[$]?$ ]] || return 1
            [[ "${parts[2],,}" == address ]] || return 1
            ssh_config_ipv4_cidr_valid "${parts[3]}" || return 1
            ;;
        *) return 1 ;;
    esac
    awk -v criteria="$criteria" '
        BEGIN {
            wanted_count=split(criteria, wanted, /[[:space:]]+/)
        }
        {
            line=$0
            sub(/[[:space:]]*#.*/, "", line)
            if (line ~ /^[[:space:]]*$/) next
            n=split(line, fields, /[[:space:]]+/)
            first=tolower(fields[1])
            if (first == "include") invalid=1
            if (first == "match") {
                matches++
                if (n != wanted_count + 1 || tolower(fields[1]) != "match") {
                    invalid=1
                } else {
                    for (i=1; i<=wanted_count; i++) {
                        if (i % 2 == 1) {
                            if (tolower(fields[i+1]) != tolower(wanted[i])) invalid=1
                        } else if (fields[i+1] != wanted[i]) invalid=1
                    }
                }
            }
        }
        END { if (invalid || matches != 1) exit 1 }
    ' "$config"
}

ssh_config_match_user_supported() {
    local config="$1" user="$2"
    ssh_config_match_condition_supported "$config" "User $user"
}

ssh_config_match_condition_stage() {
    local config="$1" criteria="$2" key="$3" value="$4"
    local candidate="" output=""
    [[ -f "$config" && ! -L "$config" ]] || return 1
    ssh_config_match_condition_supported "$config" "$criteria" || return 1
    ssh_config_editor_directive_supported "$key" || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1

    candidate=$(mktemp "${config}.match-candidate.XXXXXX") || return 1
    output=$(mktemp "${config}.match-output.XXXXXX") || { rm -f -- "$candidate"; return 1; }
    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate" "$output"
        return 1
    fi

    if ! awk -v criteria="$criteria" -v key="$key" -v value="$value" '
        BEGIN { wanted_count=split(criteria, wanted, /[[:space:]]+/) }
        function is_target(line, fields, n, i) {
            n=split(line, fields, /[[:space:]]+/)
            if (n != wanted_count + 1 || tolower(fields[1]) != "match") return 0
            for (i=1; i<=wanted_count; i++) {
                if (i % 2 == 1) {
                    if (tolower(fields[i+1]) != tolower(wanted[i])) return 0
                } else if (fields[i+1] != wanted[i]) return 0
            }
            return 1
        }
        {
            raw=$0
            clean=raw
            sub(/[[:space:]]*#.*/, "", clean)
            trimmed=clean
            sub(/^[[:space:]]+/, "", trimmed)
            if (tolower(substr(trimmed,1,5)) == "match" &&
                (trimmed ~ /^[Mm][Aa][Tt][Cc][Hh][[:space:]]/)) {
                if (in_target && target_directives != 1) exit 2
                in_target=is_target(trimmed)
                if (in_target) target_count++
                if (target_count > 1) exit 2
                target_directives=0
                print raw
                next
            }
            if (in_target && trimmed != "") {
                split(trimmed, fields, /[[:space:]]+/)
                if (tolower(fields[1]) == tolower(key)) {
                    target_directives++
                    if (target_directives > 1) exit 2
                    match(raw, /^[[:space:]]*/)
                    indent=substr(raw, 1, RLENGTH)
                    print indent key " " value
                    next
                }
            }
            print raw
        }
        END {
            if (in_target && target_directives != 1) exit 2
            if (target_count != 1) exit 2
        }
    ' "$candidate" > "$output"; then
        rm -f -- "$candidate" "$output"
        return 1
    fi
    if ! cp --attributes-only --preserve=all -- "$candidate" "$output" ||
       ! mv -fT -- "$output" "$candidate"; then
        rm -f -- "$candidate" "$output"
        return 1
    fi
    printf '%s\n' "$candidate"
}

ssh_config_match_user_stage() {
    local config="$1" user="$2" key="$3" value="$4"
    ssh_config_match_condition_stage "$config" "User $user" "$key" "$value"
}

ssh_config_match_context_report() {
    local config="$1" base_dir="$2" sshd_bin="${3:-sshd}"
    local user="$4" host="$5" addr="$6"
    local global_dump context_dump key global_value context_value
    local -a keys=(permitrootlogin passwordauthentication pubkeyauthentication authenticationmethods maxauthtries logingracetime x11forwarding allowtcpforwarding permittty)

    [[ -f "$config" && ! -L "$config" ]] || return 1
    ssh_config_tree_analyze "$config" "$base_dir" >/dev/null 2>&1 || return 1
    "$sshd_bin" -t -f "$config" >/dev/null 2>&1 || return 1
    global_dump=$(ssh_config_effective_dump "$config" "$sshd_bin") || return 1
    context_dump=$(ssh_config_effective_dump "$config" "$sshd_bin" "$user" "$host" "$addr") || return 1

    printf 'CONTEXT\tuser=%s\thost=%s\taddr=%s\n' "$user" "$host" "$addr"
    for key in "${keys[@]}"; do
        global_value=$(awk -v key="$key" '
            tolower($1) == key {
                $1=""
                sub(/^[[:space:]]+/, "")
                value = value (value == "" ? "" : ", ") $0
            }
            END { print (value == "" ? "unknown" : value) }
        ' <<< "$global_dump")
        context_value=$(awk -v key="$key" '
            tolower($1) == key {
                $1=""
                sub(/^[[:space:]]+/, "")
                value = value (value == "" ? "" : ", ") $0
            }
            END { print (value == "" ? "unknown" : value) }
        ' <<< "$context_dump")
        printf 'SETTING\t%s\tGLOBAL=%s\tCONTEXT=%s\t' "$key" "$global_value" "$context_value"
        if [[ "$global_value" == "$context_value" ]]; then
            printf 'UNCHANGED\n'
        else
            printf 'MATCH_OVERRIDE\n'
        fi
    done
}

ssh_config_editor_socket_mode() {
    local systemctl_bin="${1:-systemctl}" preferred_service="${2:-ssh}"
    local socket_load="" socket_active="" socket_sub="" socket_listen="" socket_triggers=""
    local service_name="" service_load="" service_active="" candidate=""
    local -a candidates=("$preferred_service")

    if [[ "$preferred_service" == ssh ]]; then
        candidates+=(sshd)
    elif [[ "$preferred_service" == sshd ]]; then
        candidates+=(ssh)
    fi

    SSH_EDITOR_SOCKET_MODE="unknown"
    SSH_EDITOR_SOCKET_SERVICE_STATE=""
    SSH_EDITOR_SOCKET_SERVICE_NAME=""
    SSH_EDITOR_SOCKET_DIAGNOSTIC=""

    socket_load=$("$systemctl_bin" show -p LoadState --value ssh.socket 2>/dev/null) || {
        SSH_EDITOR_SOCKET_DIAGNOSTIC="cannot read ssh.socket LoadState"
        return 1
    }
    case "$socket_load" in
        not-found)
            SSH_EDITOR_SOCKET_MODE="inactive"
            return 0
            ;;
        loaded) ;;
        *)
            SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket LoadState=${socket_load:-<empty>}"
            return 1
            ;;
    esac

    socket_active=$("$systemctl_bin" show -p ActiveState --value ssh.socket 2>/dev/null) || {
        SSH_EDITOR_SOCKET_DIAGNOSTIC="cannot read ssh.socket ActiveState"
        return 1
    }
    case "$socket_active" in
        inactive)
            SSH_EDITOR_SOCKET_MODE="inactive"
            return 0
            ;;
        active) ;;
        *)
            SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket ActiveState=${socket_active:-<empty>}"
            return 1
            ;;
    esac

    # ActiveState=active is the primary runtime signal. Do not require the
    # SubState string to be exactly "listening": inspect Listen as well, because
    # systemd may report different active substates for a socket unit.
    socket_sub=$("$systemctl_bin" show -p SubState --value ssh.socket 2>/dev/null) || socket_sub=""
    socket_listen=$("$systemctl_bin" show -p Listen --value ssh.socket 2>/dev/null) || socket_listen=""
    case "$socket_sub" in
        listening|running) ;;
        failed|dead|inactive|stop-sigterm|stop-sigkill|stop-post)
            SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket ActiveState=active but SubState=$socket_sub (Listen=${socket_listen:-<empty>})"
            return 1
            ;;
        *)
            if [[ -z "$socket_listen" ]]; then
                SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket active but no listener confirmed (SubState=${socket_sub:-<empty>}; Listen=<empty>)"
                return 1
            fi
            ;;
    esac

    socket_triggers=$("$systemctl_bin" show -p Triggers --value ssh.socket 2>/dev/null) || socket_triggers=""
    service_name=""
    for candidate in "${candidates[@]}"; do
        service_load=$("$systemctl_bin" show -p LoadState --value "${candidate}.service" 2>/dev/null) || service_load=""
        if [[ "$service_load" == loaded ]]; then
            service_name="$candidate"
            break
        fi
    done

    if [[ -z "$service_name" ]]; then
        SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket active (SubState=${socket_sub:-<empty>}; Listen=${socket_listen:-<empty>}; Triggers=${socket_triggers:-<empty>}) but ssh.service/sshd.service is not loaded"
        return 1
    fi

    service_active=$("$systemctl_bin" show -p ActiveState --value "${service_name}.service" 2>/dev/null) || {
        SSH_EDITOR_SOCKET_DIAGNOSTIC="cannot read ${service_name}.service ActiveState"
        return 1
    }
    case "$service_active" in
        active|inactive|activating)
            SSH_EDITOR_SOCKET_MODE="active"
            SSH_EDITOR_SOCKET_SERVICE_STATE="$service_active"
            SSH_EDITOR_SOCKET_SERVICE_NAME="$service_name"
            SSH_EDITOR_SOCKET_DIAGNOSTIC="ssh.socket=active; SubState=${socket_sub:-<empty>}; Listen=${socket_listen:-<empty>}; Triggers=${socket_triggers:-${service_name}.service}; ${service_name}.service=${service_active}"
            return 0
            ;;
        *)
            SSH_EDITOR_SOCKET_DIAGNOSTIC="${service_name}.service ActiveState=${service_active:-<empty>} while ssh.socket is active"
            return 1
            ;;
    esac
}

ssh_config_editor_reload_service() {
    local service_name="$1" socket_mode="${2:-inactive}" systemctl_bin="${3:-systemctl}"
    local service_daemon_reload="" socket_daemon_reload=""

    service_daemon_reload=$("$systemctl_bin" show -p NeedDaemonReload --value "${service_name}.service" 2>/dev/null) || service_daemon_reload=""
    if [[ "$socket_mode" == active ]]; then
        socket_daemon_reload=$("$systemctl_bin" show -p NeedDaemonReload --value ssh.socket 2>/dev/null) || socket_daemon_reload=""
    fi
    if [[ "$service_daemon_reload" == yes || "$socket_daemon_reload" == yes ]]; then
        "$systemctl_bin" daemon-reload || return 1
    fi

    if [[ "$socket_mode" == active ]]; then
        "$systemctl_bin" try-reload-or-restart "$service_name"
    elif [[ "$socket_mode" == inactive ]]; then
        "$systemctl_bin" reload "$service_name"
    else
        return 1
    fi
}

ssh_config_editor_ensure_runtime_dir() {
    local runtime_root="${1:-/run}" runtime_dir owner mode group_id
    SSH_EDITOR_RUNTIME_DIR_CREATED=no

    [[ -d "$runtime_root" && ! -L "$runtime_root" ]] || return 1
    owner=$(stat -c '%u' -- "$runtime_root" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    mode=$(stat -c '%a' -- "$runtime_root" 2>/dev/null) || return 1
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1

    runtime_dir="${runtime_root%/}/sshd"
    [[ -n "$runtime_dir" ]] || runtime_dir="/sshd"
    [[ ! -L "$runtime_dir" ]] || return 1
    if [[ -e "$runtime_dir" ]]; then
        [[ -d "$runtime_dir" ]] || return 1
        owner=$(stat -c '%u' -- "$runtime_dir" 2>/dev/null) || return 1
        [[ "$owner" == "$EUID" ]] || return 1
        mode=$(stat -c '%a' -- "$runtime_dir" 2>/dev/null) || return 1
        [[ "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$mode & 0022) == 0 )) || return 1
        return 0
    fi

    group_id=$(stat -c '%g' -- "$runtime_root" 2>/dev/null) || return 1
    [[ "$group_id" =~ ^[0-9]+$ ]] || return 1
    install -d -o "$EUID" -g "$group_id" -m 0755 -- "$runtime_dir" || return 1
    [[ -d "$runtime_dir" && ! -L "$runtime_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$runtime_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    mode=$(stat -c '%a' -- "$runtime_dir" 2>/dev/null) || return 1
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
    SSH_EDITOR_RUNTIME_DIR_CREATED=yes
    return 0
}

ssh_config_editor_preflight() {
    local config="$1" dropin_dir="$2" sshd_bin="${3:-sshd}" systemctl_bin="${4:-systemctl}"
    local runtime_root="${5:-${SSH_EDITOR_RUNTIME_ROOT:-/run}}" sshd_test_output=""

    SSH_EDITOR_PREFLIGHT_REASON="preflight_generic"
    SSH_EDITOR_SOCKET_MODE="unknown"
    SSH_EDITOR_SOCKET_SERVICE_STATE=""
    SSH_EDITOR_SOCKET_SERVICE_NAME=""
    SSH_EDITOR_SOCKET_PORT_SUPPORTED=no
    SSH_EDITOR_SOCKET_PORT_GENERATOR=""
    SSH_EDITOR_RUNTIME_DIR_CREATED=no

    if [[ ! -f "$config" || -L "$config" ]]; then
        SSH_EDITOR_PREFLIGHT_REASON="preflight_config_missing"
        return 1
    fi
    if [[ -L "$dropin_dir" || ( -e "$dropin_dir" && ! -d "$dropin_dir" ) ]]; then
        SSH_EDITOR_PREFLIGHT_REASON="preflight_dropin_unsafe"
        return 1
    fi
    if ! command -v "$sshd_bin" >/dev/null 2>&1 && [[ ! -x "$sshd_bin" ]]; then
        SSH_EDITOR_PREFLIGHT_REASON="preflight_sshd_missing"
        return 1
    fi
    if ! command -v "$systemctl_bin" >/dev/null 2>&1 && [[ ! -x "$systemctl_bin" ]]; then
        SSH_EDITOR_PREFLIGHT_REASON="preflight_systemctl_missing"
        return 1
    fi

    if ! sshd_test_output=$("$sshd_bin" -t -f "$config" 2>&1); then
        if [[ "$sshd_test_output" == *'Missing privilege separation directory: /run/sshd'* ]]; then
            if ! ssh_config_editor_ensure_runtime_dir "$runtime_root"; then
                SSH_EDITOR_PREFLIGHT_REASON="preflight_runtime_dir_unsafe"
                return 1
            fi
            if ! "$sshd_bin" -t -f "$config" >/dev/null 2>&1; then
                SSH_EDITOR_PREFLIGHT_REASON="preflight_config_invalid"
                return 1
            fi
        else
            SSH_EDITOR_PREFLIGHT_REASON="preflight_config_invalid"
            return 1
        fi
    fi

    if ! ssh_config_editor_socket_mode "$systemctl_bin" ssh; then
        SSH_EDITOR_PREFLIGHT_REASON="preflight_socket_unavailable"
        SSH_EDITOR_SOCKET_MODE="unknown"
        return 1
    fi
    if [[ "$SSH_EDITOR_SOCKET_MODE" == active ]] &&
       ssh_config_editor_socket_port_supported "$systemctl_bin" "$SSH_EDITOR_SOCKET_SERVICE_NAME"; then
        SSH_EDITOR_SOCKET_PORT_SUPPORTED=yes
    fi

    SSH_EDITOR_PREFLIGHT_REASON=""
    return 0
}
ssh_config_editor_supported() {
    local config="${1:-/etc/ssh/sshd_config}" dropin_dir="${2:-/etc/ssh/sshd_config.d}"
    local base_dir record record_type
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ ! -L "$dropin_dir" ]] || return 1
    if [[ -e "$dropin_dir" && ! -d "$dropin_dir" ]]; then return 1; fi
    base_dir=$(dirname -- "$config") || return 1
    ssh_config_tree_analyze "$config" "$base_dir" >/dev/null 2>&1 || return 1
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=$'\t' read -r record_type _ <<< "$record"
        [[ "$record_type" != MATCH ]] || return 1
    done
    return 0
}

# Resolve the exact source file that controls a global SSH directive.
# OpenSSH processes Include files in place. For first-value-wins directives, the
# first active global occurrence in parse order is authoritative. If there is no
# active occurrence, a single commented default across the entire tree may be used.
# Ambiguous or Match-scoped sources are deliberately refused.
ssh_config_editor_resolve_directive_source() {
    local config="$1" key="$2" base_dir record record_type source line scope directive rest
    local active_source="" active_count=0 comment_source="" comment_count=0
    local active_in_file comments_in_file
    local -A seen_files=()

    SSH_EDITOR_RESOLVED_SOURCE=""
    SSH_EDITOR_SOURCE_KIND=""
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    base_dir=$(dirname -- "$config") || return 1
    ssh_config_editor_supported "$config" "${config}.d" || return 1

    # ssh_config_editor_supported() populated the ordered source-map records.
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=$'\t' read -r record_type _ source line scope directive rest <<< "$record"
        [[ "$record_type" == DIRECTIVE && "$scope" == GLOBAL ]] || continue
        [[ "${directive,,}" == "${key,,}" ]] || continue
        ((active_count+=1))
        if [[ -z "$active_source" ]]; then
            active_source="$source"
        fi
    done

    if [[ -n "$active_source" ]]; then
        active_in_file=$(awk -v key="$key" '
            {
                line=$0
                sub(/^[[:space:]]+/, "", line)
                if (line == "" || substr(line,1,1) == "#") next
                sub(/[[:space:]]+#.*/, "", line)
                n=split(line, fields, /[[:space:]]+/)
                if (n >= 2 && tolower(fields[1]) == tolower(key)) count++
            }
            END { print count+0 }
        ' "$active_source") || return 1
        [[ "$active_in_file" == 1 ]] || {
            return 1
        }
        # Port is additive in OpenSSH. The guarded editor supports one effective
        # listener only, so reject multiple active Port directives or value lists.
        if [[ "${key,,}" == port ]]; then
            ((active_count == 1)) || {
                    return 1
            }
        fi
        SSH_EDITOR_RESOLVED_SOURCE="$active_source"
        SSH_EDITOR_SOURCE_KIND="active"
        return 0
    fi

    # No active source: look for exactly one commented default in the whole tree.
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=$'\t' read -r record_type source <<< "$record"
        [[ "$record_type" == FILE && -n "$source" ]] || continue
        [[ -z "${seen_files[$source]:-}" ]] || continue
        seen_files["$source"]=1
        comments_in_file=$(awk -v key="$key" '
            {
                line=$0
                if (match(line, /^[[:space:]]*#[[:space:]]*/)) {
                    content=substr(line, RLENGTH+1)
                    n=split(content, fields, /[[:space:]]+/)
                    if (n >= 2 && tolower(fields[1]) == tolower(key)) count++
                }
            }
            END { print count+0 }
        ' "$source") || return 1
        if (( comments_in_file > 0 )); then
            ((comment_count+=comments_in_file))
            comment_source="$source"
        fi
    done

    if (( comment_count != 1 )); then
        return 1
    fi
    SSH_EDITOR_RESOLVED_SOURCE="$comment_source"
    SSH_EDITOR_SOURCE_KIND="commented"
    return 0
}

# Rewrite an existing SSH directive in place. An active directive takes priority;
# otherwise exactly one matching commented default must exist. Missing or ambiguous
# directives are refused: the editor never appends a new setting.
ssh_config_rewrite_directive() {
    local config="$1" key="$2" value="$3" temp
    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1

    temp=$(mktemp "$config.tmp.XXXXXX") || return 1
    if awk -v key="$key" -v val="$value" '
        {
            lines[NR]=$0
            line=$0
            first=match(line, /[^[:space:]]/)
            if (!first) next

            indent=substr(line, 1, first-1)
            content=substr(line, first)
            commented=0
            if (substr(content, 1, 1) == "#") {
                commented=1
                content=substr(content, 2)
                sub(/^[[:space:]]*/, "", content)
            }

            n=split(content, fields, /[[:space:]]+/)
            if (n >= 2 && tolower(fields[1]) == tolower(key)) {
                if (commented) {
                    commented_count++
                    commented_line=NR
                } else {
                    active_count++
                    active_line=NR
                }
                tail=content
                sub(/^[^[:space:]]+[[:space:]]+[^[:space:]]+/, "", tail)
                rewritten[NR]=indent key " " val tail
            }
        }
        END {
            if (active_count > 1) exit 2
            if (active_count == 1) {
                target=active_line
            } else if (commented_count == 1) {
                target=commented_line
            } else {
                exit 2
            }
            for (i=1; i<=NR; i++) {
                if (i == target) print rewritten[i]
                else print lines[i]
            }
        }
    ' "$config" > "$temp"; then
        # Preserve ownership, mode, ACLs, xattrs and security labels before replacement.
        if ! cp --attributes-only --preserve=all -- "$config" "$temp"; then
            rm -f -- "$temp"
            return 1
        fi
        if ! mv -fT -- "$temp" "$config"; then
            rm -f -- "$temp"
            return 1
        fi
        return 0
    fi

    rm -f -- "$temp"
    return 2
}

# Transaction wrapper for SSH directive edits. A caller-supplied validator (function or command)
# must validate the candidate configuration. On validation failure, restore the exact prior file.
# Return a stable fingerprint for optimistic-concurrency checks.
_ssh_config_file_fingerprint() {
    local file="$1"
    stat -c '%d:%i:%s:%Y:%Z:%a:%u:%g' -- "$file" 2>/dev/null &&
        sha256sum -- "$file" | awk '{print $1}'
}

# Create an isolated candidate beside the source file; stdout contains its path.
# The source is never opened for writing by this helper.
ssh_config_editor_stage() {
    local config="$1" key="$2" value="$3" candidate

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ "$key" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$value" =~ ^[A-Za-z0-9-]+$ ]] || return 1
    candidate=$(mktemp "${config}.candidate.XXXXXX") || return 1

    if ! cp -a -- "$config" "$candidate"; then
        rm -f -- "$candidate"
        return 1
    fi
    if ! ssh_config_rewrite_directive "$candidate" "$key" "$value"; then
        rm -f -- "$candidate"
        return 1
    fi
    printf '%s\n' "$candidate"
}

ssh_config_editor_stage_in_place() {
    ssh_config_editor_stage "$1" "$2" "$3"
}

_ssh_config_tree_fingerprint() {
    local config="$1" base_dir record record_type file metadata digest payload=""
    base_dir=$(dirname -- "$config") || return 1
    ssh_config_tree_analyze "$config" "$base_dir" >/dev/null 2>&1 || return 1
    for record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
        IFS=$'\t' read -r record_type file <<< "$record"
        [[ "$record_type" == FILE ]] || continue
        [[ -f "$file" && ! -L "$file" ]] || return 1
        metadata=$(stat -c '%a:%u:%g:%s:%Y:%Z' -- "$file") || return 1
        digest=$(sha256sum -- "$file" | awk '{print $1}') || return 1
        payload+="$file"$'\t'"$metadata"$'\t'"$digest"$'\n'
    done
    printf '%s' "$payload" | sha256sum | awk '{print $1}'
}

# Transactional SSH edit:
# 1) lock the target, 2) stage beside it, 3) validate the candidate,
# 4) create a persistent metadata-preserving backup, 5) recheck the source,
# 6) atomically rename the validated candidate over the source.
# The validator receives the candidate path as its only argument.
# Validate a staged candidate with the real OpenSSH daemon parser.
# Optional second argument allows tests to supply an explicit sshd binary.
ssh_config_validate_openssh_candidate() {
    local candidate="$1" sshd_bin="${2:-sshd}"

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    "$sshd_bin" -t -f "$candidate"
}

ssh_config_validate_openssh_setting() {
    local candidate="$1" directive="$2" expected="$3" sshd_bin="${4:-sshd}" connection_spec="${5:-}" effective actual expected_lc

    [[ -f "$candidate" && ! -L "$candidate" ]] || return 1
    [[ "$directive" =~ ^[A-Za-z][A-Za-z0-9]*$ ]] || return 1
    [[ "$expected" =~ ^[A-Za-z0-9._@:/,-]+$ ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1

    "$sshd_bin" -t -f "$candidate" || return 1
    if [[ -n "$connection_spec" ]]; then
        effective=$("$sshd_bin" -T -f "$candidate" -C "$connection_spec") || return 1
    else
        effective=$("$sshd_bin" -T -f "$candidate") || return 1
    fi

    if [[ "${directive,,}" == port ]]; then
        actual=$(awk '$1 == "port" { print $2 }' <<< "$effective") || return 1
        [[ "$(wc -l <<< "$actual")" -eq 1 ]] || return 1
    else
        actual=$(awk -v key="$directive" 'tolower($1) == tolower(key) { $1=""; sub(/^[[:space:]]+/, ""); print; found=1; exit } END { if (!found) exit 1 }' <<< "$effective") || return 1
    fi
    expected_lc=$(printf "%s" "$expected" | tr "[:upper:]" "[:lower:]")
    [[ "$(printf "%s" "$actual" | tr "[:upper:]" "[:lower:]")" == "$expected_lc" ]]
}

# Refuse risky SSH changes unless the required access and network safeguards are confirmed.
ssh_config_editor_safety_guard() {
    local candidate="$1" directive="$2" expected="$3" key_confirmed="${4:-no}" admin_confirmed="${5:-no}" firewall_confirmed="${6:-no}" sshd_bin="${7:-sshd}" admin_user="${8:-}"
    local effective pubkey current_ports ufw_status socket_state admin_uid admin_groups
    local validation_config="${9:-$candidate}" validation_config_explicit=no
    [[ -n "${9:-}" ]] && validation_config_explicit=yes

    if [[ "$validation_config" == "$candidate" ]]; then
        ssh_config_validate_openssh_candidate "$candidate" "$sshd_bin" || return 1
    else
        ssh_config_editor_validate_value "$directive" "$expected" || return 1
        ssh_config_validate_openssh_candidate "$validation_config" "$sshd_bin" || return 1
    fi
    effective=$("$sshd_bin" -T -f "$validation_config") || return 1

    case "${directive,,}:${expected,,}" in
        passwordauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            pubkey=$(awk '$1 == "pubkeyauthentication" { print $2; exit }' <<< "$effective")
            [[ "${pubkey,,}" == yes ]] || return 1
            ;;
        pubkeyauthentication:no)
            [[ "$key_confirmed" == yes ]] || return 1
            local password_auth
            password_auth=$(awk '$1 == "passwordauthentication" { print $2; exit }' <<< "$effective")
            [[ "${password_auth,,}" == yes ]] || return 1
            ;;
        permitemptypasswords:yes) return 1 ;;
        permitrootlogin:yes|permitrootlogin:no|permitrootlogin:prohibit-password)
            [[ "$admin_confirmed" == yes && -n "$admin_user" ]] || return 1
            admin_uid=$(id -u -- "$admin_user" 2>/dev/null) || return 1
            [[ "$admin_uid" =~ ^[0-9]+$ && "$admin_uid" != 0 ]] || return 1
            admin_groups=$(id -nG -- "$admin_user" 2>/dev/null) || return 1
            grep -Eq "(^|[[:space:]])(sudo|wheel)([[:space:]]|$)" <<< "$admin_groups" || return 1
            ;;
        port:*)
            ssh_config_editor_validate_value Port "$expected" || return 1
            if [[ "$validation_config_explicit" == yes ]]; then
                current_ports=$("$sshd_bin" -T -f "$validation_config" 2>/dev/null | awk '$1 == "port" { print $2 }') || return 1
            else
                current_ports=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2 }') || return 1
            fi
            [[ "$firewall_confirmed" == yes ]] || return 1
            if ! grep -Fxq -- "$expected" <<< "$current_ports"; then
                command -v systemctl >/dev/null 2>&1 || return 1
                socket_state=$(systemctl show -p ActiveState --value ssh.socket 2>/dev/null) || return 1
                case "$socket_state" in
                    inactive) ;;
                    active)
                        [[ "${SSH_EDITOR_APPLY_SOCKET_MODE:-inactive}" == active ]] || return 1
                        [[ "${SSH_EDITOR_SOCKET_PORT_SUPPORTED:-no}" == yes ]] || return 1
                        ;;
                    *) return 1 ;;
                esac
                ssh_config_port_available "$expected" || return 1
                if command -v ufw >/dev/null 2>&1; then
                    ufw_status=$(ufw status 2>/dev/null | head -n1) || return 1
                    case "$ufw_status" in
                        "Status: active"|"Status: inactive")
                            if [[ "${SSH_EDITOR_SKIP_UFW_CHECK:-no}" != yes ]]; then
                                ssh_config_editor_ufw_rule_present "$expected" || return 1
                            fi
                            ;;
                        *) return 1 ;;
                    esac
                fi
            fi
            ;;
    esac

    if [[ "$validation_config" == "$candidate" ]]; then
        ssh_config_validate_openssh_setting "$candidate" "$directive" "$expected" "$sshd_bin"
    else
        # Exact effective-value validation is performed against the full root tree
        # after the target drop-in has been atomically replaced.
        ssh_config_editor_validate_value "$directive" "$expected"
    fi
}

# Remove abandoned candidates left by an uncatchable process termination.
# This runs only after the per-config flock is held, so another editor cannot
# have an active transaction candidate for this configuration.
_ssh_config_editor_cleanup_orphan_candidates() {
    local config="$1" dir base
    dir=$(dirname -- "$config") || return 1
    base=$(basename -- "$config") || return 1
    find "$dir" -maxdepth 1 -type f -name "${base}.candidate.*" -delete &&
        find "$dir" -maxdepth 1 -type f -name "${base}.match-candidate.*" -delete
}

# Safely prepare a per-config lock file without following symlinks or
# truncating an existing target. Config and parent directory must share an
# owner, and the directory must not be group/world writable.
_ssh_config_editor_prepare_lockfile() {
    local config="$1" dir lock_file config_uid dir_uid dir_mode lock_uid lock_links

    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config") || return 1
    [[ -d "$dir" && ! -L "$dir" ]] || return 1
    config_uid=$(stat -c '%u' -- "$config") || return 1
    dir_uid=$(stat -c '%u' -- "$dir") || return 1
    [[ "$config_uid" == "$dir_uid" ]] || return 1
    dir_mode=$(stat -c '%a' -- "$dir") || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    lock_file="${config}.lock"
    [[ ! -L "$lock_file" ]] || return 1

    # Atomic O_EXCL creation through noclobber. Existing regular lock files are
    # reused; symlinks and other file types are rejected below.
    if [[ ! -e "$lock_file" ]]; then
        (umask 077; set -o noclobber; : > "$lock_file") 2>/dev/null || true
    fi
    [[ -f "$lock_file" && ! -L "$lock_file" ]] || return 1
    lock_uid=$(stat -c '%u' -- "$lock_file") || return 1
    lock_links=$(stat -c '%h' -- "$lock_file") || return 1
    [[ "$lock_uid" == "$config_uid" && "$lock_links" == 1 ]] || return 1
    chmod 600 -- "$lock_file" || return 1
}

ssh_config_editor_transaction() {
    local config="$1" key="$2" value="$3" validator="$4" expected_before="${5:-}" stage_function="${6:-ssh_config_editor_stage}" hold_lock="${7:-no}"
    local tree_root="${8:-}" expected_tree_fingerprint="${9:-}"
    local candidate="" backup="" backup_name="" lock_file="" before="" after="" dir editor_tree_config="" current_tree=""
    local lock_fd

    [[ -f "$config" && ! -L "$config" ]] || return 1
    [[ -n "$validator" ]] || return 1
    command -v "$validator" >/dev/null 2>&1 || declare -F "$validator" >/dev/null 2>&1 || return 1
    command -v "$stage_function" >/dev/null 2>&1 || declare -F "$stage_function" >/dev/null 2>&1 || return 1
    command -v flock >/dev/null 2>&1 || return 1

    # Resolve relative paths and symlinked parent components once; the final file
    # itself must remain a regular, non-symlink file.
    config=$(realpath -e -- "$config") || return 1
    [[ -f "$config" && ! -L "$config" ]] || return 1
    dir=$(dirname -- "$config")
    [[ -d "$dir" && -w "$dir" ]] || return 1
    [[ "$(stat -c '%h' -- "$config" 2>/dev/null)" == 1 ]] || return 1

    lock_file="${config}.lock"
    _ssh_config_editor_prepare_lockfile "$config" || return 1
    exec {lock_fd}>>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    # A previous SIGKILL cannot run cleanup traps. Reclaim only transaction
    # candidates while holding the same lock used by every editor instance.
    if ! _ssh_config_editor_cleanup_orphan_candidates "$config"; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    before=$(_ssh_config_file_fingerprint "$config") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if [[ -n "$expected_before" && "$before" != "$expected_before" ]]; then
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    candidate=$("$stage_function" "$config" "$key" "$value") || {
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }

    if ! "$validator" "$candidate"; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    ssh_config_prepare_backup_dir "${SSH_BACKUP_DIR:-/var/backups/ssh}" || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    backup_name=$(basename -- "$config")
    backup=$(ssh_config_reserve_timestamped_path "$SSH_BACKUP_DIR" "${backup_name}.backup." "") || {
        rm -f -- "$candidate"
        flock -u "$lock_fd"; exec {lock_fd}>&-; return 1;
    }
    if ! cp -a -- "$config" "$backup"; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Detect modifications that happened while the backup was being created.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    # Final optimistic-concurrency check immediately before rename. The retained
    # flock protects cooperating editors; non-cooperating writers may still race
    # with rename because POSIX rename has no compare-and-swap condition.
    after=$(_ssh_config_file_fingerprint "$config") || after=""
    if [[ "$before" != "$after" ]]; then
        rm -f -- "$candidate" "$backup"
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi
    # Recheck the entire Include tree as late as possible before committing.
    # The root and expected fingerprint are explicit arguments so unrelated
    # transactions cannot inherit stale editor state from another operation.
    if [[ -n "$tree_root" && -n "$expected_tree_fingerprint" ]]; then
        editor_tree_config=$(realpath -e -- "$tree_root") || editor_tree_config=""
        if [[ -z "$editor_tree_config" ]]; then
            rm -f -- "$candidate" "$backup"
            flock -u "$lock_fd"
            exec {lock_fd}>&-
            return 1
        fi
        # Populate SSH_CONFIG_TREE_RECORDS in this shell. Calling only the
        # fingerprint helper through $(...) runs it in a subshell, so its
        # parsed source map would not be available for the target-membership check.
        if ! ssh_config_tree_analyze "$editor_tree_config" "$(dirname -- "$editor_tree_config")" >/dev/null 2>&1; then
            rm -f -- "$candidate" "$backup"
            flock -u "$lock_fd"
            exec {lock_fd}>&-
            return 1
        fi
        current_tree=$(_ssh_config_tree_fingerprint "$editor_tree_config") || current_tree=""
        if [[ -z "$current_tree" || "$current_tree" != "$expected_tree_fingerprint" ]]; then
            rm -f -- "$candidate" "$backup"
            flock -u "$lock_fd"
            exec {lock_fd}>&-
            return 1
        fi
        local tree_record tree_type tree_file tree_has_target=no
        for tree_record in "${SSH_CONFIG_TREE_RECORDS[@]}"; do
            IFS=$'\t' read -r tree_type tree_file <<< "$tree_record"
            if [[ "$tree_type" == FILE && "$tree_file" == "$config" ]]; then
                tree_has_target=yes
                break
            fi
        done
        if [[ "$tree_has_target" != yes ]]; then
            rm -f -- "$candidate" "$backup"
            flock -u "$lock_fd"
            exec {lock_fd}>&-
            return 1
        fi
    fi

    # Keep the verified backup if the atomic rename fails. It is the recovery
    # point for the operator; only the uncommitted candidate is disposable.
    if ! mv -fT -- "$candidate" "$config"; then
        rm -f -- "$candidate"
        SSH_CONFIG_LAST_BACKUP="$backup"
        after=$(_ssh_config_file_fingerprint "$config") || after=""
        if [[ "$before" == "$after" ]]; then
            printf 'ERROR: atomic replacement failed; source is unchanged. Backup retained: %s\n' "$backup" >&2
        else
            printf 'ERROR: atomic replacement returned failure and source fingerprint changed. Backup retained for manual recovery: %s\n' "$backup" >&2
        fi
        flock -u "$lock_fd"
        exec {lock_fd}>&-
        return 1
    fi

    SSH_CONFIG_LAST_BACKUP="$backup"
    SSH_CONFIG_LAST_APPLIED_FINGERPRINT=$(_ssh_config_file_fingerprint "$config") || SSH_CONFIG_LAST_APPLIED_FINGERPRINT=""
    if [[ "$hold_lock" == yes ]]; then
        # Keep the cooperative editor lock until post-apply validation/reload
        # completes. This closes the inter-function gap for all cooperating writers.
        SSH_CONFIG_TRANSACTION_LOCK_FD="$lock_fd"
        SSH_CONFIG_TRANSACTION_LOCK_CONFIG="$config"
    else
        flock -u "$lock_fd"
        exec {lock_fd}>&-
    fi
    printf 'SSH configuration backup: %s\n' "$backup" >&2
    return 0
}



ssh_config_editor_directive_supported() {
    case "${1,,}" in
        permitrootlogin|passwordauthentication|permitemptypasswords|pubkeyauthentication| \
        maxauthtries|logingracetime|allowtcpforwarding|x11forwarding| \
        clientaliveinterval|clientalivecountmax|port) return 0 ;;
        *) return 1 ;;
    esac
}

ssh_config_editor_validate_value() {
    local directive="${1,,}" value="${2,,}" number
    case "$directive:$value" in
        permitrootlogin:yes|permitrootlogin:no|permitrootlogin:prohibit-password) return 0 ;;
        passwordauthentication:yes|passwordauthentication:no| \
        pubkeyauthentication:yes|pubkeyauthentication:no| \
        permitemptypasswords:no|x11forwarding:yes|x11forwarding:no) return 0 ;;
        allowtcpforwarding:yes|allowtcpforwarding:no|allowtcpforwarding:all| \
        allowtcpforwarding:local|allowtcpforwarding:remote) return 0 ;;
        maxauthtries:*|logingracetime:*|clientaliveinterval:*|clientalivecountmax:*|port:*)
            [[ "$value" =~ ^(0|[1-9][0-9]{0,4})$ ]] || return 1
            number=$((10#$value))
            case "$directive" in
                maxauthtries) (( number >= 1 && number <= 10 )) ;;
                logingracetime) (( number >= 1 && number <= 600 )) ;;
                clientaliveinterval) (( number >= 0 && number <= 86400 )) ;;
                clientalivecountmax) (( number >= 0 && number <= 100 )) ;;
                port) (( number >= 1 && number <= 65535 )) ;;
                *) return 1 ;;
            esac
            return $?
            ;;
        *) return 1 ;;
    esac
}

ssh_config_port_listener_present() {
    local port="$1" listeners
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 2
    command -v ss >/dev/null 2>&1 || return 2
    listeners=$(ss -H -ltn 2>/dev/null) || return 2
    awk -v port="$port" '
        {
            address=$4
            sub(/^.*:/, "", address)
            if (address == port) found=1
        }
        END { exit(found ? 0 : 1) }
    ' <<< "$listeners"
}

ssh_config_port_available() {
    local rc
    if ssh_config_port_listener_present "$1"; then
        return 1
    else
        rc=$?
        (( rc == 1 )) || return 1
        return 0
    fi
}

ssh_config_editor_socket_port_supported() {
    local systemctl_bin="${1:-systemctl}" service_name="${2:-ssh}" generator="${3:-}" candidate="" kill_mode=""
    if [[ -z "$generator" ]]; then
        for candidate in /usr/lib/systemd/system-generators/sshd-socket-generator /lib/systemd/system-generators/sshd-socket-generator; do
            if [[ -x "$candidate" ]]; then generator="$candidate"; break; fi
        done
    fi
    [[ -n "$generator" && -x "$generator" ]] || return 1
    kill_mode=$("$systemctl_bin" show -p KillMode --value "${service_name}.service" 2>/dev/null) || return 1
    [[ "$kill_mode" == process ]] || return 1
    SSH_EDITOR_SOCKET_PORT_GENERATOR="$generator"
}

# Ubuntu socket activation makes ssh.service require ssh.socket. Restarting the
# socket therefore also restarts the sshd main process. Ubuntu ships
# KillMode=process, which kills only that main process and leaves session
# children alive; refuse this path if the unit uses any other KillMode.
ssh_config_editor_ufw_rule_present() {
    local port="$1" status="" added=""
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
    command -v ufw >/dev/null 2>&1 || return 2
    status=$(ufw status 2>/dev/null) || return 2
    if grep -Eq '^Status:[[:space:]]*active$' <<< "$status"; then
        awk -v port="$port" '
            {
                target=tolower($1)
                if (target != port "/tcp" && target != port) next
                if (toupper($2) != "ALLOW") next
                direction=toupper($3)
                if (direction == "OUT" || direction == "FWD") next
                if (direction == "IN") source=tolower($4)
                else source=tolower($3)
                if (source == "anywhere" || source == "any" ||
                    source == "0.0.0.0/0" || source == "::/0") found=1
            }
            END { exit(found ? 0 : 1) }
        ' <<< "$status"
    elif grep -Eq '^Status:[[:space:]]*inactive$' <<< "$status"; then
        added=$(ufw show added 2>/dev/null) || return 2
        awk -v port="$port" '
            $1 == "ufw" && $2 == "allow" {
                rule=tolower($3)
                if (rule != port && rule != port "/tcp") next
                if (NF == 3 || tolower($4) == "comment") found=1
            }
            END { exit(found ? 0 : 1) }
        ' <<< "$added"
    else
        return 2
    fi
}

ssh_config_editor_ufw_ensure_port() {
    local port="$1" present_rc=0
    SSH_EDITOR_UFW_AVAILABLE=no
    SSH_EDITOR_UFW_RULE_ADDED=no
    SSH_EDITOR_UFW_RULE_EXISTS=no
    # These globals are the helper's explicit result contract for its caller.
    : "$SSH_EDITOR_UFW_AVAILABLE" "$SSH_EDITOR_UFW_RULE_ADDED" "$SSH_EDITOR_UFW_RULE_EXISTS"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
    command -v ufw >/dev/null 2>&1 || return 2
    SSH_EDITOR_UFW_AVAILABLE=yes
    if ssh_config_editor_ufw_rule_present "$port"; then
        SSH_EDITOR_UFW_RULE_EXISTS=yes
        return 0
    else
        present_rc=$?
        (( present_rc == 1 )) || return 1
    fi
    # Mark before the write so a partial v4/v6 update is reported and retained.
    SSH_EDITOR_UFW_RULE_ADDED=yes
    ufw allow "${port}/tcp" || return 1
    ssh_config_editor_ufw_rule_present "$port"
}

ssh_config_editor_socket_apply_port() {
    local port="$1" service_name="${2:-ssh}" systemctl_bin="${3:-systemctl}" generator="${4:-}"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
    ssh_config_editor_socket_port_supported "$systemctl_bin" "$service_name" "$generator" || return 1
    "$systemctl_bin" daemon-reload || return 1
    "$systemctl_bin" restart ssh.socket || return 1
    "$systemctl_bin" is-active --quiet ssh.socket || return 1
    ssh_config_port_listener_present "$port"
}

ssh_config_match_user_stage_for_transaction() {
    local config="$1" key="$2" value="$3"
    local criteria="${SSH_MATCH_EDIT_CRITERIA:-User ${SSH_MATCH_EDIT_USER:-}}"
    ssh_config_match_condition_stage "$config" "$criteria" "$key" "$value"
}
ssh_config_match_user_pending_validator() {
    local candidate="$1" source_config="${SSH_MATCH_EDIT_SOURCE_CONFIG:-}" criteria="${SSH_MATCH_EDIT_CRITERIA:-User ${SSH_MATCH_EDIT_USER:-}}"
    local effective source_effective target_value source_value control_user control_addr
    [[ -n "${SSH_MATCH_EDIT_USER:-}" && -n "${SSH_MATCH_EDIT_HOST:-}" && -n "${SSH_MATCH_EDIT_ADDR:-}" ]] || return 1
    [[ -f "$source_config" && ! -L "$source_config" ]] || return 1
    ssh_config_match_condition_supported "$candidate" "$criteria" || return 1
    ssh_config_validate_openssh_setting "$candidate" "$SSH_MATCH_EDIT_DIRECTIVE" "$SSH_MATCH_EDIT_VALUE" \
        "${SSH_EDITOR_SSHD_BIN:-sshd}" \
        "user=$SSH_MATCH_EDIT_USER,host=$SSH_MATCH_EDIT_HOST,addr=$SSH_MATCH_EDIT_ADDR" || return 1

    # Compare contexts that must NOT match the edited condition against the untouched source.
    case "$criteria" in
        User\ *Address\ *)
            control_user="vps-editor-control-user"
            control_addr="$SSH_MATCH_EDIT_ADDR"
            ;;
        User\ *)
            control_user="vps-editor-control-user"; control_addr="$SSH_MATCH_EDIT_ADDR"
            ;;
        Address\ *)
            control_user="$SSH_MATCH_EDIT_USER"; control_addr="198.51.100.10"
            ssh_config_ipv4_in_cidr "$control_addr" "${criteria#Address }" && return 1
            ;;
        *) return 1 ;;
    esac
    effective=$(ssh_config_effective_dump "$candidate" "${SSH_EDITOR_SSHD_BIN:-sshd}" "$control_user" "$SSH_MATCH_EDIT_HOST" "$control_addr") || return 1
    source_effective=$(ssh_config_effective_dump "$source_config" "${SSH_EDITOR_SSHD_BIN:-sshd}" "$control_user" "$SSH_MATCH_EDIT_HOST" "$control_addr") || return 1
    target_value=$(awk -v key="$SSH_MATCH_EDIT_DIRECTIVE" 'tolower($1)==tolower(key) {$1=""; sub(/^[[:space:]]+/,""); print; exit}' <<< "$effective")
    source_value=$(awk -v key="$SSH_MATCH_EDIT_DIRECTIVE" 'tolower($1)==tolower(key) {$1=""; sub(/^[[:space:]]+/,""); print; exit}' <<< "$source_effective")
    [[ -n "$target_value" && "$target_value" == "$source_value" ]] || return 1

    if [[ "${SSH_MATCH_EDIT_DIRECTIVE,,}:${SSH_MATCH_EDIT_VALUE,,}" == passwordauthentication:no ]]; then
        [[ "${SSH_MATCH_EDIT_KEY_CONFIRMED:-no}" == yes ]] || return 1
        effective=$(ssh_config_effective_dump "$candidate" "${SSH_EDITOR_SSHD_BIN:-sshd}" \
            "$SSH_MATCH_EDIT_USER" "$SSH_MATCH_EDIT_HOST" "$SSH_MATCH_EDIT_ADDR") || return 1
        local pubkey
        pubkey=$(awk 'tolower($1)=="pubkeyauthentication" {print tolower($2); exit}' <<< "$effective")
        [[ "$pubkey" == yes ]] || return 1
    fi
}

ssh_config_editor_pending_validator() {
    local current_tree
    current_tree=$(_ssh_config_tree_fingerprint "$SSH_EDITOR_CONFIG_PATH") || return 1
    [[ "$current_tree" == "$SSH_EDITOR_TREE_FINGERPRINT" ]] || return 1
    ssh_config_editor_safety_guard "$1" "$SSH_EDITOR_PENDING_DIRECTIVE" "$SSH_EDITOR_PENDING_VALUE" \
        "$SSH_EDITOR_KEY_CONFIRMED" "$SSH_EDITOR_ADMIN_CONFIRMED" \
        "$SSH_EDITOR_FIREWALL_CONFIRMED" "$SSH_EDITOR_SSHD_BIN" "$SSH_EDITOR_ADMIN_USER" "$SSH_EDITOR_CONFIG_PATH"
}

ssh_config_editor_restore_backup() {
    local config="$1" backup="$2" sshd_bin="${3:-sshd}"
    config=$(realpath -e -- "$config") || return 1
    local expected_current="${4:-}" lock_held="${5:-no}" validation_config="${6:-}"
    local tmp current lock_fd own_lock=no

    [[ -f "$backup" && ! -L "$backup" && -f "$config" && ! -L "$config" ]] || return 1
    command -v "$sshd_bin" >/dev/null 2>&1 || [[ -x "$sshd_bin" ]] || return 1
    if [[ -z "$expected_current" ]]; then
        expected_current=$(_ssh_config_file_fingerprint "$config") || return 1
    fi

    if [[ "$lock_held" != yes ]]; then
        _ssh_config_editor_prepare_lockfile "$config" || return 1
        exec {lock_fd}>>"${config}.lock" || return 1
        if ! flock -n "$lock_fd"; then
            exec {lock_fd}>&-
            return 1
        fi
        own_lock=yes
    fi

    current=$(_ssh_config_file_fingerprint "$config") || current=""
    if [[ -z "$current" || "$current" != "$expected_current" ]]; then
        printf 'WARNING: refusing rollback because SSH configuration changed after the expected version. Current changes were preserved; backup: %s\n' "$backup" >&2
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 3
    fi

    if [[ -n "$validation_config" && "$validation_config" != "$config" ]]; then
        # A drop-in backup cannot be validated as a standalone sshd_config;
        # validate the complete root tree after restoring it.
        [[ -f "$validation_config" && ! -L "$validation_config" ]] || {
            if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
            return 1
        }
    elif ! ssh_config_validate_openssh_candidate "$backup" "$sshd_bin"; then
        # When restoring the root config itself, reject an invalid backup
        # before it can replace the last known-good applied file.
        printf 'CRITICAL: recovery backup failed sshd validation; current file was not replaced. Backup: %s\n' "$backup" >&2
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 1
    fi

        tmp=$(mktemp "${config}.rollback.XXXXXX") || {
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 1
    }
    if ! cp -a -- "$backup" "$tmp"; then
        rm -f -- "$tmp"
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 1
    fi

    # Recheck immediately before the atomic replacement. This prevents a stale
    # rollback from overwriting edits made while the recovery copy was prepared.
    current=$(_ssh_config_file_fingerprint "$config") || current=""
    if [[ -z "$current" || "$current" != "$expected_current" ]]; then
        rm -f -- "$tmp"
        printf 'WARNING: refusing rollback at commit point: configuration changed concurrently. Backup retained at %s\n' "$backup" >&2
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 3
    fi

    if ! mv -fT -- "$tmp" "$config"; then
        rm -f -- "$tmp"
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 1
    fi
    if [[ -n "$validation_config" ]]; then
        if ! ssh_config_validate_openssh_candidate "$validation_config" "$sshd_bin"; then
            printf 'CRITICAL: restored Include tree failed sshd validation: %s\n' "$validation_config" >&2
            if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
            return 2
        fi
    elif ! ssh_config_validate_openssh_candidate "$config" "$sshd_bin"; then
        printf 'CRITICAL: backup was copied into place but restored path failed validation: %s\n' "$config" >&2
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
        return 2
    fi
        if [[ "$own_lock" == yes ]]; then flock -u "$lock_fd"; exec {lock_fd}>&-; fi
    return 0
}

# Post-apply validation and service reload shared by both SSH editor modes.
# Return codes: 0=applied, 1=rolled back, 2=manual intervention required,
# 3=a newer external edit was detected and deliberately left untouched.
ssh_config_editor_finalize_apply() {
    local config="$1" backup="$2" sshd_bin="${3:-sshd}" expected_applied="${4:-}"
    local verify_directive="${5:-}" verify_value="${6:-}" validation_config="${7:-$config}"
    config=$(realpath -e -- "$config") || return 2
    validation_config=$(realpath -e -- "$validation_config") || return 2
    local service_name="" current="" restored_fingerprint="" lock_fd rollback_rc existing_lock_fd="${SSH_CONFIG_TRANSACTION_LOCK_FD:-}"
    local socket_mode="${SSH_EDITOR_APPLY_SOCKET_MODE:-inactive}"

    # Reuse the transaction's already-held lock when the interactive editor
    # requested a continuous commit->reload critical section. Direct helper
    # callers without a retained descriptor acquire it here.
    if [[ -n "$existing_lock_fd" ]]; then
        if [[ "${SSH_CONFIG_TRANSACTION_LOCK_CONFIG:-}" != "$config" ]]; then
            printf 'WARNING: retained transaction lock belongs to another config; releasing it. Backup: %s\n' "$backup" >&2
            flock -u "$existing_lock_fd" 2>/dev/null || true
            exec {existing_lock_fd}>&-
            SSH_CONFIG_TRANSACTION_LOCK_FD=""
            SSH_CONFIG_TRANSACTION_LOCK_CONFIG=""
            return 2
        fi
        if ! flock -n "$existing_lock_fd"; then
            printf 'WARNING: retained transaction lock is unavailable. Backup: %s\n' "$backup" >&2
            exec {existing_lock_fd}>&-
            SSH_CONFIG_TRANSACTION_LOCK_FD=""
            SSH_CONFIG_TRANSACTION_LOCK_CONFIG=""
            return 2
        fi
        lock_fd="$existing_lock_fd"
        SSH_CONFIG_TRANSACTION_LOCK_FD=""
        SSH_CONFIG_TRANSACTION_LOCK_CONFIG=""
    else
        _ssh_config_editor_prepare_lockfile "$config" || return 2
        exec {lock_fd}>>"${config}.lock" || return 2
        if ! flock -n "$lock_fd"; then
            exec {lock_fd}>&-
            printf 'WARNING: another SSH editor transaction is active; finalization aborted. Backup: %s\n' "$backup" >&2
            return 2
        fi
    fi

    [[ -n "$expected_applied" ]] || {
        printf 'CRITICAL: applied-version fingerprint is missing; refusing automatic finalization/rollback. Backup: %s\n' "$backup" >&2
        flock -u "$lock_fd"; exec {lock_fd}>&-
        return 2
    }

    current=$(_ssh_config_file_fingerprint "$config") || current=""
    if [[ -z "$current" || "$current" != "$expected_applied" ]]; then
        printf 'WARNING: SSH configuration changed after our atomic replacement. Newer edits were preserved; no automatic rollback was attempted. Recovery backup: %s\n' "$backup" >&2
        flock -u "$lock_fd"; exec {lock_fd}>&-
        return 3
    fi

    if systemctl show -p LoadState --value ssh.service 2>/dev/null | grep -qx loaded; then
        service_name=ssh
    elif systemctl show -p LoadState --value sshd.service 2>/dev/null | grep -qx loaded; then
        service_name=sshd
    fi

    if [[ -n "$service_name" && "$socket_mode" == active ]]; then
        if ssh_config_editor_socket_mode systemctl "$service_name"; then
            socket_mode="$SSH_EDITOR_SOCKET_MODE"
        else
            socket_mode="unknown"
        fi
    fi

    # A non-cooperating administrator may have edited the file while systemd
    # state was queried. Recheck before any further action.
    current=$(_ssh_config_file_fingerprint "$config") || current=""
    if [[ -z "$current" || "$current" != "$expected_applied" ]]; then
        printf 'WARNING: SSH configuration changed during post-apply checks. Newer edits were preserved; inspect service state manually. Backup: %s\n' "$backup" >&2
        flock -u "$lock_fd"; exec {lock_fd}>&-
        return 3
    fi

    # Verify both syntax and the exact effective directive after atomic replacement.
    # A successful rename/reload is not enough: never report success unless sshd -T
    # on the committed file returns the requested value.
    if ssh_config_validate_openssh_candidate "$validation_config" "$sshd_bin" && [[ -n "$service_name" ]]; then
        if [[ -n "$verify_directive" ]] &&
           { ! ssh_config_validate_openssh_setting "$validation_config" "$verify_directive" "$verify_value" "$sshd_bin" ||
             ! ssh_config_editor_safety_guard "$validation_config" "$verify_directive" "$verify_value" \
                 "${SSH_EDITOR_KEY_CONFIRMED:-no}" "${SSH_EDITOR_ADMIN_CONFIRMED:-no}" \
                 "${SSH_EDITOR_FIREWALL_CONFIRMED:-no}" "$sshd_bin" "${SSH_EDITOR_ADMIN_USER:-}" "$validation_config"; }; then
            printf 'ERROR: committed SSH configuration does not satisfy the requested effective setting or safety checks (%s=%s). Rolling back. Backup: %s\n' "$verify_directive" "$verify_value" "$backup" >&2
        else
            current=$(_ssh_config_file_fingerprint "$config") || current=""
            if [[ -z "$current" || "$current" != "$expected_applied" ]]; then
                printf 'WARNING: SSH configuration changed before reload. Newer edits were preserved; no rollback was attempted. Backup: %s\n' "$backup" >&2
                flock -u "$lock_fd"; exec {lock_fd}>&-
                return 3
            fi
            local reload_ok=no
            if [[ "${verify_directive,,}" == port && "$socket_mode" == active ]]; then
                if ssh_config_editor_socket_apply_port "$verify_value" "$service_name" systemctl "${SSH_EDITOR_SOCKET_PORT_GENERATOR:-}"; then
                    reload_ok=yes
                fi
            elif ssh_config_editor_reload_service "$service_name" "$socket_mode"; then
                reload_ok=yes
            fi
            if [[ "$reload_ok" == yes ]]; then
                current=$(_ssh_config_file_fingerprint "$config") || current=""
                if [[ "$current" == "$expected_applied" ]]; then
                    if [[ -n "$verify_directive" ]] &&
                       ! ssh_config_validate_openssh_setting "$validation_config" "$verify_directive" "$verify_value" "$sshd_bin"; then
                        printf 'ERROR: after SSH reload, sshd -T reports a different value than requested (%s=%s). Rolling back. Backup: %s\n' "$verify_directive" "$verify_value" "$backup" >&2
                    else
                        if [[ "${verify_directive,,}" == port ]] && ! ssh_config_port_listener_present "$verify_value"; then
                            printf 'ERROR: SSH service reloaded but no TCP listener appeared on port %s. Rolling back. Backup: %s\n' "$verify_value" "$backup" >&2
                        else
                            flock -u "$lock_fd"; exec {lock_fd}>&-
                            return 0
                        fi
                    fi
                else
                    printf 'WARNING: SSH configuration changed while reload was running. No rollback was attempted; inspect the active service and newer file contents. Backup: %s\n' "$backup" >&2
                    flock -u "$lock_fd"; exec {lock_fd}>&-
                    return 3
                fi
            fi
        fi
    elif [[ -z "$service_name" ]]; then
        printf 'ERROR: no reloadable SSH service was detected; restoring the previous configuration.\n' >&2
    else
        printf 'ERROR: committed SSH configuration failed validation; restoring the previous configuration. Backup: %s\n' "$backup" >&2
    fi

    # Roll back only if the file is still exactly the version committed by this
    # transaction. The restore helper checks the fingerprint twice.
    if ssh_config_editor_restore_backup "$config" "$backup" "$sshd_bin" "$expected_applied" yes "$validation_config"; then
        :
    else
        rollback_rc=$?
        if (( rollback_rc == 3 )); then
            printf 'WARNING: rollback skipped because a newer configuration was detected. Backup retained at %s\n' "$backup" >&2
            flock -u "$lock_fd"; exec {lock_fd}>&-
            return 3
        fi
        printf 'CRITICAL: automatic rollback failed. Inspect SSH configuration and restore manually from %s\n' "$backup" >&2
        flock -u "$lock_fd"; exec {lock_fd}>&-
        return 2
    fi

    restored_fingerprint=$(_ssh_config_file_fingerprint "$config") || restored_fingerprint=""
    if [[ -z "$restored_fingerprint" ]]; then
        printf 'CRITICAL: original file was restored but its fingerprint could not be verified. Backup: %s\n' "$backup" >&2
        flock -u "$lock_fd"; exec {lock_fd}>&-
        return 2
    fi

    if [[ -n "$service_name" ]]; then
        current=$(_ssh_config_file_fingerprint "$config") || current=""
        if [[ "$current" != "$restored_fingerprint" ]]; then
            printf 'WARNING: configuration changed after rollback and before reload. Newer edits were preserved; inspect service manually. Backup: %s\n' "$backup" >&2
            flock -u "$lock_fd"; exec {lock_fd}>&-
            return 3
        fi
        if [[ "${verify_directive,,}" == port && "$socket_mode" == active ]]; then
            local restored_port=""
            restored_port=$("$sshd_bin" -T -f "$validation_config" 2>/dev/null | awk '$1 == "port" { print $2; exit }') || restored_port=""
            if [[ ! "$restored_port" =~ ^[0-9]{1,5}$ ]] ||
               ! ssh_config_editor_socket_apply_port "$restored_port" "$service_name" systemctl "${SSH_EDITOR_SOCKET_PORT_GENERATOR:-}"; then
                printf 'CRITICAL: original configuration was restored, but the previous ssh.socket listener could not be re-established. Inspect ssh.socket; backup: %s\n' "$backup" >&2
                flock -u "$lock_fd"; exec {lock_fd}>&-
                return 2
            fi
        elif ! ssh_config_editor_reload_service "$service_name" "$socket_mode"; then
            printf 'CRITICAL: original configuration was restored, but SSH service reload also failed. Inspect service %s; backup: %s\n' "$service_name" "$backup" >&2
            flock -u "$lock_fd"; exec {lock_fd}>&-
            return 2
        fi
        current=$(_ssh_config_file_fingerprint "$config") || current=""
        if [[ "$current" != "$restored_fingerprint" ]]; then
            printf 'WARNING: configuration changed while reloading the restored version. Newer edits were preserved; inspect service manually. Backup: %s\n' "$backup" >&2
            flock -u "$lock_fd"; exec {lock_fd}>&-
            return 3
        fi
    fi

    printf 'ERROR: post-apply validation or reload failed. Original configuration restored%s; recovery copy retained at %s\n'         "$([[ -n "$service_name" ]] && printf ' and reloaded' || printf '')" "$backup" >&2
    flock -u "$lock_fd"; exec {lock_fd}>&-
    return 1
}


# Run the commit and post-apply sequence as one signal-aware critical section.
# INT/TERM are deferred until the new configuration is either reloaded or rolled back.
ssh_config_editor_apply_transaction() {
    local config="$1" key="$2" value="$3" validator="$4"
    local expected_before="${5:-}" stage_function="${6:-ssh_config_editor_stage}"
    local verify_directive="${7:-}" verify_value="${8:-}" validation_config="${9:-$config}"
    local tree_root="${10:-}" expected_tree_fingerprint="${11:-}"
    local backup="" rc=0

    SSH_EDITOR_DEFERRED_SIGNAL=""
    SSH_CONFIG_TRANSACTION_LOCK_FD=""
    SSH_CONFIG_TRANSACTION_LOCK_CONFIG=""
    SSH_CONFIG_LAST_BACKUP=""

    trap 'SSH_EDITOR_DEFERRED_SIGNAL=INT' INT
    trap 'SSH_EDITOR_DEFERRED_SIGNAL=TERM' TERM

    if ssh_config_editor_transaction "$config" "$key" "$value" "$validator" \
        "$expected_before" "$stage_function" yes "$tree_root" "$expected_tree_fingerprint"; then
        backup="$SSH_CONFIG_LAST_BACKUP"
        if ssh_config_editor_finalize_apply "$config" "$backup" "${SSH_EDITOR_SSHD_BIN:-sshd}" \
            "$SSH_CONFIG_LAST_APPLIED_FINGERPRINT" "$verify_directive" "$verify_value" "$validation_config"; then
            rc=0
        else
            rc=$?
        fi
    else
        rc=$?
    fi

    trap on_interrupt INT TERM
    SSH_EDITOR_APPLY_SOCKET_MODE=""
    if [[ -n "$SSH_EDITOR_DEFERRED_SIGNAL" ]]; then
        warning "A signal was deferred until SSH configuration finalization completed."
        on_interrupt
    fi
    return "$rc"
}

ssh_editor_match_user_interactive() {
    local config="$1" sshd_bin="${2:-/usr/sbin/sshd}"
    local base_dir user host addr directive value choice report candidate before answer backup
    local criteria_choice cidr
    [[ "$sshd_bin" == /* && -x "$sshd_bin" ]] || return 1
    SSH_EDITOR_SSHD_BIN="$sshd_bin"
    base_dir=$(dirname -- "$config") || return 1
    screen_title match_editor_title
    warning "$(ui match_editor_warning)"
    printf '\n%s\n' "$(ui match_condition_prompt)"
    menu_item 1 match_condition_user
    menu_item 2 match_condition_address
    menu_item 3 match_condition_both
    menu_item 0 editor_option_cancel
    read -r -p "$(ssh_editor_prompt_prefix "$(ui select_option)")" criteria_choice || return 1
    case "$criteria_choice" in
        1)
            read -r -p "$(ssh_editor_prompt_prefix "$(ui match_exact_user_prompt)")" user || return 1
            criteria="User $user"
            ;;
        2)
            read -r -p "$(ssh_editor_prompt_prefix "$(ui match_address_prompt)")" cidr || return 1
            criteria="Address $cidr"
            ;;
        3)
            read -r -p "$(ssh_editor_prompt_prefix "$(ui match_exact_user_prompt)")" user || return 1
            read -r -p "$(ssh_editor_prompt_prefix "$(ui match_address_prompt)")" cidr || return 1
            criteria="User $user Address $cidr"
            ;;
        0) return 0 ;;
        *) warning "$(ui invalid_choice)"; return 1 ;;
    esac
    if ! ssh_config_match_condition_supported "$config" "$criteria"; then
        error "$(ui match_condition_invalid)"
        return 1
    fi
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_effective_user_prompt)")" user || return 1
    [[ "$user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*[$]?$ ]] || { warning "$(ui editor_username_invalid)"; return 1; }
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_hostname_prompt)")" host || return 1
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_client_address_prompt)")" addr || return 1
    if [[ "$criteria" == Address\ * || "$criteria" == User\ *Address\ * ]]; then
        cidr="${criteria##*Address }"
        ssh_config_ipv4_in_cidr "$addr" "$cidr" || {
            error "$(ui match_address_outside) $cidr"
            return 1
        }
    fi
    report=$(ssh_config_match_context_report "$config" "$base_dir" "$sshd_bin" "$user" "$host" "$addr") || {
        error "$(ui match_eval_failed)"
        return 1
    }
    printf '\n%s\n' "$(ui match_context_report)"
    printf '%s\n\n' "$report"
    menu_item 1 match_option_tries
    menu_item 2 match_option_grace
    menu_item 3 match_option_password
    menu_item 0 editor_option_cancel
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_choice_prompt)")" choice || return 1
    case "$choice" in
        1)
            directive=MaxAuthTries
            read -r -p "$(ssh_editor_prompt_prefix "$(ui editor_value_tries)")" value || return 1
            [[ "$value" == 3 || "$value" == 4 || "$value" == 5 ]] || { warning "$(ui editor_value_invalid)"; return 1; }
            ;;
        2)
            directive=LoginGraceTime
            read -r -p "$(ssh_editor_prompt_prefix "$(ui editor_value_grace)")" value || return 1
            [[ "$value" == 30 || "$value" == 60 ]] || { warning "$(ui editor_value_invalid)"; return 1; }
            ;;
        3)
            directive=PasswordAuthentication
            read -r -p "$(ssh_editor_prompt_prefix "$(ui editor_value_yesno)")" value || return 1
            [[ "$value" == yes || "$value" == no ]] || { warning "$(ui editor_value_invalid)"; return 1; }
            ;;
        0) return 0 ;;
        *) warning "$(ui invalid_choice)"; return 1 ;;
    esac
    SSH_MATCH_EDIT_USER="$user"
    SSH_MATCH_EDIT_HOST="$host"
    SSH_MATCH_EDIT_ADDR="$addr"
    SSH_MATCH_EDIT_CRITERIA="$criteria"
    SSH_MATCH_EDIT_SOURCE_CONFIG="$config"
    SSH_MATCH_EDIT_DIRECTIVE="$directive"
    SSH_MATCH_EDIT_VALUE="$value"
    SSH_MATCH_EDIT_KEY_CONFIRMED=no
    SSH_EDITOR_SSHD_BIN="$sshd_bin"
    if [[ "${directive,,}:${value,,}" == passwordauthentication:no ]]; then
        read -r -p "$(ui editor_key_confirm_short) " answer || return 1
        [[ "$answer" == YES ]] || { warning "$(ui editor_not_confirmed)"; return 1; }
        SSH_MATCH_EDIT_KEY_CONFIRMED=yes
    fi
    before=$(_ssh_config_file_fingerprint "$config") || { error "$(ui editor_fingerprint_failed)"; return 1; }
    candidate=$(ssh_config_match_condition_stage "$config" "$criteria" "$directive" "$value") || {
        error "$(ui editor_candidate_stage_failed)"
        return 1
    }
    if ! ssh_config_match_user_pending_validator "$candidate"; then
        rm -f -- "$candidate"
        error "$(ui editor_validation_failed)"
        return 1
    fi
    printf '\n%s\n' "$(ui proposed_change)"
    if diff -u -- "$config" "$candidate"; then :; else
        local diff_status=$?
        if (( diff_status > 1 )); then rm -f -- "$candidate"; error "$(ui editor_diff_failed)"; return 1; fi
    fi
    rm -f -- "$candidate"
    read -r -p "$(ui editor_apply_confirm_short) " answer || return 1
    [[ "$answer" == APPLY ]] || { info "$(ui editor_cancelled)"; return 0; }
    if [[ "$(_ssh_config_file_fingerprint "$config")" != "$before" ]]; then
        error "$(ui editor_config_changed)"
        return 1
    fi
    if ! ssh_config_editor_apply_transaction "$config" "$directive" "$value" \
        ssh_config_match_user_pending_validator "$before" ssh_config_match_user_stage_for_transaction; then
        error "$(ui editor_transaction_failed)"
        return 1
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    success "$(ui match_apply_success)"
    info "$(ui editor_backup_label): $backup"
    log_action "SSH Match condition changed: criteria=$criteria user=$user $directive=$value; backup=$backup"
    SSH_MATCH_EDIT_USER=""
    SSH_MATCH_EDIT_HOST=""
    SSH_MATCH_EDIT_ADDR=""
    SSH_MATCH_EDIT_CRITERIA=""
    SSH_MATCH_EDIT_SOURCE_CONFIG=""
    SSH_MATCH_EDIT_DIRECTIVE=""
    SSH_MATCH_EDIT_VALUE=""
    SSH_MATCH_EDIT_KEY_CONFIRMED=""
}
ssh_editor_match_inspect() {
    local config="$1" sshd_bin="${2:-/usr/sbin/sshd}" base_dir user host addr
    [[ "$sshd_bin" == /* && -x "$sshd_bin" ]] || return 1
    base_dir=$(dirname -- "$config") || return 1
    screen_title match_inspect_title
    info "$(ui match_inspect_hint)"
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_connection_user)")" user || return 1
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_client_hostname)")" host || return 1
    read -r -p "$(ssh_editor_prompt_prefix "$(ui match_client_ip)")" addr || return 1
    if ! ssh_config_match_context_report "$config" "$base_dir" "$sshd_bin" "$user" "$host" "$addr"; then
        error "$(ui match_eval_failed)"
        return 1
    fi
}
# Calculate padding by Unicode character count. Bash printf field widths count
# UTF-8 bytes on some builds, which makes Russian labels drift across columns.
ssh_editor_label_padding() {
    local LC_CTYPE=C.UTF-8
    local label="$1" width="${2:-38}" display_length
    display_length=${#label}
    if (( display_length < width )); then
        printf '%*s' "$((width - display_length))" ''
    else
        printf ' '
    fi
}

ssh_editor_print_setting() {
    local label="$1" value="$2" padding
    padding=$(ssh_editor_label_padding "$label" 38) || return 1
    printf '  %s%s : %s\n' "$label" "$padding" "$value"
}

# Shared prompt prefix keeps typed values in the same display column.
ssh_editor_prompt_prefix() {
    local label="$1" padding
    padding=$(ssh_editor_label_padding "$label" 38) || return 1
    printf '  %s%s : ' "$label" "$padding"
}

ssh_editor_interactive() {
    SSH_EDITOR_APPLY_SOCKET_MODE=""
    show_header
    screen_title ssh_editor_title
    local config="/etc/ssh/sshd_config" dropins="/etc/ssh/sshd_config.d"
    local sshd_bin="" effective directive value current choice candidate before answer target_config
    local key_ok=no admin_ok=no firewall_ok=no admin_user=""
    local backup label

    if (( EUID != 0 )); then error "$(ui root_required)"; pause_menu; return; fi
    if ! command -v sshd >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "$(ui sshd_systemctl_required)"; pause_menu; return
    fi
    sshd_bin=$(command -v sshd) || { error "$(ui sshd_resolve_failed)"; pause_menu; return; }
    [[ "$sshd_bin" == /* && -x "$sshd_bin" ]] || { error "$(ui sshd_path_unsafe)"; pause_menu; return; }
    SSH_EDITOR_SSHD_BIN="$sshd_bin"

    screen_title ssh_preflight_title
    if ! ssh_config_editor_preflight "$config" "$dropins" "$sshd_bin"; then
        error "$(ui "${SSH_EDITOR_PREFLIGHT_REASON:-preflight_generic}")"
        if [[ -n "${SSH_EDITOR_SOCKET_DIAGNOSTIC:-}" ]]; then
            info "systemd: $SSH_EDITOR_SOCKET_DIAGNOSTIC"
        fi
        info "$(ui editor_preflight_blocked)"
        info "$(ui editor_no_changes)"
        pause_menu; return
    fi
    success "$(ui preflight_ready)"
    if [[ "$SSH_EDITOR_RUNTIME_DIR_CREATED" == yes ]]; then
        info "$(ui preflight_runtime_dir_created)"
    fi
    SSH_EDITOR_APPLY_SOCKET_MODE="$SSH_EDITOR_SOCKET_MODE"
    if [[ "$SSH_EDITOR_SOCKET_MODE" == active ]]; then
        info "$(ui preflight_socket_mode)"
        if [[ "$SSH_EDITOR_SOCKET_PORT_SUPPORTED" == yes ]]; then
            info "$(ui preflight_socket_port_supported)"
        else
            warning "$(ui preflight_socket_port_unsupported)"
        fi
        if [[ "$SSH_EDITOR_SOCKET_SERVICE_STATE" == active ]]; then
            info "$(ui preflight_socket_service_active)"
        else
            info "$(ui preflight_socket_service_inactive)"
        fi
    fi

    if ! ssh_config_editor_supported "$config" "$dropins"; then
        local tree_tmp=""
        tree_tmp=$(mktemp) || { error "$(ui editor_no_candidate)"; pause_menu; return; }
        if ssh_config_tree_analyze "$config" "$(dirname -- "$config")" > "$tree_tmp" 2>/dev/null &&
           grep -q '^MATCH[[:space:]]' "$tree_tmp"; then
            warning "$(ui match_layout_detected)"
            ssh_editor_match_user_interactive "$config" "$sshd_bin" || ssh_editor_match_inspect "$config" "$sshd_bin" || true
        else
            warning "$(ui unsupported_layout)"
            info "$(ui editor_no_changes)"
        fi
        rm -f -- "$tree_tmp"
        pause_menu; return
    fi

    effective=$("$sshd_bin" -T -f "$config" 2>/dev/null) || { error "$(ui ssh_effective_failed)"; pause_menu; return; }
    printf '\n%s\n\n' "$(ui current_effective)"
    ssh_editor_print_setting "$(ui effective_root)" "$(effective_display_value "$(ssh_effective_value "$effective" permitrootlogin)" root)"
    ssh_editor_print_setting "$(ui effective_password)" "$(effective_display_value "$(ssh_effective_value "$effective" passwordauthentication)" password)"
    ssh_editor_print_setting "$(ui effective_pubkey)" "$(effective_display_value "$(ssh_effective_value "$effective" pubkeyauthentication)" pubkey)"
    ssh_editor_print_setting "$(ui effective_tries)" "$(ssh_effective_value "$effective" maxauthtries)"
    ssh_editor_print_setting "$(ui effective_grace)" "$(ssh_effective_value "$effective" logingracetime) $(ui effective_seconds)"
    ssh_editor_print_setting "$(ui effective_empty_password)" "$(ssh_effective_value "$effective" permitemptypasswords)"
    ssh_editor_print_setting "$(ui effective_tcp)" "$(ssh_effective_value "$effective" allowtcpforwarding)"
    ssh_editor_print_setting "$(ui effective_x11)" "$(ssh_effective_value "$effective" x11forwarding)"
    ssh_editor_print_setting "$(ui effective_alive_interval)" "$(ssh_effective_value "$effective" clientaliveinterval) $(ui effective_seconds)"
    ssh_editor_print_setting "$(ui effective_alive_count)" "$(ssh_effective_value "$effective" clientalivecountmax)"
    ssh_editor_print_setting "$(ui effective_port)" "$(ssh_effective_value "$effective" port)"

    printf '\n%s\n' "$(ui editor_group_auth)"
    separator
    menu_item 1 editor_option_root
    menu_item 2 editor_option_password
    menu_item 3 editor_option_pubkey
    menu_item 4 editor_option_empty_password
    printf '\n%s\n' "$(ui editor_group_session)"
    separator
    menu_item 5 editor_option_tries
    menu_item 6 editor_option_grace
    menu_item 7 editor_option_alive_interval
    menu_item 8 editor_option_alive_count
    printf '\n%s\n' "$(ui editor_group_network)"
    separator
    menu_item 9 editor_option_tcp_forward
    menu_item 10 editor_option_x11
    if [[ "$SSH_EDITOR_SOCKET_MODE" != active || "$SSH_EDITOR_SOCKET_PORT_SUPPORTED" == yes ]]; then
        menu_item 11 editor_option_port
    else
        warning "$(ui preflight_socket_port_unsupported)"
    fi
    printf '\n'
    menu_item 0 editor_option_cancel
    read -r -p "$(ui editor_prompt_choice): " choice || { pause_menu; return; }
    case "$choice" in
        1)
            directive=PermitRootLogin
            read -r -p "$(ui editor_value_root): " value || return
            ;;
        2)
            directive=PasswordAuthentication
            read -r -p "$(ui editor_value_yesno): " value || return
            ;;
        3)
            directive=PubkeyAuthentication
            read -r -p "$(ui editor_value_yesno): " value || return
            ;;
        4) directive=PermitEmptyPasswords; value=no ;;
        5)
            directive=MaxAuthTries
            read -r -p "$(ui editor_value_tries): " value || return
            ;;
        6)
            directive=LoginGraceTime
            read -r -p "$(ui editor_value_grace): " value || return
            ;;
        7)
            directive=ClientAliveInterval
            read -r -p "$(ui editor_value_integer): " value || return
            ;;
        8)
            directive=ClientAliveCountMax
            read -r -p "$(ui editor_value_integer): " value || return
            ;;
        9)
            directive=AllowTcpForwarding
            read -r -p "$(ui editor_value_tcp_forward): " value || return
            ;;
        10)
            directive=X11Forwarding
            read -r -p "$(ui editor_value_yesno): " value || return
            ;;
        11)
            if [[ "$SSH_EDITOR_SOCKET_MODE" == active && "$SSH_EDITOR_SOCKET_PORT_SUPPORTED" != yes ]]; then
                warning "$(ui preflight_socket_port_unsupported)"
                pause_menu
                return
            fi
            directive=Port
            read -r -p "$(ui editor_value_port): " value || return
            ssh_config_editor_validate_value "$directive" "$value" || { warning "$(ui editor_value_invalid)"; pause_menu; return; }
            if [[ "$value" == "$(ssh_effective_value "$effective" port)" ]]; then
                info "$(ui editor_no_changes)"
                pause_menu
                return
            fi
            warning "$(ui editor_port_firewall_hint)"
            read -r -p "$(ui editor_port_firewall_confirm) " answer || return
            [[ "$answer" == YES ]] || { warning "$(ui editor_not_confirmed)"; pause_menu; return; }
            firewall_ok=yes
            ;;
        0) return ;;
        *) warning "$(ui editor_invalid_choice)"; pause_menu; return ;;
    esac
    value=$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]')
    ssh_config_editor_validate_value "$directive" "$value" || { warning "$(ui editor_value_invalid)"; pause_menu; return; }

    case "${directive,,}:${value,,}" in
        passwordauthentication:no)
            read -r -p "$(ui editor_key_confirm_short) " answer || return
            [[ "$answer" == YES ]] || { warning "$(ui editor_not_confirmed)"; pause_menu; return; }
            key_ok=yes
            ;;
        permitrootlogin:yes|permitrootlogin:no|permitrootlogin:prohibit-password)
            read -r -p "$(ui editor_admin_name) " admin_user || return
            [[ -n "$admin_user" ]] || { warning "$(ui editor_no_admin)"; pause_menu; return; }
            read -r -p "$(ui editor_admin_confirm_short) " answer || return
            [[ "$answer" == YES ]] || { warning "$(ui editor_not_confirmed)"; pause_menu; return; }
            admin_ok=yes
            ;;
        pubkeyauthentication:no)
            read -r -p "$(ui editor_alternate_auth_confirm) " answer || return
            [[ "$answer" == YES ]] || { warning "$(ui editor_not_confirmed)"; pause_menu; return; }
            key_ok=yes
            ;;
    esac

    ssh_config_editor_directive_supported "$directive" || { warning "$(ui editor_unsupported)"; pause_menu; return; }
    SSH_EDITOR_CONFIG_PATH="$config"
    if ! ssh_config_editor_resolve_directive_source "$config" "$directive"; then
        error "$(ui editor_source_ambiguous)"
        pause_menu
        return
    fi
    target_config="$SSH_EDITOR_RESOLVED_SOURCE"
    before=$(_ssh_config_file_fingerprint "$target_config") || { error "$(ui editor_fingerprint_failed)"; pause_menu; return; }
    SSH_EDITOR_TREE_FINGERPRINT=$(_ssh_config_tree_fingerprint "$config") || { error "$(ui editor_tree_fingerprint_failed)"; pause_menu; return; }
    candidate=$(ssh_config_editor_stage_in_place "$target_config" "$directive" "$value") || { error "$(ui editor_candidate_stage_failed)"; pause_menu; return; }
    SSH_EDITOR_PENDING_DIRECTIVE="$directive"
    SSH_EDITOR_PENDING_VALUE="$value"
    SSH_EDITOR_KEY_CONFIRMED="$key_ok"
    SSH_EDITOR_ADMIN_CONFIRMED="$admin_ok"
    SSH_EDITOR_FIREWALL_CONFIRMED="$firewall_ok"
    SSH_EDITOR_SSHD_BIN="$sshd_bin"
    SSH_EDITOR_ADMIN_USER="$admin_user"
    SSH_EDITOR_SKIP_UFW_CHECK=no
    if [[ "$directive" == Port ]]; then SSH_EDITOR_SKIP_UFW_CHECK=yes; fi
    if ! ssh_config_editor_pending_validator "$candidate"; then
        SSH_EDITOR_SKIP_UFW_CHECK=no
        rm -f -- "$candidate"
        error "$(ui editor_validation_failed)"; pause_menu; return
    fi
    SSH_EDITOR_SKIP_UFW_CHECK=no
    current=$(ssh_effective_value "$effective" "${directive,,}")
    printf '\n%s\n' "$(ui proposed_change)"
    ssh_editor_print_setting "$(ui editor_preview_file)" "$target_config"
    ssh_editor_print_setting "$(ui editor_preview_parameter)" "$directive"
    ssh_editor_print_setting "$(ui editor_preview_current)" "$current"
    ssh_editor_print_setting "$(ui editor_preview_new)" "$value"
    printf '\n'
    info "$(ui editor_in_place_note)"
    rm -f -- "$candidate"
    read -r -p "$(ui editor_apply_confirm_short) " answer || return
    if [[ "$answer" != APPLY ]]; then info "$(ui editor_cancelled)"; pause_menu; return; fi
    if [[ "$(_ssh_config_file_fingerprint "$target_config")" != "$before" ]]; then
        error "$(ui editor_config_changed)"; pause_menu; return
    fi
    if [[ "$directive" == Port ]]; then
        if ! command -v ufw >/dev/null 2>&1; then
            error "$(ui editor_ufw_missing)"
            pause_menu
            return
        fi
        if ! ssh_config_editor_ufw_ensure_port "$value"; then
            if [[ "$SSH_EDITOR_UFW_RULE_ADDED" == yes ]]; then
                warning "$(ui editor_ufw_rule_retained)"
            fi
            error "$(ui editor_ufw_add_failed)"
            pause_menu
            return
        fi
        if [[ "$SSH_EDITOR_UFW_RULE_ADDED" == yes ]]; then
            info "$(ui editor_ufw_rule_added)"
        else
            info "$(ui editor_ufw_rule_exists)"
        fi
    fi
    if ! ssh_config_editor_apply_transaction "$target_config" "$directive" "$value" \
        ssh_config_editor_pending_validator "$before" ssh_config_editor_stage_in_place "$directive" "$value" "$config" "$config" "$SSH_EDITOR_TREE_FINGERPRINT"; then
        if [[ "$directive" == Port && "$SSH_EDITOR_UFW_RULE_ADDED" == yes ]]; then
            warning "$(ui editor_ufw_rule_retained)"
        fi
        error "$(ui editor_transaction_failed)"
        pause_menu; return
    fi
    backup="$SSH_CONFIG_LAST_BACKUP"
    success "$(ui editor_apply_success)"
    info "$(ui editor_backup_label): $backup"
    if [[ "$directive" == Port ]]; then
        warning "$(ui editor_port_success_hint)"
    fi
    log_action "SSH directive changed: $directive=$value; source_kind=$SSH_EDITOR_SOURCE_KIND; source=$target_config; root=$config; backup=$backup"
    pause_menu
}
ssh_editor_safe_mode() {
    show_header
    printf '%b' "${CYAN}SSH EDITOR PREFLIGHT (READ-ONLY)${NC}\n\n"
    local config="/etc/ssh/sshd_config"
    if [[ ! -f "$config" ]]; then error "Missing $config"; pause_menu; return; fi
    if ! sshd -t 2>/dev/null; then
        error "Current SSH configuration is invalid; fix it before editing."
        pause_menu; return
    fi
    if ! ssh_config_editor_supported "$config" "/etc/ssh/sshd_config.d"; then
        warning "Include/Match/drop-in configuration detected. Editor refuses this layout."
    elif systemctl is-active --quiet ssh.socket 2>/dev/null; then
        warning "Socket activation is active. Editor refuses to proceed."
    else
        success "Config appears eligible for a limited editor (still not enabled for writes)."
    fi
    info "No changes made."
    pause_menu
}

ssh_hardening_profile_preview() {
    show_header
    printf '%b' "${CYAN}SSH HARDENING PROFILE — PREVIEW ONLY${NC}\n\n"
    local config="/etc/ssh/sshd_config" effective root_value pass_value pub_value tries grace choice
    if [[ ! -f "$config" ]] || ! command -v sshd >/dev/null 2>&1; then
        error "sshd_config or sshd is missing."
        pause_menu; return
    fi
    if ! sshd -t 2>/dev/null; then
        error "Current config is invalid. No changes will be made."
        pause_menu; return
    fi
    if grep -Eq '^[[:space:]]*(Include|Match)[[:space:]]+' "$config" || { [[ -d /etc/ssh/sshd_config.d ]] && compgen -G '/etc/ssh/sshd_config.d/*.conf' >/dev/null; }; then
        warning "Complex Include/Match/drop-in config detected. Preview only; editor will not write."
    fi
    effective=$(sshd -T 2>/dev/null) || { error "Unable to obtain effective SSH config."; pause_menu; return; }
    root_value=$(awk '$1=="permitrootlogin"{print $2}' <<< "$effective" | tail -n1)
    pass_value=$(awk '$1=="passwordauthentication"{print $2}' <<< "$effective" | tail -n1)
    pub_value=$(awk '$1=="pubkeyauthentication"{print $2}' <<< "$effective" | tail -n1)
    tries=$(awk '$1=="maxauthtries"{print $2}' <<< "$effective" | tail -n1)
    grace=$(awk '$1=="logingracetime"{print $2}' <<< "$effective" | tail -n1)
    printf "Current effective settings:\n PermitRootLogin: %s\n PasswordAuthentication: %s\n PubkeyAuthentication: %s\n MaxAuthTries: %s\n LoginGraceTime: %s\n\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    printf "Choose a preview profile (nothing will be written):\n"
    printf "1. Recommended: RootLogin no, PasswordAuthentication no, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\n"
    printf "2. Conservative: RootLogin prohibit-password, PasswordAuthentication yes, PubkeyAuthentication yes, MaxAuthTries 3, LoginGraceTime 30\n"
    printf "0. Cancel\n"
    read -r -p "Choice: " choice || { pause_menu; return; }
    case "$choice" in
        1) root_value=no; pass_value=no; pub_value=yes; tries=3; grace=30 ;;
        2) root_value=prohibit-password; pass_value=yes; pub_value=yes; tries=3; grace=30 ;;
        0) return ;;
        *) warning "Invalid choice."; pause_menu; return ;;
    esac
    printf "\nProposed values (preview):\n PermitRootLogin %s\n PasswordAuthentication %s\n PubkeyAuthentication %s\n MaxAuthTries %s\n LoginGraceTime %s\n\n" "$root_value" "$pass_value" "$pub_value" "$tries" "$grace"
    warning "Preview only: no file edits, service reload, or firewall changes were made."
    log_action "SSH hardening profile preview selected: $choice (no modifications)"
    pause_menu
}


ssh_user_name_valid() {
    local username="${1:-}"
    [[ "$username" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]
}

ssh_user_lookup_account() {
    local username="$1" record found_user home home_real home_owner
    ssh_user_name_valid "$username" || return 1
    record=$(getent passwd "$username" 2>/dev/null) || return 1
    [[ -n "$record" ]] || return 1
    IFS=: read -r found_user _ SSH_USER_UID SSH_USER_GID _ home _ <<< "$record"
    [[ "$found_user" == "$username" ]] || return 1
    [[ "$SSH_USER_UID" =~ ^[0-9]+$ && "$SSH_USER_GID" =~ ^[0-9]+$ ]] || return 1
    [[ "$home" == /* && "$home" != "/" && -d "$home" && ! -L "$home" ]] || return 2
    home_real=$(realpath -e -- "$home" 2>/dev/null) || return 2
    home_owner=$(stat -c '%u' -- "$home_real" 2>/dev/null) || return 2
    [[ "$home_owner" == "$SSH_USER_UID" ]] || return 2
    SSH_USER_HOME="$home_real"
    return 0
}

# Resolve only a standard authorized_keys file inside the account's own ~/.ssh.
# Custom locations are refused rather than silently writing to an ineffective file.
ssh_user_resolve_authorized_keys() {
    local username="$1" mode="$2" effective="" configured="" candidate="" expanded=""
    local ssh_dir="" ssh_dir_real="" auth_file="" uid="" gid=""
    local dir_owner="" dir_mode="" file_owner="" file_mode=""
    local -a candidates=()

    ssh_user_lookup_account "$username" || return $?
    uid="$SSH_USER_UID"
    gid="$SSH_USER_GID"
    ssh_dir="$SSH_USER_HOME/.ssh"

    # Check the directory before resolving any authorized_keys path. realpath
    # would otherwise follow a symlink and hide the unsafe original path.
    if [[ -L "$ssh_dir" ]]; then return 5; fi
    if [[ -e "$ssh_dir" ]]; then
        [[ -d "$ssh_dir" && ! -L "$ssh_dir" ]] || return 5
        ssh_dir_real=$(realpath -e -- "$ssh_dir" 2>/dev/null) || return 5
        [[ "$ssh_dir_real" == "$ssh_dir" ]] || return 5
        dir_owner=$(stat -c '%u' -- "$ssh_dir" 2>/dev/null) || return 5
        [[ "$dir_owner" == "$uid" || "$dir_owner" == 0 ]] || return 5
    elif [[ "$mode" != create ]]; then
        return 6
    fi

    command -v sshd >/dev/null 2>&1 || return 3
    effective=$(sshd -T -C "user=$username,host=localhost,addr=127.0.0.1" 2>/dev/null) || return 3
    configured=$(awk 'tolower($1) == "authorizedkeysfile" {$1=""; sub(/^[[:space:]]+/, ""); print; exit}' <<< "$effective")
    [[ -n "$configured" ]] || return 3
    read -r -a candidates <<< "$configured"

    # Only standard per-user paths are supported. Do not canonicalize a
    # candidate before checking it: that could follow an authorized_keys symlink.
    for candidate in "${candidates[@]}"; do
        [[ "$candidate" == none ]] && continue
        expanded="$candidate"
        expanded="${expanded//%h/$SSH_USER_HOME}"
        expanded="${expanded//%u/$username}"
        expanded="${expanded//%U/$uid}"
        [[ "$expanded" == /* ]] || expanded="$SSH_USER_HOME/$expanded"
        if [[ "$expanded" == "$ssh_dir/authorized_keys" || "$expanded" == "$ssh_dir/authorized_keys2" ]]; then
            # In read-only mode, use the next configured standard file if this
            # one is absent. Existing symlinks are selected and rejected below.
            if [[ "$mode" == read && ! -e "$expanded" && ! -L "$expanded" ]]; then
                continue
            fi
            auth_file="$expanded"
            break
        fi
    done
    if [[ -z "$auth_file" ]]; then
        [[ "$mode" == read ]] && return 6
        return 4
    fi

    if [[ ! -e "$ssh_dir" ]]; then
        [[ "$mode" == create ]] || return 6
        install -d -m 0700 -o "$uid" -g "$gid" -- "$ssh_dir" || return 5
    fi
    [[ -d "$ssh_dir" && ! -L "$ssh_dir" ]] || return 5

    if [[ "$mode" == create ]]; then
        chown "$uid:$gid" -- "$ssh_dir" || return 5
        chmod 0700 -- "$ssh_dir" || return 5
    else
        dir_owner=$(stat -c '%u' -- "$ssh_dir" 2>/dev/null) || return 5
        dir_mode=$(stat -c '%a' -- "$ssh_dir" 2>/dev/null) || return 5
        [[ "$dir_owner" == "$uid" || "$dir_owner" == 0 ]] || return 5
        [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 5
        (( (8#$dir_mode & 0022) == 0 )) || return 5
    fi

    if [[ -L "$auth_file" ]]; then return 5; fi
    if [[ -e "$auth_file" && ! -f "$auth_file" ]]; then return 5; fi
    if [[ -e "$auth_file" ]]; then
        file_owner=$(stat -c '%u' -- "$auth_file" 2>/dev/null) || return 5
        [[ "$file_owner" == "$uid" || "$file_owner" == 0 ]] || return 5
        if [[ "$mode" == read ]]; then
            file_mode=$(stat -c '%a' -- "$auth_file" 2>/dev/null) || return 5
            [[ "$file_mode" =~ ^[0-7]{3,4}$ ]] || return 5
            (( (8#$file_mode & 0022) == 0 )) || return 5
        fi
    elif [[ "$mode" == read ]]; then
        return 6
    fi

    SSH_USER_SSH_DIR="$ssh_dir"
    SSH_USER_AUTHORIZED_KEYS="$auth_file"
    return 0
}

ssh_user_public_key_fingerprint() {
    local key_line="$1" temp_file="" output="" fingerprint=""
    [[ -n "$key_line" && ${#key_line} -le 16384 ]] || return 1
    [[ "$key_line" != *$'\n'* && "$key_line" != *$'\r'* ]] || return 1
    command -v ssh-keygen >/dev/null 2>&1 || return 1
    temp_file=$(mktemp "${TMPDIR:-/tmp}/ssh-user-key.XXXXXX") || return 1
    chmod 0600 -- "$temp_file" || { rm -f -- "$temp_file"; return 1; }
    printf '%s\n' "$key_line" > "$temp_file" || { rm -f -- "$temp_file"; return 1; }
    if output=$(ssh-keygen -lf "$temp_file" 2>/dev/null); then
        fingerprint=$(awk 'NR == 1 {print $2}' <<< "$output")
    fi
    rm -f -- "$temp_file"
    [[ "$fingerprint" == SHA256:* || "$fingerprint" == MD5:* ]] || return 1
    SSH_USER_KEY_FINGERPRINT="$fingerprint"
    printf '%s\n' "$fingerprint"
}

ssh_user_file_has_fingerprint() {
    local file="$1" wanted="$2" line="" fingerprint=""
    [[ -f "$file" && ! -L "$file" ]] || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        fingerprint=$(ssh_user_public_key_fingerprint "$line" 2>/dev/null) || continue
        [[ "$fingerprint" == "$wanted" ]] && return 0
    done < "$file"
    return 1
}

ssh_user_backup_authorized_keys() {
    local username="$1" source_file="$2" backup_dir="" backup_file="" backup_gid=""
    ssh_config_prepare_backup_dir "$SSH_BACKUP_DIR" || return 1
    backup_dir="$SSH_BACKUP_DIR/authorized-keys"
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then
        install -d -m 0700 -- "$backup_dir" || return 1
    fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    [[ "$(stat -c '%u' -- "$backup_dir" 2>/dev/null)" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "${username}-authorized_keys-" ".bak") || return 1
    if ! cp -- "$source_file" "$backup_file"; then
        rm -f -- "$backup_file"
        return 1
    fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    SSH_USER_BACKUP_PATH="$backup_file"
    log_action "authorized_keys backup created for $username: $backup_file"
    return 0
}

ssh_user_add_public_key() {
    local username="$1" key_line="$2" fingerprint="" auth_file="" ssh_dir=""
    local existing_line="" existing_fp="" temp_file="" last_byte=""
    SSH_USER_BACKUP_PATH=""

    ssh_user_public_key_fingerprint "$key_line" >/dev/null 2>&1 || return 3
    fingerprint="$SSH_USER_KEY_FINGERPRINT"
    ssh_user_resolve_authorized_keys "$username" create || return 4
    auth_file="$SSH_USER_AUTHORIZED_KEYS"
    ssh_dir="$SSH_USER_SSH_DIR"

    if [[ -f "$auth_file" ]]; then
        while IFS= read -r existing_line || [[ -n "$existing_line" ]]; do
            [[ -n "$existing_line" && "$existing_line" != \#* ]] || continue
            existing_fp=$(ssh_user_public_key_fingerprint "$existing_line" 2>/dev/null) || continue
            [[ "$existing_fp" == "$fingerprint" ]] && return 2
        done < "$auth_file"
        ssh_user_backup_authorized_keys "$username" "$auth_file" || return 4
    fi

    temp_file=$(mktemp "$ssh_dir/.authorized_keys.tmp.XXXXXX") || return 4
    if [[ -f "$auth_file" ]]; then
        if ! cat -- "$auth_file" > "$temp_file"; then
            rm -f -- "$temp_file"
            return 4
        fi
        if [[ -s "$temp_file" ]]; then
            last_byte=$(tail -c 1 -- "$temp_file" | od -An -t x1 | tr -d '[:space:]')
            [[ "$last_byte" == 0a ]] || printf '\n' >> "$temp_file"
        fi
    fi

    if ! printf '%s\n' "$key_line" >> "$temp_file"; then
        rm -f -- "$temp_file"
        return 4
    fi
    if ! chmod 0600 -- "$temp_file" || ! chown "$SSH_USER_UID:$SSH_USER_GID" -- "$temp_file"; then
        rm -f -- "$temp_file"
        return 4
    fi
    if ! ssh_user_file_has_fingerprint "$temp_file" "$fingerprint"; then
        rm -f -- "$temp_file"
        return 4
    fi
    if ! mv -f -- "$temp_file" "$auth_file"; then
        rm -f -- "$temp_file"
        return 4
    fi
    [[ "$(stat -c '%u' -- "$auth_file" 2>/dev/null)" == "$SSH_USER_UID" ]] || return 4
    [[ "$(stat -c '%a' -- "$auth_file" 2>/dev/null)" == 600 ]] || return 4
    log_action "public SSH key added for $username ($fingerprint)"
    return 0
}

ssh_user_create_account() {
    local username="$1"
    ssh_user_name_valid "$username" || return 1
    if getent passwd "$username" >/dev/null 2>&1; then return 2; fi
    command -v adduser >/dev/null 2>&1 || return 3
    adduser --gecos "" "$username" || return 3
    ssh_user_lookup_account "$username" || return 4
    log_action "user account created: $username"
    return 0
}

ssh_user_add_sudo() {
    local username="$1" groups=""
    ssh_user_lookup_account "$username" || return 1
    getent group sudo >/dev/null 2>&1 || return 3
    groups=$(id -nG "$username" 2>/dev/null) || return 4
    if [[ " $groups " == *" sudo "* ]]; then return 2; fi
    usermod -aG sudo "$username" || return 4
    groups=$(id -nG "$username" 2>/dev/null) || return 4
    [[ " $groups " == *" sudo "* ]] || return 4
    log_action "user added to sudo group: $username"
    return 0
}

ssh_user_delete_lookup_account() {
    local username="$1" record="" found_user="" uid_min=""
    local uid="" gid="" home="" shell=""

    ssh_user_name_valid "$username" || return 1
    record=$(getent passwd "$username" 2>/dev/null) || return 2
    [[ -n "$record" ]] || return 2

    IFS=: read -r found_user _ uid gid _ home shell <<< "$record"
    [[ "$found_user" == "$username" ]] || return 2
    [[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]] || return 2
    (( uid != 0 )) || return 3

    uid_min=""
    if [[ "${SSH_USER_TEST_MODE:-no}" == yes ]]; then
        uid_min="${SSH_USER_TEST_UID_MIN:-}"
    fi
    if [[ -z "$uid_min" ]]; then
        uid_min=$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ {print $2; exit}' /etc/login.defs 2>/dev/null)
    fi
    [[ "$uid_min" =~ ^[0-9]+$ ]] || return 4
    (( uid >= uid_min )) || return 3

    SSH_USER_DELETE_UID="$uid"
    SSH_USER_DELETE_GID="$gid"
    SSH_USER_DELETE_HOME="$home"
    SSH_USER_DELETE_SHELL="$shell"
    return 0
}

ssh_user_delete_is_protected_account() {
    local username="$1" uid="$2"
    [[ "$username" == root || "$uid" == 0 ]] && return 0
    [[ -n "${SUDO_USER:-}" && "$SUDO_USER" == "$username" ]] && return 0
    [[ "${SUDO_UID:-}" =~ ^[0-9]+$ && "$SUDO_UID" == "$uid" ]] && return 0
    [[ "${PKEXEC_UID:-}" =~ ^[0-9]+$ && "$PKEXEC_UID" == "$uid" ]] && return 0
    return 1
}

# Return 0 when processes exist, 1 when no processes exist, 2 when the check
# cannot be completed. Tests can bypass the host process table explicitly.
ssh_user_delete_process_check() {
    local uid="$1" rc=0
    if [[ "${SSH_USER_TEST_MODE:-no}" == yes ]]; then
        [[ "${SSH_USER_TEST_HAS_PROCESSES:-no}" == yes ]] && return 0
        [[ "${SSH_USER_TEST_SKIP_PROCESS_CHECK:-no}" == yes ]] && return 1
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    if pgrep -u "$uid" . >/dev/null 2>&1; then
        return 0
    else
        rc=$?
    fi
    (( rc == 1 )) && return 1
    return 2
}

ssh_user_delete_home_is_safe() {
    local username="$1" uid="$2" home="$3" home_root="/home"
    local resolved="" owner=""
    if [[ "${SSH_USER_TEST_MODE:-no}" == yes ]]; then
        home_root="${SSH_USER_TEST_HOME_ROOT:-$home_root}"
    fi
    [[ -n "$home" && "$home" == "$home_root/$username" ]] || return 1
    [[ -d "$home_root" && ! -L "$home_root" ]] || return 1
    [[ ! -L "$home" ]] || return 1
    if [[ -e "$home" ]]; then
        [[ -d "$home" ]] || return 1
        resolved=$(realpath -e -- "$home" 2>/dev/null) || return 1
        [[ "$resolved" == "$home" ]] || return 1
        owner=$(stat -c '%u' -- "$home" 2>/dev/null) || return 1
        [[ "$owner" == "$uid" ]] || return 1
    fi
    return 0
}

# mode: keep_home | remove_home
# Return codes: 1 invalid, 2 missing account, 3 root/system account, 4 UID_MIN
# unavailable, 5 protected admin, 6 user processes, 7 process-check failure,
# 8 unsafe home path, 9 userdel missing, 10 deletion failed, 11 verification failed.
ssh_user_delete_account() {
    local username="$1" mode="$2" rc=0
    ssh_user_delete_lookup_account "$username" || return $?
    ssh_user_delete_is_protected_account "$username" "$SSH_USER_DELETE_UID" && return 5

    if ssh_user_delete_process_check "$SSH_USER_DELETE_UID"; then
        return 6
    else
        rc=$?
        (( rc == 1 )) || return 7
    fi

    command -v userdel >/dev/null 2>&1 || return 9
    case "$mode" in
        keep_home)
            userdel "$username" || return 10
            ;;
        remove_home)
            ssh_user_delete_home_is_safe "$username" "$SSH_USER_DELETE_UID" "$SSH_USER_DELETE_HOME" || return 8
            userdel --remove "$username" || return 10
            ;;
        *)
            return 1
            ;;
    esac

    if getent passwd "$username" >/dev/null 2>&1; then
        return 11
    fi
    if [[ "$mode" == remove_home && ( -e "$SSH_USER_DELETE_HOME" || -L "$SSH_USER_DELETE_HOME" ) ]]; then
        return 11
    fi
    log_action "user account deleted: $username (mode=$mode)"
    return 0
}

ssh_user_delete_interactive() {
    local username="" choice="" mode="" confirmation="" expected="" rc=0
    read -r -p "$(ui ssh_user_name_prompt): " username || return

    if ssh_user_delete_lookup_account "$username"; then
        rc=0
    else
        rc=$?
    fi
    if (( rc != 0 )); then
        case "$rc" in
            1) error "$(ui ssh_user_invalid)" ;;
            2) error "$(ui ssh_user_not_found)" ;;
            3) error "$(ui ssh_user_delete_protected)" ;;
            4) error "$(ui ssh_user_delete_uid_min)" ;;
            *) error "$(ui ssh_user_delete_failed)" ;;
        esac
        pause_menu
        return
    fi

    if ssh_user_delete_is_protected_account "$username" "$SSH_USER_DELETE_UID"; then
        error "$(ui ssh_user_delete_protected)"
        pause_menu
        return
    fi

    printf '\n'
    printf '%s: %s\n' "$(ui ssh_user_name_prompt)" "$username"
    printf '%s: %s\n' "$(ui ssh_user_delete_uid)" "$SSH_USER_DELETE_UID"
    printf '%s: %s\n' "$(ui ssh_user_delete_group)" "$SSH_USER_DELETE_GID"
    printf '%s: %s\n' "$(ui ssh_user_delete_home)" "${SSH_USER_DELETE_HOME:-—}"
    printf '%s: %s\n' "$(ui ssh_user_delete_shell)" "${SSH_USER_DELETE_SHELL:-—}"
    printf '\n'
    menu_item 1 ssh_user_delete_keep_home
    menu_item 2 ssh_user_delete_remove_home
    menu_item 0 back
    read -r -p "$(ui ssh_user_delete_mode_prompt): " choice || return

    case "$choice" in
        1)
            mode=keep_home
            expected="DELETE $username"
            read -r -p "$(ui ssh_user_delete_keep_confirm) " confirmation || return
            ;;
        2)
            if ! ssh_user_delete_home_is_safe "$username" "$SSH_USER_DELETE_UID" "$SSH_USER_DELETE_HOME"; then
                error "$(ui ssh_user_delete_home_unsafe)"
                pause_menu
                return
            fi
            mode=remove_home
            expected="DELETE-HOME $username"
            read -r -p "$(ui ssh_user_delete_home_confirm) " confirmation || return
            ;;
        0)
            info "$(ui ssh_user_delete_cancelled)"
            pause_menu
            return
            ;;
        *)
            warning "$(ui invalid_choice)"
            pause_menu
            return
            ;;
    esac

    if [[ "$confirmation" != "$expected" ]]; then
        error "$(ui ssh_user_delete_confirm_mismatch)"
        pause_menu
        return
    fi

    if ssh_user_delete_account "$username" "$mode"; then
        if [[ "$mode" == keep_home ]]; then
            success "$(ui ssh_user_delete_done_keep)"
        else
            success "$(ui ssh_user_delete_done_home)"
        fi
    else
        rc=$?
        case "$rc" in
            1) error "$(ui ssh_user_invalid)" ;;
            2) error "$(ui ssh_user_not_found)" ;;
            3|5) error "$(ui ssh_user_delete_protected)" ;;
            4) error "$(ui ssh_user_delete_uid_min)" ;;
            6) error "$(ui ssh_user_delete_processes)" ;;
            7) error "$(ui ssh_user_delete_process_check)" ;;
            8) error "$(ui ssh_user_delete_home_unsafe)" ;;
            9) error "$(ui ssh_user_delete_binary_missing)" ;;
            *) error "$(ui ssh_user_delete_failed)" ;;
        esac
    fi
    pause_menu
}

ssh_user_list_public_keys() {
    local username="$1" line="" fingerprint="" index=0
    ssh_user_resolve_authorized_keys "$username" read || return 1
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        fingerprint=$(ssh_user_public_key_fingerprint "$line" 2>/dev/null) || continue
        ((index+=1))
        printf '[%d] %s\n' "$index" "$fingerprint"
    done < "$SSH_USER_AUTHORIZED_KEYS"
    (( index > 0 )) || return 2
    return 0
}

ssh_user_import_public_key() {
    local target_user="$1" source_user="$2" key_index="$3"
    local line="" fingerprint="" index=0 selected=""
    [[ "$key_index" =~ ^[1-9][0-9]{0,3}$ ]] || return 3
    ssh_user_resolve_authorized_keys "$source_user" read || return 4
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -n "$line" && "$line" != \#* ]] || continue
        fingerprint=$(ssh_user_public_key_fingerprint "$line" 2>/dev/null) || continue
        ((index+=1))
        if (( index == key_index )); then selected="$line"; break; fi
    done < "$SSH_USER_AUTHORIZED_KEYS"
    [[ -n "$selected" ]] || return 3
    ssh_user_add_public_key "$target_user" "$selected"
}

ssh_user_create_interactive() {
    local username="" answer="" rc=0
    read -r -p "$(ui ssh_user_name_prompt): " username || return
    if ssh_user_create_account "$username"; then
        success "$(ui ssh_user_created)"
        read -r -p "$(ui ssh_user_create_sudo_prompt) " answer || answer=n
        if [[ "$answer" =~ ^[Yy]$ ]]; then
            if ssh_user_add_sudo "$username"; then success "$(ui ssh_user_sudo_added)"
            else warning "$(ui ssh_user_sudo_failed)"
            fi
        fi
    else
        rc=$?
        case "$rc" in
            1) error "$(ui ssh_user_invalid)" ;;
            2) warning "$(ui ssh_user_exists)" ;;
            *) error "$(ui ssh_user_create_failed)" ;;
        esac
    fi
    pause_menu
}

ssh_user_sudo_interactive() {
    local username="" rc=0
    read -r -p "$(ui ssh_user_name_prompt): " username || return
    if ssh_user_add_sudo "$username"; then success "$(ui ssh_user_sudo_added)"
    else
        rc=$?
        case "$rc" in
            1) error "$(ui ssh_user_not_found)" ;;
            2) info "$(ui ssh_user_sudo_exists)" ;;
            3) error "$(ui ssh_user_sudo_group_missing)" ;;
            *) error "$(ui ssh_user_sudo_failed)" ;;
        esac
    fi
    pause_menu
}

ssh_user_add_key_interactive() {
    local username="" key_line="" rc=0
    read -r -p "$(ui ssh_user_name_prompt): " username || return
    read -r -p "$(ui ssh_user_key_prompt): " key_line || return
    if ssh_user_add_public_key "$username" "$key_line"; then
        success "$(ui ssh_user_key_added)"
        [[ -n "$SSH_USER_BACKUP_PATH" ]] && info "$(ui ssh_user_key_backup_label): $SSH_USER_BACKUP_PATH"
    else
        rc=$?
        case "$rc" in
            2) info "$(ui ssh_user_key_duplicate)" ;;
            3) error "$(ui ssh_user_key_invalid)" ;;
            *) error "$(ui ssh_user_key_operation_failed)" ;;
        esac
    fi
    pause_menu
}

ssh_user_import_key_interactive() {
    local target_user="" source_user="" key_index="" rc=0
    read -r -p "$(ui ssh_user_name_prompt) (target): " target_user || return
    read -r -p "$(ui ssh_user_source_prompt): " source_user || return
    if ! ssh_user_list_public_keys "$source_user"; then
        error "$(ui ssh_user_key_source_missing)"
        pause_menu
        return
    fi
    read -r -p "$(ui ssh_user_key_index_prompt): " key_index || return
    if ssh_user_import_public_key "$target_user" "$source_user" "$key_index"; then
        success "$(ui ssh_user_key_imported)"
        [[ -n "$SSH_USER_BACKUP_PATH" ]] && info "$(ui ssh_user_key_backup_label): $SSH_USER_BACKUP_PATH"
    else
        rc=$?
        case "$rc" in
            2) info "$(ui ssh_user_key_duplicate)" ;;
            3) error "$(ui ssh_user_key_index_invalid)" ;;
            4) error "$(ui ssh_user_key_source_missing)" ;;
            *) error "$(ui ssh_user_key_operation_failed)" ;;
        esac
    fi
    pause_menu
}

ssh_user_management_menu() {
    local choice=""
    while true; do
        show_header
        screen_title ssh_users_title
        menu_item 1 ssh_user_menu_1
        menu_item 2 ssh_user_menu_6
        menu_item 3 ssh_user_menu_2
        menu_item 4 ssh_user_menu_3
        menu_item 5 ssh_user_menu_4
        menu_item 6 ssh_user_menu_5
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) ssh_user_create_interactive ;;
            2) ssh_user_delete_interactive ;;
            3) ssh_user_sudo_interactive ;;
            4) ssh_user_add_key_interactive ;;
            5) ssh_user_import_key_interactive ;;
            6) ssh_keys_audit_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

ssh_configuration_menu() {
    local choice
    while true; do
        show_header
        screen_title ssh_menu_title
        menu_item 1 ssh_1
        menu_item 2 ssh_2
        menu_item 3 ssh_3
        menu_item 4 ssh_4
        menu_item 5 ssh_5
        menu_item 6 ssh_6
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) ssh_audit_screen ;;
            2) ssh_keys_audit_screen ;;
            3) ssh_hostkeys_screen ;;
            4) ssh_editor_interactive ;;
            5) ssh_backup_configs ;;
            6) ssh_user_management_menu ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}


firewall_valid_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]{1,5}$ ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 ))
}

firewall_ufw_rule_present() {
    local port="$1" protocol="$2" status_output="" added="" target=""
    firewall_valid_port "$port" || return 1
    [[ "$protocol" == tcp || "$protocol" == udp ]] || return 1
    command -v "$UFW_BIN" >/dev/null 2>&1 || return 2
    target="$port/$protocol"
    if (( $# >= 3 )); then status_output="$3"; fi
    if [[ -z "$status_output" ]]; then
        status_output=$("$UFW_BIN" status numbered 2>/dev/null) || return 2
    fi

    if grep -Fxq 'Status: active' <<< "$status_output"; then
        awk -v target="$target" '
            {
                line=tolower($0)
                if (line !~ /^[[:space:]]*\[[[:space:]]*[0-9]+\]/) next
                sub(/^.*\][[:space:]]*/, "", line)
                count=split(line, fields, /[[:space:]]+/)
                field_offset=1
                if (fields[2] == "(v6)") field_offset=2
                if (fields[1] == target &&
                    fields[field_offset+1] == "allow" &&
                    fields[field_offset+2] == "in" &&
                    fields[field_offset+3] == "anywhere") {
                    found=1
                }
            }
            END { exit(found ? 0 : 1) }
        ' <<< "$status_output"
    elif grep -Fxq 'Status: inactive' <<< "$status_output"; then
        added=$("$UFW_BIN" show added 2>/dev/null) || return 2
        awk -v target="$target" '
            {
                line=tolower($0)
                sub(/#.*/, "", line)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                count=split(line, fields, /[[:space:]]+/)
                if (fields[1] == "ufw" && fields[2] == "allow" &&
                    fields[3] == target &&
                    (count == 3 || fields[4] == "comment")) {
                    found=1
                }
            }
            END { exit(found ? 0 : 1) }
        ' <<< "$added"
    else
        return 2
    fi
}

firewall_ufw_add_port() {
    local port="$1" protocol="$2" status="" present_rc=0
    FIREWALL_RULE_ADDED=no
    FIREWALL_RULE_ALREADY_PRESENT=no
    FIREWALL_UFW_INACTIVE=no
    firewall_valid_port "$port" || return 1
    [[ "$protocol" == tcp || "$protocol" == udp ]] || return 1
    command -v "$UFW_BIN" >/dev/null 2>&1 || return 2
    status=$("$UFW_BIN" status numbered 2>/dev/null) || return 2
    if grep -Fxq 'Status: inactive' <<< "$status"; then
        FIREWALL_UFW_INACTIVE=yes
    elif ! grep -Fxq 'Status: active' <<< "$status"; then
        return 2
    fi

    if firewall_ufw_rule_present "$port" "$protocol" "$status"; then
        FIREWALL_RULE_ALREADY_PRESENT=yes
        return 0
    else
        present_rc=$?
        (( present_rc == 1 )) || return 2
    fi

    "$UFW_BIN" allow "$port/$protocol" || return 3
    firewall_ufw_rule_present "$port" "$protocol" || return 4
    FIREWALL_RULE_ADDED=yes
    return 0
}

firewall_parse_ssh_ports() {
    local effective="$1" socket_listen="$2" ports="" port=""
    if [[ -n "$socket_listen" ]]; then
        ports=$(awk '
            {
                for (i=1; i<NF; i++) {
                    if ($(i+1) == "(Stream)") {
                        value=$i
                        sub(/^.*:/, "", value)
                        if (value ~ /^[0-9]+$/) print value
                        else invalid=1
                    }
                }
            }
            END { if (invalid) exit 2 }
        ' <<< "$socket_listen") || return 2
    else
        ports=$(awk '$1 == "port" && $2 ~ /^[0-9]+$/ {print $2}' <<< "$effective") || return 2
    fi
    ports=$(sort -nu <<< "$ports")
    [[ -n "$ports" ]] || return 2
    while IFS= read -r port; do
        firewall_valid_port "$port" || return 2
    done <<< "$ports"
    printf '%s\n' "$ports"
}

firewall_is_ssh_port() {
    local port="$1" effective="" listen="" ports="" connection="" connection_port=""
    firewall_valid_port "$port" || return 2
    command -v sshd >/dev/null 2>&1 || return 2
    effective=$(sshd -T 2>/dev/null) || return 2

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.socket 2>/dev/null; then
        listen=$(systemctl show -p Listen --value ssh.socket 2>/dev/null) || return 2
        [[ -n "$listen" ]] || return 2
        ports=$(firewall_parse_ssh_ports "$effective" "$listen") || return 2
    else
        ports=$(firewall_parse_ssh_ports "$effective" "") || return 2
    fi

    connection=$(printenv SSH_CONNECTION 2>/dev/null || true)
    if [[ -n "$connection" ]]; then
        connection_port=$(awk 'NF == 4 {print $4}' <<< "$connection")
        if [[ -n "$connection_port" ]]; then
            firewall_valid_port "$connection_port" || return 2
            ports=$(printf '%s\n%s\n' "$ports" "$connection_port" | sort -nu)
        fi
    fi
    grep -Fxq -- "$port" <<< "$ports"
}

firewall_collect_ssh_ports() {
    local effective="" socket_listen="" configured_ports="" connection="" connection_port=""
    local live_ports="" port="" result=""

    command -v sshd >/dev/null 2>&1 || return 1
    effective=$(sshd -T 2>/dev/null) || return 1

    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet ssh.socket 2>/dev/null; then
        socket_listen=$(systemctl show -p Listen --value ssh.socket 2>/dev/null) || return 2
        [[ -n "$socket_listen" ]] || return 2
        configured_ports=$(firewall_parse_ssh_ports "$effective" "$socket_listen") || return 2
    else
        configured_ports=$(firewall_parse_ssh_ports "$effective" "") || return 2
    fi

    connection=$(printenv SSH_CONNECTION 2>/dev/null || true)
    if [[ -n "$connection" ]]; then
        connection_port=$(awk 'NF == 4 { print $4 }' <<< "$connection")
        [[ -n "$connection_port" ]] || return 2
        firewall_valid_port "$connection_port" || return 2
    fi

    command -v ss >/dev/null 2>&1 || return 3
    live_ports=$(ss -H -ltn 2>/dev/null | awk '
        $1 == "LISTEN" && NF >= 5 {
            endpoint=$4
            sub(/^.*:/, "", endpoint)
            if (endpoint ~ /^[0-9]+$/) print endpoint
        }
    ' | sort -nu) || return 3

    while IFS= read -r port; do
        [[ -n "$port" ]] || continue
        if grep -Fxq -- "$port" <<< "$live_ports"; then
            result="${result:+$result
}$port"
        fi
    done <<< "$configured_ports"

    # An established SSH session is also evidence of the server-side port.
    if [[ -n "$connection_port" ]] && ! grep -Fxq -- "$connection_port" <<< "$result"; then
        result="${result:+$result
}$connection_port"
    fi

    [[ -n "$result" ]] || return 3
    printf '%s\n' "$result" | sort -nu
}

firewall_ufw_enable() {
    local status_output="" status="" ports="" port="" present_rc=0
    FIREWALL_UFW_SSH_RULES_ADDED=""

    command -v "$UFW_BIN" >/dev/null 2>&1 || return 1
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || return 1
    status=$(printf '%s\n' "$status_output" | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        FIREWALL_UFW_STATE=active
        return 0
    fi
    [[ "$status" == "Status: inactive" ]] || return 1

    ports=$(firewall_collect_ssh_ports) || return 2

    while IFS= read -r port; do
        [[ -n "$port" ]] || continue
        if firewall_ufw_rule_present "$port" tcp "$status_output"; then
            continue
        else
            present_rc=$?
            (( present_rc == 1 )) || return 3
        fi
        firewall_ufw_add_port "$port" tcp || return 3
        FIREWALL_UFW_SSH_RULES_ADDED="${FIREWALL_UFW_SSH_RULES_ADDED:+$FIREWALL_UFW_SSH_RULES_ADDED }$port"
    done <<< "$ports"

    "$UFW_BIN" --force enable || return 4
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || return 5
    status=$(printf '%s\n' "$status_output" | head -n1)
    [[ "$status" == "Status: active" ]] || return 5

    FIREWALL_UFW_STATE=active
    return 0
}

firewall_ufw_disable() {
    local status_output="" status=""
    command -v "$UFW_BIN" >/dev/null 2>&1 || return 1
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || return 1
    status=$(printf '%s\n' "$status_output" | head -n1)
    if [[ "$status" == "Status: inactive" ]]; then
        FIREWALL_UFW_STATE=inactive
        return 0
    fi
    [[ "$status" == "Status: active" ]] || return 1

    "$UFW_BIN" disable || return 2
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || return 3
    status=$(printf '%s\n' "$status_output" | head -n1)
    [[ "$status" == "Status: inactive" ]] || return 3

    FIREWALL_UFW_STATE=inactive
    return 0
}

firewall_ufw_delete_port() {
    local port="$1" protocol="$2" status="" present_rc=0 ssh_rc=0
    FIREWALL_RULE_REMOVED=no
    FIREWALL_UFW_INACTIVE=no
    firewall_valid_port "$port" || return 1
    [[ "$protocol" == tcp || "$protocol" == udp ]] || return 1
    command -v "$UFW_BIN" >/dev/null 2>&1 || return 2
    status=$("$UFW_BIN" status numbered 2>/dev/null) || return 2
    if grep -Fxq 'Status: inactive' <<< "$status"; then
        FIREWALL_UFW_INACTIVE=yes
    elif ! grep -Fxq 'Status: active' <<< "$status"; then
        return 2
    fi

    if firewall_ufw_rule_present "$port" "$protocol" "$status"; then
        :
    else
        present_rc=$?
        (( present_rc == 1 )) && return 2
        return 3
    fi

    if [[ "$protocol" == tcp ]]; then
        if firewall_is_ssh_port "$port"; then
            return 4
        else
            ssh_rc=$?
            (( ssh_rc == 1 )) || return 5
        fi
    fi

    # Delete by rule specification to remove the matching generic rule
    # for both address families rather than deleting only one numbered row.
    "$UFW_BIN" delete allow "$port/$protocol" || return 6
    if firewall_ufw_rule_present "$port" "$protocol"; then
        return 7
    else
        present_rc=$?
        (( present_rc == 1 )) || return 8
    fi
    FIREWALL_RULE_REMOVED=yes
    return 0
}

firewall_prompt_port_protocol() {
    local port="" protocol_choice=""
    read -r -p "$(ui firewall_port_prompt): " port || return 1
    if ! firewall_valid_port "$port"; then
        error "$(ui firewall_port_invalid)"
        return 1
    fi
    read -r -p "$(ui firewall_protocol_prompt): " protocol_choice || return 1
    case "$protocol_choice" in
        1) FIREWALL_SELECTED_PROTOCOL=tcp ;;
        2) FIREWALL_SELECTED_PROTOCOL=udp ;;
        *) error "$(ui firewall_protocol_invalid)"; return 1 ;;
    esac
    FIREWALL_SELECTED_PORT=$((10#$port))
}

firewall_add_port_interactive() {
    local confirm="" rc=0
    if ! command -v "$UFW_BIN" >/dev/null 2>&1; then
        warning "$(ui firewall_not_installed)"
        pause_menu
        return
    fi
    firewall_prompt_port_protocol || { pause_menu; return; }
    info "$(ui firewall_port_public_warning)"
    read -r -p "$(ui firewall_confirm_add) " confirm || { pause_menu; return; }
    if [[ "$confirm" != APPLY ]]; then
        info "$(ui no_changes)"
        pause_menu
        return
    fi

    if firewall_ufw_add_port "$FIREWALL_SELECTED_PORT" "$FIREWALL_SELECTED_PROTOCOL"; then
        if [[ "$FIREWALL_RULE_ALREADY_PRESENT" == yes ]]; then
            info "$(ui firewall_rule_exists)"
        elif [[ "$FIREWALL_RULE_ADDED" == yes ]]; then
            success "$(ui firewall_rule_added)"
            [[ "$FIREWALL_UFW_INACTIVE" == yes ]] && warning "$(ui firewall_inactive_rules_notice)"
        else
            info "$(ui firewall_no_change_needed)"
        fi
    else
        rc=$?
        error "$(ui firewall_port_operation_failed) (code $rc)"
    fi
    pause_menu
}

firewall_remove_port_interactive() {
    local confirm="" rc=0
    if ! command -v "$UFW_BIN" >/dev/null 2>&1; then
        warning "$(ui firewall_not_installed)"
        pause_menu
        return
    fi
    firewall_prompt_port_protocol || { pause_menu; return; }
    if firewall_ufw_rule_present "$FIREWALL_SELECTED_PORT" "$FIREWALL_SELECTED_PROTOCOL"; then
        :
    else
        rc=$?
        if (( rc == 1 )); then info "$(ui firewall_rule_missing)"
        else error "$(ui firewall_port_operation_failed)"; fi
        pause_menu
        return
    fi
    read -r -p "$(ui firewall_confirm_remove) " confirm || { pause_menu; return; }
    if [[ "$confirm" != DELETE ]]; then
        info "$(ui no_changes)"
        pause_menu
        return
    fi

    if firewall_ufw_delete_port "$FIREWALL_SELECTED_PORT" "$FIREWALL_SELECTED_PROTOCOL"; then
        if [[ "$FIREWALL_RULE_REMOVED" == yes ]]; then
            success "$(ui firewall_rule_removed)"
            [[ "$FIREWALL_UFW_INACTIVE" == yes ]] && warning "$(ui firewall_inactive_rules_notice)"
        else
            warning "$(ui firewall_port_still_present)"
        fi
    else
        rc=$?
        case "$rc" in
            2) info "$(ui firewall_rule_missing)" ;;
            4) warning "$(ui firewall_ssh_protected)" ;;
            5) warning "$(ui firewall_ssh_detection_failed)" ;;
            7) warning "$(ui firewall_port_still_present)" ;;
            *) error "$(ui firewall_port_operation_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

firewall_listener_scope() {
    local address="${1:-}"

    # ss marks loopback listeners with 127/8, ::1 or an interface zone such as %lo.
    case "$address" in
        localhost:*|127.*:*|*%lo:*|*%lo\]:*)
            printf 'local'
            return 0
            ;;
    esac
    if [[ "$address" == "[::1]:"* || "$address" == "::1:"* || "$address" == "::ffff:127."* ]]; then
        printf 'local'
    elif [[ "$address" == 0.0.0.0:* || "$address" == \*:* || "$address" == "[::]:"* || "$address" == :::* ]]; then
        printf 'all'
    else
        printf 'network'
    fi
}

firewall_audit_listeners() {
    audit_add_section "$(ui firewall_section_listeners)"
    local protocol="" address="" process="" port="" scope="" details="" label=""
    local listener_count=0

    if ! command -v ss >/dev/null 2>&1; then
        audit_add INFO "$(ui firewall_audit_listeners)" "$(ui firewall_audit_ss_missing)"
        return
    fi

    # Keep the %ifname suffix supplied by ss; it identifies the bound interface.
    while IFS=$'\t' read -r protocol address process; do
        [[ -n "$protocol" && -n "$address" ]] || continue
        port="${address##*:}"
        scope=$(firewall_listener_scope "$address")
        label="$(ui firewall_audit_listener) $protocol/$port — ${process:-unknown}"

        case "$scope" in
            local)
                details="$(ui firewall_listener_local_detail): $address"
                audit_add OK "$label" "$details"
                ;;
            all)
                details="$(ui firewall_listener_all_detail): $address"
                audit_add WARN "$label" "$details"
                ;;
            *)
                details="$(ui firewall_listener_network_detail): $address"
                audit_add WARN "$label" "$details"
                ;;
        esac
        listener_count=$((listener_count + 1))
    done < <(
        ss -H -lntup 2>/dev/null | awk '
            NF >= 5 {
                protocol=toupper($1)
                address=$5
                process="-"
                if (match($0, /users:\(\("[^"]+"/)) {
                    process=substr($0, RSTART, RLENGTH)
                    sub(/^.*users:\(\("/, "", process)
                    sub(/"$/, "", process)
                }
                printf "%s\t%s\t%s\n", protocol, address, process
            }
        '
    )

    if (( listener_count == 0 )); then
        audit_add INFO "$(ui firewall_audit_listeners)" "$(ui firewall_no_listeners)"
    fi
}

firewall_audit_network() {
    audit_add_section "$(ui firewall_section_network)"
    local host="" address_rows="" device="" ipv4="" ipv6="" details=""
    local route4_raw="" route6_raw="" route4="" route6="" dns_raw="" dns=""

    host=$(hostnamectl --static 2>/dev/null || hostname 2>/dev/null || true)
    [[ -n "$host" ]] || host=unknown
    audit_add INFO "$(ui firewall_audit_host)" "$host"

    if command -v ip >/dev/null 2>&1; then
        address_rows=$(
            {
                ip -o -4 addr show up scope global 2>/dev/null || true
                ip -o -6 addr show up scope global 2>/dev/null || true
            } | awk '
                {
                    device=$2
                    address=$4
                    family=($3 == "inet" ? "IPv4" : "IPv6")
                    if (!(device in seen)) {
                        order[++count]=device
                        seen[device]=1
                    }
                    if (family == "IPv4") {
                        ipv4[device]=(ipv4[device] == "" ? address : ipv4[device] ", " address)
                    } else {
                        ipv6[device]=(ipv6[device] == "" ? address : ipv6[device] ", " address)
                    }
                }
                END {
                    for (i=1; i<=count; i++) {
                        device=order[i]
                        printf "%s\t%s\t%s\n", device, ipv4[device], ipv6[device]
                    }
                }
            '
        )
        if [[ -n "$address_rows" ]]; then
            while IFS=$'\t' read -r device ipv4 ipv6; do
                if [[ -n "$ipv4" ]]; then
                    audit_add INFO "$(ui firewall_audit_interface) $device IPv4" "$ipv4"
                fi
                if [[ -n "$ipv6" ]]; then
                    audit_add INFO "$(ui firewall_audit_interface) $device IPv6" "$ipv6"
                fi
            done <<< "$address_rows"
        else
            audit_add WARN "$(ui firewall_audit_address_missing)" "$(ui effective_unknown)"
        fi

        route4_raw=$(ip -4 route show default 2>/dev/null | head -n1 || true)
        route6_raw=$(ip -6 route show default 2>/dev/null | head -n1 || true)
        if [[ -n "$route4_raw" ]]; then
            route4=$(awk '{
                gateway=""; device=""
                for (i=1; i<=NF; i++) {
                    if ($i == "via" && i < NF) gateway=$(i+1)
                    if ($i == "dev" && i < NF) device=$(i+1)
                }
                if (gateway != "") printf "%s", gateway
                if (device != "") {
                    if (gateway != "") printf " (%s)", device
                    else printf "dev %s", device
                }
            }' <<< "$route4_raw")
            [[ -n "$route4" ]] && audit_add INFO "$(ui firewall_audit_gateway4)" "$route4"
        fi
        if [[ -n "$route6_raw" ]]; then
            route6=$(awk '{
                gateway=""; device=""
                for (i=1; i<=NF; i++) {
                    if ($i == "via" && i < NF) gateway=$(i+1)
                    if ($i == "dev" && i < NF) device=$(i+1)
                }
                if (gateway != "") printf "%s", gateway
                if (device != "") {
                    if (gateway != "") printf " (%s)", device
                    else printf "dev %s", device
                }
            }' <<< "$route6_raw")
            [[ -n "$route6" ]] && audit_add INFO "$(ui firewall_audit_gateway6)" "$route6"
        fi
    else
        audit_add WARN "$(ui firewall_audit_address_missing)" "$(ui firewall_no_network_tools)"
    fi

    if command -v resolvectl >/dev/null 2>&1; then
        dns_raw=$(resolvectl dns 2>/dev/null || true)
        dns=$(awk '
            {
                line=$0
                sub(/^[^:]*:[[:space:]]*/, "", line)
                count=split(line, servers, /[[:space:]]+/)
                for (i=1; i<=count; i++) {
                    sub(/#.*/, "", servers[i])
                    if (servers[i] != "" && !seen[servers[i]]++) {
                        result=(result == "" ? servers[i] : result ", " servers[i])
                    }
                }
            }
            END { print result }
        ' <<< "$dns_raw")
    fi
    if [[ -z "$dns" && -r /etc/resolv.conf ]]; then
        dns=$(awk '
            $1 == "nameserver" && $2 != "" && !seen[$2]++ {
                result=(result == "" ? $2 : result ", " $2)
            }
            END { print result }
        ' /etc/resolv.conf)
    fi
    [[ -n "$dns" ]] || dns="$(ui effective_unknown)"
    audit_add INFO "$(ui firewall_audit_dns)" "$dns"

    firewall_audit_listeners
}

firewall_audit_ufw() {
    audit_add_section "$(ui firewall_section_ufw)"
    FIREWALL_UFW_STATE=unknown
    local status_output="" status="" added_output="" line="" number="" rule_count=0

    if ! command -v "$UFW_BIN" >/dev/null 2>&1; then
        audit_add WARN "$(ui firewall_ufw_status)" "$(ui firewall_not_installed)"
        return
    fi

    # Keep one numbered status snapshot for state and active rule rendering.
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || {
        audit_add WARN "$(ui firewall_ufw_status)" "$(ui firewall_port_operation_failed)"
        return
    }
    status=$(printf '%s\n' "$status_output" | head -n1)

    if [[ "$status" == "Status: active" ]]; then
        FIREWALL_UFW_STATE=active
        audit_add OK "$(ui firewall_ufw_status)" "$(ui firewall_ufw_active)"
        while IFS= read -r line; do
            if [[ "$line" =~ ^[[:space:]]*\[[[:space:]]*([0-9]+)\] ]]; then
                number="${BASH_REMATCH[1]}"
                line=$(sed -E 's/^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]*//' <<< "$line")
                audit_add INFO "$(ui firewall_audit_ufw_rule) #$number" "$line"
                rule_count=$((rule_count + 1))
            fi
        done <<< "$status_output"
        if (( rule_count == 0 )); then
            audit_add INFO "$(ui firewall_ufw_status)" "$(ui firewall_audit_no_rules)"
        fi
    elif [[ "$status" == "Status: inactive" ]]; then
        FIREWALL_UFW_STATE=inactive
        audit_add WARN "$(ui firewall_ufw_status)" "$(ui firewall_ufw_inactive_details)"
        added_output=$("$UFW_BIN" show added 2>/dev/null) || {
            audit_add WARN "$(ui firewall_audit_saved_rule)" "$(ui firewall_port_operation_failed)"
            return
        }
        while IFS= read -r line; do
            [[ "$line" == "ufw "* ]] || continue
            rule_count=$((rule_count + 1))
            audit_add INFO "$(ui firewall_audit_saved_rule) #$rule_count" "$line"
        done <<< "$added_output"
        if (( rule_count == 0 )); then
            audit_add INFO "$(ui firewall_audit_saved_rule)" "$(ui firewall_audit_no_rules)"
        fi
    else
        audit_add WARN "$(ui firewall_ufw_status)" "${status:-$(ui firewall_port_operation_failed)}"
    fi
}

firewall_audit_ping() {
    audit_add_section "$(ui firewall_section_ping)"
    local state="" level=INFO details=""
    if state=$(ufw_icmp_rule_state "$UFW_BEFORE_RULES"); then
        if [[ "$state" == enabled ]]; then
            details="$(ui firewall_ping_enabled)"
        else
            details="$(ui firewall_ping_disabled)"
        fi
    else
        level=WARN
        details="$(ui firewall_rule_ambiguous)"
    fi
    audit_add "$level" "$(ui firewall_ping_status)" "$details"
}
ufw_icmp_rule_state() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 2
    awk '
        function classify(line, fields, count, commented) {
            sub(/^[[:space:]]*/, "", line)
            commented=0
            if (line ~ /^#[[:space:]]*/) {
                sub(/^#[[:space:]]*/, "", line)
                commented=1
            }
            count=split(line, fields, /[[:space:]]+/)
            if (count < 8) return 0
            if (fields[1] == "-A" && fields[2] == "ufw-before-input" &&
                fields[3] == "-p" && fields[4] == "icmp" &&
                fields[5] == "--icmp-type" && fields[6] == "echo-request" &&
                fields[7] == "-j" && fields[8] == "ACCEPT") {
                return commented ? 2 : 1
            }
            return 0
        }
        {
            code=classify($0, fields)
            if (code == 1) active++
            else if (code == 2) commented++
        }
        END {
            if (active == 1 && commented == 0) { print "enabled"; exit 0 }
            if (active == 0 && commented == 1) { print "disabled"; exit 0 }
            exit 2
        }
    ' "$file"
}

ufw_icmp_stage_candidate() {
    local file="$1" desired="$2" output="$3" current=""
    [[ "$desired" == "enabled" || "$desired" == "disabled" ]] || return 1
    [[ "$file" != "$output" && ! -L "$output" ]] || return 1
    current=$(ufw_icmp_rule_state "$file") || return 1
    if [[ "$current" == "$desired" ]]; then
        cp -- "$file" "$output"
        return $?
    fi
    awk -v desired="$desired" '
        function classify(line, fields, count, commented) {
            sub(/^[[:space:]]*/, "", line)
            commented=0
            if (line ~ /^#[[:space:]]*/) {
                sub(/^#[[:space:]]*/, "", line)
                commented=1
            }
            count=split(line, fields, /[[:space:]]+/)
            if (count < 8) return 0
            if (fields[1] == "-A" && fields[2] == "ufw-before-input" &&
                fields[3] == "-p" && fields[4] == "icmp" &&
                fields[5] == "--icmp-type" && fields[6] == "echo-request" &&
                fields[7] == "-j" && fields[8] == "ACCEPT") {
                return commented ? 2 : 1
            }
            return 0
        }
        {
            original=$0
            normalized=original
            sub(/^[[:space:]]*/, "", normalized)
            code=classify(original, fields)
            if (code > 0) {
                matches++
                if (desired == "disabled" && code == 1) {
                    print "# " normalized
                    changed++
                    next
                }
                if (desired == "enabled" && code == 2) {
                    sub(/^#[[:space:]]*/, "", normalized)
                    print normalized
                    changed++
                    next
                }
            }
            print original
        }
        END {
            if (matches != 1 || changed != 1) exit 3
        }
    ' "$file" > "$output" || { rm -f -- "$output"; return 1; }
    current=$(ufw_icmp_rule_state "$output") || { rm -f -- "$output"; return 1; }
    [[ "$current" == "$desired" ]] || { rm -f -- "$output"; return 1; }
}

ufw_icmp_prepare_backup_dir() {
    local backup_dir="$1" parent owner
    [[ "$backup_dir" == /* && "$backup_dir" != "/" && ! -L "$backup_dir" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then
        install -d -m 0700 -- "$backup_dir" || return 1
    fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    [[ "$(stat -c '%a' -- "$backup_dir" 2>/dev/null)" == "700" ]]
}

ufw_icmp_apply_state_locked() {
    local desired="$1" file="$2" backup_dir="$3"
    local current="" status="" config_dir=""
    local timestamp="" backup="" sequence=0 tmp="" content="" before_fingerprint="" after_fingerprint=""
    local restore_tmp=""
    UFW_ICMP_CHANGED=no
    UFW_ICMP_BACKUP_PATH=""
    UFW_ICMP_RELOAD_SKIPPED=no
    UFW_ICMP_ROLLBACK_RELOAD_OK=unknown

    [[ "$desired" == "enabled" || "$desired" == "disabled" ]] || return 1
    [[ -f "$file" && ! -L "$file" && -r "$file" && -w "$file" ]] || return 1
    config_dir=$(dirname -- "$file") || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    command -v "$UFW_BIN" >/dev/null 2>&1 || return 1

    current=$(ufw_icmp_rule_state "$file") || return 2
    [[ "$current" != "$desired" ]] || return 0

    status=$("$UFW_BIN" status 2>/dev/null) || return 1
    if grep -Fxq 'Status: active' <<< "$status"; then
        UFW_ICMP_RELOAD_SKIPPED=no
    elif grep -Fxq 'Status: inactive' <<< "$status"; then
        UFW_ICMP_RELOAD_SKIPPED=yes
    else
        return 1
    fi

    ufw_icmp_prepare_backup_dir "$backup_dir" || return 1
    timestamp=$(date '+%Y-%m-%d_%H-%M-%S') || return 1
    [[ "$timestamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}$ ]] || return 1
    while (( sequence < 1000 )); do
        if (( sequence == 0 )); then
            backup="$backup_dir/before.rules.backup.$timestamp"
        else
            backup="$backup_dir/before.rules.backup.$timestamp-$sequence"
        fi
        if ( set -o noclobber; : > "$backup" ) 2>/dev/null; then
            break
        fi
        backup=""
        ((sequence+=1))
    done
    [[ -n "$backup" ]] || return 1
    if ! cp -- "$file" "$backup"; then
        rm -f -- "$backup"
        return 1
    fi
    chmod 0600 -- "$backup" || { rm -f -- "$backup"; return 1; }
    UFW_ICMP_BACKUP_PATH="$backup"

    before_fingerprint=$(cksum < "$file") || return 1
    tmp=$(mktemp --tmpdir="$config_dir" '.before.rules.tmp.XXXXXX') || return 1
    content="$tmp.content"
    if ! ufw_icmp_stage_candidate "$file" "$desired" "$content"; then
        rm -f -- "$tmp" "$content"
        return 1
    fi
    if ! cp --attributes-only --preserve=all -- "$file" "$tmp" ||
       ! cat -- "$content" > "$tmp"; then
        rm -f -- "$tmp" "$content"
        return 1
    fi
    rm -f -- "$content"
    after_fingerprint=$(cksum < "$file") || { rm -f -- "$tmp"; return 1; }
    if [[ "$before_fingerprint" != "$after_fingerprint" ]]; then
        rm -f -- "$tmp"
        return 1
    fi
    if ! mv -f -- "$tmp" "$file"; then
        rm -f -- "$tmp"
        return 1
    fi

    if [[ "$UFW_ICMP_RELOAD_SKIPPED" == "no" ]]; then
        if ! "$UFW_BIN" reload; then
            restore_tmp=$(mktemp --tmpdir="$config_dir" '.before.rules.rollback.XXXXXX') || return 4
            if cp --attributes-only --preserve=all -- "$file" "$restore_tmp" &&
               cat -- "$backup" > "$restore_tmp" &&
               mv -f -- "$restore_tmp" "$file"; then
                if "$UFW_BIN" reload >/dev/null 2>&1; then
                    UFW_ICMP_ROLLBACK_RELOAD_OK=yes
                else
                    UFW_ICMP_ROLLBACK_RELOAD_OK=no
                fi
            else
                rm -f -- "$restore_tmp"
                UFW_ICMP_ROLLBACK_RELOAD_OK=no
                return 4
            fi
            return 3
        fi
    fi

    UFW_ICMP_CHANGED=yes
    return 0
}

ufw_icmp_apply_state() {
    local file="$2" lock_file="" lock_fd="" rc=0
    [[ -n "$file" && -f "$file" && ! -L "$file" ]] || return 1
    lock_file="$file.lock"
    [[ ! -L "$lock_file" ]] || return 1
    command -v flock >/dev/null 2>&1 || return 1
    exec {lock_fd}>>"$lock_file" || return 1
    if ! flock -n "$lock_fd"; then
        exec {lock_fd}>&-
        return 1
    fi

    if ufw_icmp_apply_state_locked "$@"; then
        rc=0
    else
        rc=$?
    fi
    flock -u "$lock_fd" || true
    exec {lock_fd}>&-
    return "$rc"
}

firewall_apply_icmp_interactive() {
    local desired="$1" confirm=""
    if [[ "$desired" == "enabled" ]]; then
        info "$(ui firewall_ping_enable_hint)"
    else
        info "$(ui firewall_ping_disable_hint)"
    fi
    read -r -p "$(ui firewall_apply_prompt) " confirm || return
    if [[ "$confirm" != "APPLY" ]]; then
        info "$(ui no_changes)"
        pause_menu
        return
    fi

    if ufw_icmp_apply_state "$desired" "$UFW_BEFORE_RULES" "$UFW_BACKUP_DIR"; then
        if [[ "$UFW_ICMP_CHANGED" == "yes" ]]; then
            success "$(ui firewall_apply_success)"
            info "$(ui firewall_backup_label): $UFW_ICMP_BACKUP_PATH"
            if [[ "$UFW_ICMP_RELOAD_SKIPPED" == "yes" ]]; then
                warning "$(ui firewall_reload_skipped)"
            fi
        else
            info "$(ui firewall_no_change_needed)"
        fi
    else
        local rc=$?
        if (( rc == 3 )); then
            error "$(ui firewall_reload_failed)"
            if [[ "$UFW_ICMP_ROLLBACK_RELOAD_OK" == "yes" ]]; then
                info "$(ui firewall_rollback_success)"
            else
                warning "$(ui firewall_rollback_check)"
            fi
            info "$(ui firewall_backup_label): $UFW_ICMP_BACKUP_PATH"
        elif (( rc == 4 )); then
            error "$(ui firewall_rollback_check)"
            info "$(ui firewall_backup_label): $UFW_ICMP_BACKUP_PATH"
        else
            error "$(ui firewall_apply_failed)"
            [[ -n "$UFW_ICMP_BACKUP_PATH" ]] && info "$(ui firewall_backup_label): $UFW_ICMP_BACKUP_PATH"
        fi
    fi
    pause_menu
}


firewall_toggle_ping_interactive() {
    local state=""
    if ! state=$(ufw_icmp_rule_state "$UFW_BEFORE_RULES"); then
        warning "$(ui firewall_rule_ambiguous)"
        pause_menu
        return
    fi
    if [[ "$state" == enabled ]]; then
        firewall_apply_icmp_interactive disabled
    else
        firewall_apply_icmp_interactive enabled
    fi
}

firewall_toggle_ufw_interactive() {
    local status_output="" status="" ports="" confirm="" rc=0

    if ! command -v "$UFW_BIN" >/dev/null 2>&1; then
        warning "$(ui firewall_not_installed)"
        pause_menu
        return
    fi
    status_output=$("$UFW_BIN" status numbered 2>/dev/null) || {
        error "$(ui firewall_port_operation_failed)"
        pause_menu
        return
    }
    status=$(printf '%s\n' "$status_output" | head -n1)

    case "$status" in
        "Status: active")
            warning "$(ui firewall_ufw_disable_warning)"
            read -r -p "$(ui firewall_ufw_confirm_disable) " confirm || return
            if [[ "$confirm" != DISABLE ]]; then
                info "$(ui no_changes)"
                pause_menu
                return
            fi
            if firewall_ufw_disable; then
                success "$(ui firewall_ufw_disable_success)"
            else
                rc=$?
                error "$(ui firewall_ufw_disable_failed) (code $rc)"
            fi
            ;;
        "Status: inactive")
            if ! ports=$(firewall_collect_ssh_ports); then
                error "$(ui firewall_ufw_ssh_detection_failed)"
                pause_menu
                return
            fi
            info "$(ui firewall_ufw_ssh_ports): $(paste -sd ', ' <<< "$ports")"
            warning "$(ui firewall_ufw_enable_warning)"
            read -r -p "$(ui firewall_ufw_confirm_enable) " confirm || return
            if [[ "$confirm" != ENABLE ]]; then
                info "$(ui no_changes)"
                pause_menu
                return
            fi
            if firewall_ufw_enable; then
                success "$(ui firewall_ufw_enable_success)"
                if [[ -n "$FIREWALL_UFW_SSH_RULES_ADDED" ]]; then
                    info "$(ui firewall_ufw_ssh_added): $FIREWALL_UFW_SSH_RULES_ADDED"
                fi
            else
                rc=$?
                case "$rc" in
                    2) error "$(ui firewall_ufw_ssh_detection_failed)" ;;
                    3) error "$(ui firewall_ufw_ssh_rule_failed)" ;;
                    *) error "$(ui firewall_ufw_enable_failed) (code $rc)" ;;
                esac
                if [[ -n "$FIREWALL_UFW_SSH_RULES_ADDED" ]]; then
                    warning "$(ui firewall_ufw_ssh_added): $FIREWALL_UFW_SSH_RULES_ADDED"
                fi
            fi
            ;;
        *)
            warning "$(ui firewall_port_operation_failed)"
            ;;
    esac
    pause_menu
}

firewall_settings_menu() {
    local choice="" state=""
    while true; do
        show_header
        screen_title firewall_title

        audit_reset
        firewall_audit_network
        firewall_audit_ufw
        firewall_audit_ping
        audit_print

        if state=$(ufw_icmp_rule_state "$UFW_BEFORE_RULES"); then
            :
        else
            state=""
        fi

        printf '\n'
        case "$FIREWALL_UFW_STATE" in
            active) menu_item 1 firewall_disable_ufw ;;
            inactive) menu_item 1 firewall_enable_ufw ;;
        esac
        menu_item 2 firewall_add_port
        menu_item 3 firewall_remove_port
        if [[ "$state" == enabled ]]; then
            menu_item 4 firewall_disable_ping
        elif [[ "$state" == disabled ]]; then
            menu_item 4 firewall_enable_ping
        fi
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) firewall_toggle_ufw_interactive ;;
            2) firewall_add_port_interactive ;;
            3) firewall_remove_port_interactive ;;
            4) firewall_toggle_ping_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
audit_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then audit_add WARN "UFW firewall" "Not installed"; return; fi
    local status
    status=$(ufw status 2>/dev/null | head -n1)
    if [[ "$status" == "Status: active" ]]; then
        audit_add OK "UFW firewall" "Active"
        local rules
        rules=$(ufw status 2>/dev/null | sed -n '2,8p' | paste -sd '; ' -)
        audit_add INFO "Firewall rules (sample)" "${rules:-No rules shown}"
    else
        audit_add WARN "UFW firewall" "${status:-Status unavailable}"
    fi
}

fail2ban_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' fail2ban 2>/dev/null | grep -q '^install ok installed'
}

fail2ban_service_active() {
    command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet fail2ban
}

audit_fail2ban() {
    local service_active=no config_output='' status='' jails='' jail_status='' banned_count='' banned_ips=''
    audit_add_section "$(ui fail2ban_audit_title)"
    if ! fail2ban_package_installed; then
        audit_add WARN "$(ui fail2ban_package_missing)" "$(ui fail2ban_not_installed)"
        return
    fi
    audit_add OK "$(ui fail2ban_package_installed)" "$(dpkg-query -W -f='${Version}' fail2ban 2>/dev/null || printf 'unknown')"
    if systemctl is-enabled --quiet fail2ban 2>/dev/null; then
        audit_add OK "Fail2Ban systemd" "Enabled at boot"
    else
        audit_add WARN "Fail2Ban systemd" "$(ui fail2ban_service_disabled)"
    fi
    if fail2ban_service_active; then
        service_active=yes
        audit_add OK "Fail2Ban service" "$(ui fail2ban_service_active)"
    else
        audit_add WARN "Fail2Ban service" "$(ui fail2ban_service_inactive)"
    fi
    if command -v fail2ban-client >/dev/null 2>&1; then
        if config_output=$(fail2ban-client -t 2>&1); then
            audit_add OK "$(ui fail2ban_label_config)" "$(ui fail2ban_config_valid)"
        else
            audit_add FAIL "Fail2Ban configuration" "$(ui fail2ban_config_invalid)"
            [[ -n "$config_output" ]] && audit_add INFO "Configuration diagnostic" "$(printf '%s' "$config_output" | tail -n 1)"
        fi
    else
        audit_add FAIL "Fail2Ban client" "fail2ban-client is unavailable"
    fi
    if [[ "$service_active" != yes ]]; then
        audit_add WARN "SSH jail" "$(ui fail2ban_jail_missing)"
        return
    fi
    if status=$(fail2ban-client status 2>/dev/null); then
        jails=$(sed -n 's/.*Jail list:[[:space:]]*//p' <<< "$status" | tr -d ' ')
        audit_add INFO "$(ui fail2ban_label_jails)" "${jails:-none}"
    else
        audit_add WARN "Fail2Ban status" "Could not read global status"
        return
    fi
    if jail_status=$(fail2ban-client status sshd 2>/dev/null); then
        banned_count=$(sed -n 's/.*Currently banned:[[:space:]]*//p' <<< "$jail_status" | head -n1 | tr -d ' ')
        banned_ips=$(sed -n 's/.*Banned IP list:[[:space:]]*//p' <<< "$jail_status" | head -n1)
        audit_add OK "SSH jail" "$(ui fail2ban_jail_enabled)"
        audit_add INFO "$(ui fail2ban_banned_count)" "${banned_count:-0}"
        audit_add INFO "$(ui fail2ban_currently_banned)" "${banned_ips:-$(ui fail2ban_banned_none)}"
    else
        audit_add WARN "SSH jail" "$(ui fail2ban_jail_missing)"
    fi
}


fail2ban_install_remove_interactive() {
    local answer='' rc=0
    if ! command -v apt-get >/dev/null 2>&1 || ! command -v systemctl >/dev/null 2>&1; then
        error "$(ui fail2ban_operation_failed)"
        pause_menu
        return
    fi
    if fail2ban_package_installed; then
        read -r -p "$(ui fail2ban_remove_confirm) " answer || { pause_menu; return; }
        if [[ "$answer" != DELETE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
        if DEBIAN_FRONTEND=noninteractive apt-get remove -y fail2ban && ! fail2ban_package_installed; then
            success "$(ui fail2ban_remove_done)"
            log_action "Fail2Ban removed; configuration preserved"
        else
            rc=$?
            error "$(ui fail2ban_operation_failed) (code $rc)"
        fi
    else
        read -r -p "$(ui fail2ban_install_confirm) " answer || { pause_menu; return; }
        if [[ "$answer" != INSTALL ]]; then info "$(ui no_changes)"; pause_menu; return; fi
        if DEBIAN_FRONTEND=noninteractive apt-get install -y fail2ban && systemctl enable --now fail2ban && fail2ban_service_active; then
            success "$(ui fail2ban_install_done)"
            log_action "Fail2Ban installed and enabled"
        else
            rc=$?
            error "$(ui fail2ban_operation_failed) (code $rc)"
        fi
    fi
    pause_menu
}

# The editor owns one late-loading jail.d drop-in. Existing jail.conf and
# administrator-managed files are never edited or removed.
FAIL2BAN_MANAGED_CONFIG="/etc/fail2ban/jail.d/99-server-security-script.local"
FAIL2BAN_BACKUP_DIR="/var/backups/fail2ban"
FAIL2BAN_EMAIL_CONFIG="${FAIL2BAN_EMAIL_CONFIG:-/etc/msmtp-fail2ban.conf}"
FAIL2BAN_EMAIL_SECRET="${FAIL2BAN_EMAIL_SECRET:-/etc/msmtp-fail2ban.pass}"
FAIL2BAN_EMAIL_BACKUP_DIR="${FAIL2BAN_EMAIL_BACKUP_DIR:-/var/backups/fail2ban/email}"

fail2ban_get_setting() {
    local key="$1" value='' dump=''
    if command -v fail2ban-client >/dev/null 2>&1 && fail2ban_service_active; then
        case "$key" in
            bantime|findtime|maxretry)
                value=$(fail2ban-client get sshd "$key" 2>/dev/null | head -n1) || value=''
                ;;
            backend|port)
                # Fail2Ban 1.0.x does not expose backend/port through "get".
                # Read the merged configuration dump instead of issuing
                # unsupported client commands (which print noisy errors).
                if dump=$(fail2ban-client -d 2>/dev/null); then
                    case "$key" in
                        backend)
                            if grep -F "'sshd'" <<< "$dump" | grep -Fq "'addjournalmatch'"; then
                                value=systemd
                            elif grep -F "'sshd'" <<< "$dump" | grep -Fq "'addlogpath'"; then
                                value=polling
                            fi
                            ;;
                        port)
                            value=$(grep -F "'sshd'" <<< "$dump" | grep -oE "'port', '[^']+'" | tail -n1 | sed -E "s/^'port', '([^']+)'$/\\1/")
                            ;;
                    esac
                fi
                ;;
        esac
    fi
    case "$key" in
        bantime) printf '%s\n' "${value:-600}" ;;
        findtime) printf '%s\n' "${value:-600}" ;;
        maxretry) printf '%s\n' "${value:-5}" ;;
        backend) printf '%s\n' "${value:-systemd}" ;;
        port) printf '%s\n' "${value:-ssh}" ;;
        *) return 1 ;;
    esac
}

fail2ban_validate_editor_values() {
    local bantime="$1" findtime="$2" maxretry="$3" backend="$4" port="$5"
    [[ "$bantime" =~ ^(-1|[1-9][0-9]*)$ ]] || return 1
    [[ "$findtime" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ "$maxretry" =~ ^[1-9][0-9]*$ ]] && (( maxretry <= 100 )) || return 1
    [[ "$backend" == systemd || "$backend" == auto || "$backend" == polling ]] || return 1
    [[ "$port" == ssh || "$port" =~ ^[1-9][0-9]{0,4}$ ]] || return 1
    if [[ "$port" =~ ^[0-9]+$ ]] && (( port > 65535 )); then return 1; fi
    return 0
}

fail2ban_apply_editor_config() {
    local bantime="$1" findtime="$2" maxretry="$3" backend="$4" port="$5"
    local target="$FAIL2BAN_MANAGED_CONFIG" backup_dir="$FAIL2BAN_BACKUP_DIR"
    local temp_file backup_file had_original=no service_was_active=no
    [[ "$EUID" -eq 0 ]] || return 1
    fail2ban_validate_editor_values "$bantime" "$findtime" "$maxretry" "$backend" "$port" || return 2
    install -d -m 0755 "$(dirname "$target")" "$backup_dir" || return 1
    temp_file=$(mktemp "$(dirname "$target")/.fail2ban-editor.XXXXXX") || return 1
    if [[ -e "$target" ]]; then
        had_original=yes
        backup_file="$backup_dir/jail.local.$(date '+%Y%m%d_%H%M%S').bak"
        cp -a -- "$target" "$backup_file" || { rm -f "$temp_file"; return 1; }
    fi
    if ! cat > "$temp_file" <<EOF
# Managed by Server Security Configuration Script.
# Local administrator changes should be made in a separate jail.d file.
[sshd]
enabled = true
bantime = $bantime
findtime = $findtime
maxretry = $maxretry
backend = $backend
port = $port
EOF
    then
        rm -f "$temp_file"
        return 1
    fi
    if ! chmod 0644 "$temp_file"; then
        rm -f "$temp_file"
        return 1
    fi
    if ! chown root:root "$temp_file"; then
        rm -f "$temp_file"
        return 1
    fi
    mv -f -- "$temp_file" "$target" || { rm -f "$temp_file"; return 1; }
    if ! fail2ban-client -t >/dev/null 2>&1; then
        if [[ "$had_original" == yes ]]; then cp -a -- "$backup_file" "$target"
        else rm -f -- "$target"; fi
        fail2ban-client -t >/dev/null 2>&1 || true
        return 3
    fi
    if fail2ban_service_active; then
        service_was_active=yes
        if ! systemctl restart fail2ban || ! fail2ban_service_active; then
            if [[ "$had_original" == yes ]]; then cp -a -- "$backup_file" "$target"
            else rm -f -- "$target"; fi
            systemctl restart fail2ban >/dev/null 2>&1 || true
            return 4
        fi
    fi
    [[ "$had_original" != yes ]] || info "$(ui fail2ban_config_backup): $backup_file"
    if [[ "$service_was_active" == yes ]]; then
        success "$(ui fail2ban_config_apply_success)"
    else
        info "$(ui fail2ban_config_apply_inactive)"
    fi
    log_action "Fail2Ban SSH jail settings updated"
    return 0
}

fail2ban_edit_setting_interactive() {
    local key="$1" answer='' bantime findtime maxretry backend port current
    bantime=$(fail2ban_get_setting bantime)
    findtime=$(fail2ban_get_setting findtime)
    maxretry=$(fail2ban_get_setting maxretry)
    backend=$(fail2ban_get_setting backend)
    port=$(fail2ban_get_setting port)
    case "$key" in
        bantime) current="$bantime"; read -r -p "$(ui fail2ban_setting_bantime) [$current]: " answer || return 1; [[ -z "$answer" ]] || bantime="$answer" ;;
        findtime) current="$findtime"; read -r -p "$(ui fail2ban_setting_findtime) [$current]: " answer || return 1; [[ -z "$answer" ]] || findtime="$answer" ;;
        maxretry) current="$maxretry"; read -r -p "$(ui fail2ban_setting_maxretry) [$current]: " answer || return 1; [[ -z "$answer" ]] || maxretry="$answer" ;;
        backend) current="$backend"; read -r -p "$(ui fail2ban_setting_backend) [$current]: " answer || return 1; [[ -z "$answer" ]] || backend="$answer" ;;
        port) current="$port"; read -r -p "$(ui fail2ban_setting_port) [$current]: " answer || return 1; [[ -z "$answer" ]] || port="$answer" ;;
        *) return 2 ;;
    esac
    if ! fail2ban_validate_editor_values "$bantime" "$findtime" "$maxretry" "$backend" "$port"; then
        error "$(ui fail2ban_setting_invalid)"
        return 2
    fi
    if ! fail2ban_apply_editor_config "$bantime" "$findtime" "$maxretry" "$backend" "$port"; then
        error "$(ui fail2ban_config_apply_failed)"
        return 3
    fi
    return 0
}

fail2ban_settings_screen() {
    local choice=''
    if ! fail2ban_package_installed; then
        show_header
        screen_title fail2ban_menu_settings
        warning "$(ui fail2ban_not_installed)"
        pause_menu
        return
    fi
    while true; do
        show_header
        screen_title fail2ban_menu_settings
        info "$(ui fail2ban_current_values)"
        printf '  bantime:  %s\n  findtime: %s\n  maxretry: %s\n  backend:  %s\n  port:     %s\n\n' \
            "$(fail2ban_get_setting bantime)" "$(fail2ban_get_setting findtime)" \
            "$(fail2ban_get_setting maxretry)" "$(fail2ban_get_setting backend)" "$(fail2ban_get_setting port)"
        menu_item 1 fail2ban_edit_bantime
        menu_item 2 fail2ban_edit_findtime
        menu_item 3 fail2ban_edit_maxretry
        menu_item 4 fail2ban_edit_backend
        menu_item 5 fail2ban_edit_port
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_edit_setting_interactive bantime; pause_menu ;;
            2) fail2ban_edit_setting_interactive findtime; pause_menu ;;
            3) fail2ban_edit_setting_interactive maxretry; pause_menu ;;
            4) fail2ban_edit_setting_interactive backend; pause_menu ;;
            5) fail2ban_edit_setting_interactive port; pause_menu ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
fail2ban_email_validate_values() {
    local host="$1" port="$2" tls_mode="$3" sender="$4" recipient="$5" auth="$6" username="$7" password="$8"
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$ || "$host" =~ ^[A-Za-z0-9]$ ]] || return 1
    [[ "$host" != *..* ]] || return 1
    [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    [[ "$tls_mode" == starttls || "$tls_mode" == tls || "$tls_mode" == none ]] || return 1
    [[ "$sender" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || return 1
    [[ "$recipient" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || return 1
    [[ "$auth" == yes || "$auth" == no ]] || return 1
    if [[ "$auth" == yes ]]; then
        [[ -n "$username" && "$username" != *[

fail2ban_menu() {
    local choice=''
    while true; do
        show_header
        screen_title fail2ban_title
        audit_reset
        audit_fail2ban
        audit_print
        printf '\n'
        if fail2ban_package_installed; then menu_item 1 fail2ban_menu_remove
        else menu_item 1 fail2ban_menu_install; fi
        menu_item 2 fail2ban_menu_settings
        menu_item 3 fail2ban_menu_email
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_install_remove_interactive ;;
            2) fail2ban_settings_screen ;;
            3) fail2ban_email_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

# Automatic APT security updates, compatible with xPROMSx/3x-ui-auto-nginx.
# xPROMSx owns 99zz-3x-ui-auto-nginx and its timer drop-ins. This file sorts
# after that APT policy and overrides only explicit user choices.
APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"
APT_UPDATES_MANAGED_MARKER="// Managed by Server Security Configuration Script. Do not edit by hand."
APT_UPDATES_TEST_MODE=no
APT_UPDATES_TIMER_UNITS=(apt-daily.timer apt-daily-upgrade.timer)
APT_UPDATES_WORKER_UNITS=(apt-daily.service apt-daily-upgrade.service unattended-upgrades.service)
APT_UPDATES_LAST_BACKUP=""
APT_UPDATES_LAST_TARGET=""
APT_UPDATES_PREVIOUS_EXISTS=no
APT_UPDATES_PREVIOUS_ENABLE=""
APT_UPDATES_PREVIOUS_LISTS=""
APT_UPDATES_PREVIOUS_UPGRADES=""
APT_UPDATES_PREVIOUS_REBOOT=""
APT_UPDATES_PREVIOUS_WITH_USERS=""
APT_UPDATES_PREVIOUS_REBOOT_TIME=""
APT_UPDATES_TIMER_ENABLED=()
APT_UPDATES_TIMER_ACTIVE=()
APT_UPDATES_MASKED_STATES=()

apt_updates_config_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_CONFIG_DIR"
    else printf '%s\n' "/etc/apt/apt.conf.d"; fi
}

apt_updates_backup_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_BACKUP_DIR"
    else printf '%s\n' "/var/backups/apt"; fi
}

apt_updates_require_root() {
    [[ "$EUID" -eq 0 || "$APT_UPDATES_TEST_MODE" == yes ]]
}

apt_updates_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q '^install ok installed$'
}

# Return codes: 0=clear, 1=busy, 2=unable to inspect.
apt_updates_locks_clear() {
    local lock_path rc process
    if command -v fuser >/dev/null 2>&1; then
        if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then
            for lock_path in \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock-frontend" \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-lists.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-archives.lock"; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        else
            for lock_path in \
                /var/lib/dpkg/lock-frontend \
                /var/lib/dpkg/lock \
                /var/lib/apt/lists/lock \
                /var/cache/apt/archives/lock; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        fi
        return 0
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    for process in apt apt-get dpkg unattended-upgrade; do
        if pgrep -x "$process" >/dev/null 2>&1; then return 1; else rc=$?; fi
        (( rc == 1 )) || return 2
    done
    return 0
}

apt_updates_read_config_value() {
    local key="$1" fallback="$2" dump value
    command -v apt-config >/dev/null 2>&1 || return 1
    dump=$(apt-config dump 2>/dev/null) || return 1
    value=$(awk -v key="$key" '
        $1 == key { value=$2; gsub(/[";]/, "", value) }
        END { if (value != "") print value }
    ' <<< "$dump")
    if [[ -n "$value" ]]; then printf '%s\n' "$value"; else printf '%s\n' "$fallback"; fi
}

apt_updates_capture_policy() {
    APT_UPDATES_PREVIOUS_ENABLE=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    APT_UPDATES_PREVIOUS_LISTS=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    APT_UPDATES_PREVIOUS_UPGRADES=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    APT_UPDATES_PREVIOUS_WITH_USERS=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT_TIME=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
}

apt_updates_periodic_config_is() {
    local expected="$1" enable lists upgrades
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    [[ "$enable" == "$expected" && "$lists" == "$expected" && "$upgrades" == "$expected" ]]
}

apt_updates_reboot_config_is() {
    local expected="$1" current
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    [[ "$current" == "$expected" ]]
}

apt_updates_policy_matches_previous() {
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$APT_UPDATES_PREVIOUS_ENABLE" &&
       "$lists" == "$APT_UPDATES_PREVIOUS_LISTS" &&
       "$upgrades" == "$APT_UPDATES_PREVIOUS_UPGRADES" &&
       "$reboot" == "$APT_UPDATES_PREVIOUS_REBOOT" &&
       "$with_users" == "$APT_UPDATES_PREVIOUS_WITH_USERS" &&
       "$reboot_time" == "$APT_UPDATES_PREVIOUS_REBOOT_TIME" ]]
}

apt_updates_timer_state() {
    local timer="$1" enabled="" active=""
    command -v systemctl >/dev/null 2>&1 || { printf 'unavailable'; return 1; }
    enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
    active=$(systemctl is-active "$timer" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=unknown
    [[ -n "$active" ]] || active=unknown
    printf '%s/%s' "$enabled" "$active"
}

apt_updates_timer_details() {
    local timer="$1" raw calendars random_delay accuracy persistent calendar_text delay_text accuracy_text persistent_text
    command -v systemctl >/dev/null 2>&1 || { ui updates_timer_not_configured; return 0; }
    raw=$(LC_ALL=C systemctl show "$timer" -p TimersCalendar -p RandomizedDelayUSec -p AccuracyUSec -p Persistent 2>/dev/null) || {
        ui updates_timer_not_configured
        return 0
    }

    calendars=$(grep -oE 'OnCalendar=[^;}]*' <<< "$raw" | sed 's/^OnCalendar=//' | paste -sd ',' - | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$calendars" ]] || calendars=$(sed -n 's/^TimersCalendar=//p' <<< "$raw" | tr '{};' ' ' | xargs 2>/dev/null)
    [[ -n "$calendars" ]] || calendars=unknown
    random_delay=$(sed -n 's/^RandomizedDelayUSec=//p' <<< "$raw" | tail -n1)
    accuracy=$(sed -n 's/^AccuracyUSec=//p' <<< "$raw" | tail -n1)
    persistent=$(sed -n 's/^Persistent=//p' <<< "$raw" | tail -n1)

    calendar_text="$calendars"
    if [[ "$calendars" =~ ^\*-[*]-[*][[:space:]]([0-9]{2}:[0-9]{2}(:[0-9]{2})?)$ ]]; then
        calendar_text="$(ui updates_schedule_daily) ${BASH_REMATCH[1]}"
    fi
    case "$random_delay" in
        0|0us|0s|"") delay_text="$(ui updates_schedule_no_delay)" ;;
        *) delay_text="$random_delay" ;;
    esac
    case "$accuracy" in
        1min) accuracy_text="$(ui updates_schedule_one_minute)" ;;
        0|0us|0s|"") accuracy_text="$(ui updates_schedule_default)" ;;
        *) accuracy_text="$accuracy" ;;
    esac
    case "$persistent" in
        yes) persistent_text="$(ui updates_schedule_catch_up_yes)" ;;
        no) persistent_text="$(ui updates_schedule_catch_up_no)" ;;
        *) persistent_text="$(ui updates_schedule_unknown)" ;;
    esac
    printf '%s; %s: %s; %s: %s; %s: %s' \
        "$calendar_text" "$(ui updates_schedule_delay)" "$delay_text" \
        "$(ui updates_schedule_accuracy)" "$accuracy_text" \
        "$(ui updates_schedule_missed)" "$persistent_text"
}

apt_updates_snapshot_timer_states() {
    local timer enabled active
    APT_UPDATES_TIMER_ENABLED=()
    APT_UPDATES_TIMER_ACTIVE=()
    command -v systemctl >/dev/null 2>&1 || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        systemctl cat "$timer" >/dev/null 2>&1 || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ -n "$enabled" ]] || enabled=unknown
        [[ -n "$active" ]] || active=unknown
        case "$enabled" in enabled|enabled-runtime|disabled|masked|masked-runtime|static|indirect) ;; *) return 1 ;; esac
        case "$active" in active|inactive|failed) ;; *) return 1 ;; esac
        APT_UPDATES_TIMER_ENABLED+=("$enabled")
        APT_UPDATES_TIMER_ACTIVE+=("$active")
    done
    return 0
}

apt_updates_unmask_apt_units() {
    local unit state retry
    APT_UPDATES_MASKED_STATES=()
    for unit in "${APT_UPDATES_TIMER_UNITS[@]}" "${APT_UPDATES_WORKER_UNITS[@]}"; do
        retry=0
        while (( retry < 2 )); do
            retry=$((retry + 1))
            state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
            case "$state" in
                masked)
                    systemctl unmask "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked")
                    ;;
                masked-runtime)
                    systemctl unmask --runtime "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked-runtime")
                    ;;
                enabled|enabled-runtime|disabled|static|indirect|not-found|"") break ;;
                *) return 1 ;;
            esac
        done
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" != masked && "$state" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_masks() {
    local i item unit mask state failed=no
    for ((i=${#APT_UPDATES_MASKED_STATES[@]}-1; i>=0; i--)); do
        item="${APT_UPDATES_MASKED_STATES[i]}"
        unit="${item%%|*}"
        mask="${item#*|}"
        case "$mask" in
            masked) systemctl mask "$unit" || failed=yes ;;
            masked-runtime) systemctl mask --runtime "$unit" || failed=yes ;;
            *) failed=yes ;;
        esac
    done
    local -A original_mask_by_unit=()
    for item in "${APT_UPDATES_MASKED_STATES[@]}"; do
        unit="${item%%|*}"
        mask="${item#*|}"
        [[ -n "${original_mask_by_unit[$unit]+x}" ]] || original_mask_by_unit["$unit"]="$mask"
    done
    for unit in "${!original_mask_by_unit[@]}"; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" == "${original_mask_by_unit[$unit]}" ]] || failed=yes
    done
    [[ "$failed" == no ]]
}

apt_updates_enable_timers() {
    local timer unit enabled active load_state
    systemctl enable --now "${APT_UPDATES_TIMER_UNITS[@]}" || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null) || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null) || return 1
        [[ "$enabled" == enabled || "$enabled" == enabled-runtime ]] || return 1
        [[ "$active" == active ]] || return 1
    done
    for unit in "${APT_UPDATES_WORKER_UNITS[@]}"; do
        load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || return 1
        [[ "$load_state" == loaded ]] || return 1
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$enabled" != masked && "$enabled" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_disable_timers() {
    local timer enabled active
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        case "$enabled" in masked|masked-runtime) continue ;; enabled|enabled-runtime|disabled|static|indirect) ;; *) return 1 ;; esac
        systemctl disable --now "$timer" || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ "$active" == inactive ]] || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == masked || "$enabled" == masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_timer_states() {
    local i timer old_enabled old_active enabled active failed=no
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        case "$old_enabled" in
            masked|masked-runtime) continue ;;
            enabled) systemctl enable "$timer" || failed=yes ;;
            enabled-runtime)
                systemctl disable "$timer" >/dev/null 2>&1 || true
                systemctl enable --runtime "$timer" || failed=yes
                ;;
            disabled) systemctl disable "$timer" >/dev/null 2>&1 || true ;;
            static|indirect) ;;
            *) failed=yes ;;
        esac
        if [[ "$old_active" == active ]]; then systemctl start "$timer" || failed=yes
        else systemctl stop "$timer" >/dev/null 2>&1 || true
        fi
    done
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        if [[ "$old_enabled" != masked && "$old_enabled" != masked-runtime &&
              "$old_enabled" != static && "$old_enabled" != indirect && "$enabled" != "$old_enabled" ]]; then failed=yes; fi
        if [[ "$old_active" == active && "$active" != active ]]; then failed=yes; fi
        if [[ "$old_active" != active && "$active" == active ]]; then failed=yes; fi
    done
    [[ "$failed" == no ]]
}

apt_updates_prepare_backup_directory() {
    local backup_dir="$1" parent="" owner="" mode="" parent_owner="" parent_mode=""
    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(realpath -e -- "$parent" 2>/dev/null)" == "$parent" ]] || return 1
    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$parent_mode & 0022) == 0 )) || return 1
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then install -d -m 0700 -- "$backup_dir" || return 1; fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$mode" == 700 ]] || return 1
}

apt_updates_create_backup() {
    local source="$1" backup_dir="" backup_file="" backup_gid=""
    backup_dir=$(apt_updates_backup_directory) || return 1
    apt_updates_prepare_backup_directory "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "99zzz-server-security-script-auto-upgrades-" ".bak") || return 1
    if ! cp -a -- "$source" "$backup_file"; then rm -f -- "$backup_file"; return 1; fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    APT_UPDATES_LAST_BACKUP="$backup_file"
}

apt_updates_restore_policy() {
    local target="$1" previous_exists="$2" backup="$3" config_dir="" tmp=""
    config_dir=$(apt_updates_config_directory) || return 1
    if [[ "$previous_exists" == yes ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] || return 1
        tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.restore.XXXXXX") || return 1
        if ! cp -a -- "$backup" "$tmp"; then rm -f -- "$tmp"; return 1; fi
        mv -fT -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$target" || return 1
    fi
    apt_updates_policy_matches_previous
}

# update_mode: enable|disable|keep; reboot_mode: enable|disable|keep.
apt_updates_write_policy() {
    local update_mode="$1" reboot_mode="$2" config_dir="" target="" dir_owner="" dir_gid="" dir_mode=""
    local target_owner="" target_mode="" target_links="" tmp="" previous_exists=no value
    local expected_enable="" expected_lists="" expected_upgrades="" expected_reboot="" expected_with_users="" expected_reboot_time=""
    APT_UPDATES_LAST_BACKUP=""
    APT_UPDATES_LAST_TARGET=""
    APT_UPDATES_PREVIOUS_EXISTS=no
    apt_updates_capture_policy || return 1

    case "$update_mode" in
        enable) expected_enable=1; expected_lists=1; expected_upgrades=1 ;;
        disable) expected_enable=0; expected_lists=0; expected_upgrades=0 ;;
        keep)
            expected_enable="$APT_UPDATES_PREVIOUS_ENABLE"
            expected_lists="$APT_UPDATES_PREVIOUS_LISTS"
            expected_upgrades="$APT_UPDATES_PREVIOUS_UPGRADES"
            ;;
        *) return 1 ;;
    esac
    case "$reboot_mode" in
        enable)
            expected_reboot=true
            expected_with_users=true
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            if [[ "$expected_reboot_time" == unset || "$expected_reboot_time" == now ]]; then expected_reboot_time=04:38; fi
            ;;
        disable)
            expected_reboot=false
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        keep)
            expected_reboot="$APT_UPDATES_PREVIOUS_REBOOT"
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        *) return 1 ;;
    esac
    for value in "$expected_enable" "$expected_lists" "$expected_upgrades"; do
        [[ "$value" == unset || "$value" == 0 || "$value" == 1 ]] || return 1
    done
    for value in "$expected_reboot" "$expected_with_users"; do
        [[ "$value" == unset || "$value" == true || "$value" == false ]] || return 1
    done
    if [[ "$expected_reboot_time" != unset ]]; then
        [[ "$expected_reboot_time" == now || "$expected_reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ || "$expected_reboot_time" =~ ^\+[0-9]+$ ]] || return 1
    fi

    command -v apt-config >/dev/null 2>&1 || return 1
    config_dir=$(apt_updates_config_directory) || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    [[ "$(realpath -e -- "$config_dir" 2>/dev/null)" == "$config_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    dir_gid=$(stat -c '%g' -- "$config_dir" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    target="$config_dir/$APT_UPDATES_MANAGED_FILENAME"
    [[ ! -L "$target" ]] || return 1
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || return 1
        grep -Fqx -- "$APT_UPDATES_MANAGED_MARKER" "$target" || return 2
        target_owner=$(stat -c '%u' -- "$target" 2>/dev/null) || return 1
        [[ "$target_owner" == "$EUID" ]] || return 1
        target_mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
        [[ "$target_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$target_mode & 0022) == 0 )) || return 1
        target_links=$(stat -c '%h' -- "$target" 2>/dev/null) || return 1
        [[ "$target_links" == 1 ]] || return 1
        apt_updates_create_backup "$target" || return 3
        previous_exists=yes
    fi

    tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.tmp.XXXXXX") || return 1
    if ! {
        printf '%s\n' "$APT_UPDATES_MANAGED_MARKER"
        printf '%s\n' '// This drop-in intentionally sorts after xPROMSx 99zz-3x-ui-auto-nginx.'
        [[ "$expected_enable" == unset ]] || printf 'APT::Periodic::Enable "%s";\n' "$expected_enable"
        [[ "$expected_lists" == unset ]] || printf 'APT::Periodic::Update-Package-Lists "%s";\n' "$expected_lists"
        [[ "$expected_upgrades" == unset ]] || printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$expected_upgrades"
        [[ "$expected_reboot" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot "%s";\n' "$expected_reboot"
        [[ "$expected_with_users" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-WithUsers "%s";\n' "$expected_with_users"
        [[ "$expected_reboot_time" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$expected_reboot_time"
    } > "$tmp"; then rm -f -- "$tmp"; return 1; fi
    if ! chmod 0644 -- "$tmp" || ! chown "$EUID:$dir_gid" -- "$tmp" || ! mv -fT -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    APT_UPDATES_LAST_TARGET="$target"
    APT_UPDATES_PREVIOUS_EXISTS="$previous_exists"
    if ! apt_updates_policy_expectations_match "$expected_enable" "$expected_lists" "$expected_upgrades" \
        "$expected_reboot" "$expected_with_users" "$expected_reboot_time"; then
        apt_updates_restore_policy "$target" "$previous_exists" "$APT_UPDATES_LAST_BACKUP" || true
        return 4
    fi
    return 0
}

apt_updates_policy_expectations_match() {
    local expected_enable="$1" expected_lists="$2" expected_upgrades="$3"
    local expected_reboot="$4" expected_with_users="$5" expected_reboot_time="$6"
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$expected_enable" && "$lists" == "$expected_lists" &&
       "$upgrades" == "$expected_upgrades" && "$reboot" == "$expected_reboot" &&
       "$with_users" == "$expected_with_users" && "$reboot_time" == "$expected_reboot_time" ]]
}

apt_updates_install_package() {
    local rc=0
    apt_updates_package_installed && return 0
    command -v apt-get >/dev/null 2>&1 || return 3
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get update || return 4
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get install -y --no-install-recommends unattended-upgrades || return 5
    apt_updates_package_installed || return 6
    return 0
}

apt_updates_rollback_timer_change() {
    local target="$1" previous_exists="$2" backup="$3" failed=no
    if [[ -n "$target" ]]; then apt_updates_restore_policy "$target" "$previous_exists" "$backup" || failed=yes; fi
    apt_updates_restore_timer_states || failed=yes
    apt_updates_restore_masks || failed=yes
    [[ "$failed" == no ]]
}

apt_updates_enable() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_install_package; then :; else rc=$?; return "$((10 + rc))"; fi
    apt_updates_snapshot_timer_states || return 4
    apt_updates_unmask_apt_units || {
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return 5
    }
    if apt_updates_write_policy enable keep; then :; else
        rc=$?
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return "$((20 + rc))"
    fi
    if ! apt_updates_enable_timers; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 30
    fi
    if ! apt_updates_periodic_config_is 1; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 32
    fi
    return 0
}

apt_updates_disable() {
    local rc=0 rollback_failed=no
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    apt_updates_snapshot_timer_states || return 4
    if apt_updates_write_policy disable keep; then :; else
        rc=$?
        return "$((10 + rc))"
    fi
    if ! apt_updates_disable_timers || ! apt_updates_periodic_config_is 0; then
        apt_updates_restore_policy "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || rollback_failed=yes
        apt_updates_restore_timer_states || rollback_failed=yes
        [[ "$rollback_failed" == no ]] || return 31
        return 30
    fi
    return 0
}

apt_updates_set_reboot() {
    local mode="$1" rc=0 expected
    apt_updates_require_root || return 1
    case "$mode" in enable|disable) ;; *) return 1 ;; esac
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_write_policy keep "$mode"; then
        [[ "$mode" == enable ]] && expected=true || expected=false
        apt_updates_reboot_config_is "$expected"
    else
        rc=$?
        return "$((10 + rc))"
    fi
}

apt_updates_dry_run() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_package_installed || return 2
    command -v unattended-upgrade >/dev/null 2>&1 || return 2
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 3 ;; *) return 4 ;; esac
    unattended-upgrade --dry-run -v
}

apt_updates_timezone() {
    local timezone=""
    if command -v timedatectl >/dev/null 2>&1; then timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true); fi
    if [[ -z "$timezone" && -r /etc/timezone ]]; then read -r timezone < /etc/timezone || true; fi
    printf '%s\n' "${timezone:-unknown}"
}

apt_updates_add_audit_rows() {
    local enable="unset" lists="unset" upgrades="unset" reboot="false"
    local reboot_time="now" with_users="true" timezone="" timer_state="" timer_details=""
    local i timer label
    if apt_updates_package_installed; then audit_add OK "Automatic updates package" "unattended-upgrades installed"
    else audit_add WARN "Automatic updates package" "unattended-upgrades not installed"; fi
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset 2>/dev/null || printf 'unset')
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset 2>/dev/null || printf 'unset')
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset 2>/dev/null || printf 'unset')
    if [[ "$enable" == 0 || "$lists" == 0 || "$upgrades" == 0 ]]; then
        audit_add WARN "APT periodic policy" "$(ui updates_policy_disabled)"
    elif [[ "$lists" == 1 && "$upgrades" == 1 ]]; then
        audit_add OK "APT periodic policy" "$(ui updates_policy_enabled)"
    else
        audit_add INFO "APT periodic policy" "$(ui updates_policy_partial)"
    fi

    audit_add_section "$(ui updates_section_timers)"
    for i in "${!APT_UPDATES_TIMER_UNITS[@]}"; do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        if [[ "$timer" == apt-daily.timer ]]; then label="APT package-list timer"; else label="APT security-upgrade timer"; fi
        timer_state=$(apt_updates_timer_state "$timer" 2>/dev/null || printf 'unknown/unknown')
        if [[ "$timer_state" == enabled/active ]]; then audit_add OK "$label" "$timer_state"
        else audit_add WARN "$label" "$timer_state"; fi
        timer_details=$(apt_updates_timer_details "$timer" 2>/dev/null || printf 'Not configured')
        audit_add INFO "APT timer schedule" "$timer: $timer_details"
    done

    audit_add_section "$(ui updates_section_reboot)"
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'unknown')
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time now 2>/dev/null || printf 'unknown')
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers true 2>/dev/null || printf 'unknown')
    timezone=$(apt_updates_timezone)
    if [[ "$reboot" == true ]]; then audit_add WARN "Automatic reboot" "Enabled"
    elif [[ "$reboot" == false ]]; then audit_add OK "Automatic reboot" "Disabled"
    else audit_add WARN "Automatic reboot" "Unknown"; fi
    audit_add INFO "Reboot time" "$reboot_time (VPS local time)"
    if [[ "$with_users" == true ]]; then audit_add WARN "Reboot with logged-in users" "Yes; active sessions may be interrupted"
    elif [[ "$with_users" == false ]]; then audit_add INFO "Reboot with logged-in users" "No; active sessions are considered"
    else audit_add INFO "Reboot with logged-in users" "$with_users"; fi
    audit_add INFO "VPS time zone" "$timezone"
    audit_add INFO "Update origins" "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved"
}

apt_updates_show_status() {
    audit_reset
    audit_add_section "$(ui updates_section_apt)"
    apt_updates_add_audit_rows
    audit_print
}

apt_updates_enable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_enable_warning)"
    read -r -p "$(ui updates_confirm_enable) " confirm || return
    if [[ "$confirm" != ENABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_enable; then
        success "$(ui updates_enable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2|12) error "$(ui updates_lock_busy)" ;;
            3|13) error "$(ui updates_lock_check_failed)" ;;
            4|5) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31|32) error "$(ui updates_config_verify_failed)" ;;
            14|15|16) error "$(ui updates_package_install_failed)" ;;
            21) error "$(ui updates_config_unsafe)" ;;
            22) error "$(ui updates_config_unmanaged)" ;;
            23) error "$(ui updates_enable_failed)" ;;
            24) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_disable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_disable_warning)"
    read -r -p "$(ui updates_confirm_disable) " confirm || return
    if [[ "$confirm" != DISABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_disable; then
        success "$(ui updates_disable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            4) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_disable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_toggle_reboot_interactive() {
    local current="" mode="" confirm="" rc=0
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
    if [[ "$current" == true ]]; then
        mode=disable
        warning "$(ui updates_reboot_disable_warning)"
        read -r -p "$(ui updates_confirm_reboot_disable) " confirm || return
        [[ "$confirm" == DISABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    else
        mode=enable
        warning "$(ui updates_reboot_enable_warning)"
        read -r -p "$(ui updates_confirm_reboot_enable) " confirm || return
        [[ "$confirm" == ENABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    fi
    if apt_updates_set_reboot "$mode"; then
        if [[ "$mode" == enable ]]; then success "$(ui updates_reboot_enable_success)"
        else success "$(ui updates_reboot_disable_success)"; fi
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

apt_updates_dry_run_interactive() {
    local rc=0
    if ! apt_updates_package_installed; then error "$(ui updates_dryrun_missing)"
    else
        info "$(ui updates_dryrun_start)"
        if apt_updates_dry_run; then success "$(ui updates_dryrun_success)"
        else
            rc=$?
            case "$rc" in 3) error "$(ui updates_lock_busy)" ;; 4) error "$(ui updates_lock_check_failed)" ;; *) error "$(ui updates_dryrun_failed) (code $rc)" ;; esac
        fi
    fi
    pause_menu
}

apt_updates_menu() {
    local choice="" reboot_state="false" updates_action="enable"
    while true; do
        show_header
        screen_title updates_title
        apt_updates_show_status
        reboot_state=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
        printf '\n'
        if apt_updates_periodic_config_is 1; then
            updates_action=disable
            menu_item 1 updates_menu_updates_disable
        else
            updates_action=enable
            menu_item 1 updates_menu_updates_enable
        fi
        if [[ "$reboot_state" == true ]]; then menu_item 2 updates_menu_reboot_disable
        else menu_item 2 updates_menu_reboot_enable; fi
        menu_item 3 updates_menu_3
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1)
                if [[ "$updates_action" == enable ]]; then apt_updates_enable_interactive
                else apt_updates_disable_interactive; fi
                ;;
            2) apt_updates_toggle_reboot_interactive ;;
            3) apt_updates_dry_run_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_updates() {
    apt_updates_add_audit_rows
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b\n\n' "$CYAN$(ui system_audit_title)$NC"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        screen_title main_title
        menu_item 1 main_1
        menu_item 2 main_2
        menu_item 3 main_3
        menu_item 4 main_4
        menu_item 5 main_5
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || exit 0
        case "$choice" in
            1) audit_basic ;;
            2) ssh_configuration_menu ;;
            3) firewall_settings_menu ;;
            4) apt_updates_menu ;;
            5) fail2ban_menu ;;
            0) log_action 'Exited'; printf '\n'; success "$(ui exit_done)"; exit 0 ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    select_language
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    check_os
    initialize
    main_menu
fi
\r\n\t ']* ]] || return 1
        [[ -n "$password" && "$password" != *

fail2ban_menu() {
    local choice=''
    while true; do
        show_header
        screen_title fail2ban_title
        audit_reset
        audit_fail2ban
        audit_print
        printf '\n'
        if fail2ban_package_installed; then menu_item 1 fail2ban_menu_remove
        else menu_item 1 fail2ban_menu_install; fi
        menu_item 2 fail2ban_menu_settings
        menu_item 3 fail2ban_menu_email
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_install_remove_interactive ;;
            2) fail2ban_settings_screen ;;
            3) fail2ban_email_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

# Automatic APT security updates, compatible with xPROMSx/3x-ui-auto-nginx.
# xPROMSx owns 99zz-3x-ui-auto-nginx and its timer drop-ins. This file sorts
# after that APT policy and overrides only explicit user choices.
APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"
APT_UPDATES_MANAGED_MARKER="// Managed by Server Security Configuration Script. Do not edit by hand."
APT_UPDATES_TEST_MODE=no
APT_UPDATES_TIMER_UNITS=(apt-daily.timer apt-daily-upgrade.timer)
APT_UPDATES_WORKER_UNITS=(apt-daily.service apt-daily-upgrade.service unattended-upgrades.service)
APT_UPDATES_LAST_BACKUP=""
APT_UPDATES_LAST_TARGET=""
APT_UPDATES_PREVIOUS_EXISTS=no
APT_UPDATES_PREVIOUS_ENABLE=""
APT_UPDATES_PREVIOUS_LISTS=""
APT_UPDATES_PREVIOUS_UPGRADES=""
APT_UPDATES_PREVIOUS_REBOOT=""
APT_UPDATES_PREVIOUS_WITH_USERS=""
APT_UPDATES_PREVIOUS_REBOOT_TIME=""
APT_UPDATES_TIMER_ENABLED=()
APT_UPDATES_TIMER_ACTIVE=()
APT_UPDATES_MASKED_STATES=()

apt_updates_config_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_CONFIG_DIR"
    else printf '%s\n' "/etc/apt/apt.conf.d"; fi
}

apt_updates_backup_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_BACKUP_DIR"
    else printf '%s\n' "/var/backups/apt"; fi
}

apt_updates_require_root() {
    [[ "$EUID" -eq 0 || "$APT_UPDATES_TEST_MODE" == yes ]]
}

apt_updates_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q '^install ok installed$'
}

# Return codes: 0=clear, 1=busy, 2=unable to inspect.
apt_updates_locks_clear() {
    local lock_path rc process
    if command -v fuser >/dev/null 2>&1; then
        if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then
            for lock_path in \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock-frontend" \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-lists.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-archives.lock"; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        else
            for lock_path in \
                /var/lib/dpkg/lock-frontend \
                /var/lib/dpkg/lock \
                /var/lib/apt/lists/lock \
                /var/cache/apt/archives/lock; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        fi
        return 0
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    for process in apt apt-get dpkg unattended-upgrade; do
        if pgrep -x "$process" >/dev/null 2>&1; then return 1; else rc=$?; fi
        (( rc == 1 )) || return 2
    done
    return 0
}

apt_updates_read_config_value() {
    local key="$1" fallback="$2" dump value
    command -v apt-config >/dev/null 2>&1 || return 1
    dump=$(apt-config dump 2>/dev/null) || return 1
    value=$(awk -v key="$key" '
        $1 == key { value=$2; gsub(/[";]/, "", value) }
        END { if (value != "") print value }
    ' <<< "$dump")
    if [[ -n "$value" ]]; then printf '%s\n' "$value"; else printf '%s\n' "$fallback"; fi
}

apt_updates_capture_policy() {
    APT_UPDATES_PREVIOUS_ENABLE=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    APT_UPDATES_PREVIOUS_LISTS=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    APT_UPDATES_PREVIOUS_UPGRADES=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    APT_UPDATES_PREVIOUS_WITH_USERS=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT_TIME=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
}

apt_updates_periodic_config_is() {
    local expected="$1" enable lists upgrades
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    [[ "$enable" == "$expected" && "$lists" == "$expected" && "$upgrades" == "$expected" ]]
}

apt_updates_reboot_config_is() {
    local expected="$1" current
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    [[ "$current" == "$expected" ]]
}

apt_updates_policy_matches_previous() {
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$APT_UPDATES_PREVIOUS_ENABLE" &&
       "$lists" == "$APT_UPDATES_PREVIOUS_LISTS" &&
       "$upgrades" == "$APT_UPDATES_PREVIOUS_UPGRADES" &&
       "$reboot" == "$APT_UPDATES_PREVIOUS_REBOOT" &&
       "$with_users" == "$APT_UPDATES_PREVIOUS_WITH_USERS" &&
       "$reboot_time" == "$APT_UPDATES_PREVIOUS_REBOOT_TIME" ]]
}

apt_updates_timer_state() {
    local timer="$1" enabled="" active=""
    command -v systemctl >/dev/null 2>&1 || { printf 'unavailable'; return 1; }
    enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
    active=$(systemctl is-active "$timer" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=unknown
    [[ -n "$active" ]] || active=unknown
    printf '%s/%s' "$enabled" "$active"
}

apt_updates_timer_details() {
    local timer="$1" raw calendars random_delay accuracy persistent calendar_text delay_text accuracy_text persistent_text
    command -v systemctl >/dev/null 2>&1 || { ui updates_timer_not_configured; return 0; }
    raw=$(LC_ALL=C systemctl show "$timer" -p TimersCalendar -p RandomizedDelayUSec -p AccuracyUSec -p Persistent 2>/dev/null) || {
        ui updates_timer_not_configured
        return 0
    }

    calendars=$(grep -oE 'OnCalendar=[^;}]*' <<< "$raw" | sed 's/^OnCalendar=//' | paste -sd ',' - | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$calendars" ]] || calendars=$(sed -n 's/^TimersCalendar=//p' <<< "$raw" | tr '{};' ' ' | xargs 2>/dev/null)
    [[ -n "$calendars" ]] || calendars=unknown
    random_delay=$(sed -n 's/^RandomizedDelayUSec=//p' <<< "$raw" | tail -n1)
    accuracy=$(sed -n 's/^AccuracyUSec=//p' <<< "$raw" | tail -n1)
    persistent=$(sed -n 's/^Persistent=//p' <<< "$raw" | tail -n1)

    calendar_text="$calendars"
    if [[ "$calendars" =~ ^\*-[*]-[*][[:space:]]([0-9]{2}:[0-9]{2}(:[0-9]{2})?)$ ]]; then
        calendar_text="$(ui updates_schedule_daily) ${BASH_REMATCH[1]}"
    fi
    case "$random_delay" in
        0|0us|0s|"") delay_text="$(ui updates_schedule_no_delay)" ;;
        *) delay_text="$random_delay" ;;
    esac
    case "$accuracy" in
        1min) accuracy_text="$(ui updates_schedule_one_minute)" ;;
        0|0us|0s|"") accuracy_text="$(ui updates_schedule_default)" ;;
        *) accuracy_text="$accuracy" ;;
    esac
    case "$persistent" in
        yes) persistent_text="$(ui updates_schedule_catch_up_yes)" ;;
        no) persistent_text="$(ui updates_schedule_catch_up_no)" ;;
        *) persistent_text="$(ui updates_schedule_unknown)" ;;
    esac
    printf '%s; %s: %s; %s: %s; %s: %s' \
        "$calendar_text" "$(ui updates_schedule_delay)" "$delay_text" \
        "$(ui updates_schedule_accuracy)" "$accuracy_text" \
        "$(ui updates_schedule_missed)" "$persistent_text"
}

apt_updates_snapshot_timer_states() {
    local timer enabled active
    APT_UPDATES_TIMER_ENABLED=()
    APT_UPDATES_TIMER_ACTIVE=()
    command -v systemctl >/dev/null 2>&1 || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        systemctl cat "$timer" >/dev/null 2>&1 || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ -n "$enabled" ]] || enabled=unknown
        [[ -n "$active" ]] || active=unknown
        case "$enabled" in enabled|enabled-runtime|disabled|masked|masked-runtime|static|indirect) ;; *) return 1 ;; esac
        case "$active" in active|inactive|failed) ;; *) return 1 ;; esac
        APT_UPDATES_TIMER_ENABLED+=("$enabled")
        APT_UPDATES_TIMER_ACTIVE+=("$active")
    done
    return 0
}

apt_updates_unmask_apt_units() {
    local unit state retry
    APT_UPDATES_MASKED_STATES=()
    for unit in "${APT_UPDATES_TIMER_UNITS[@]}" "${APT_UPDATES_WORKER_UNITS[@]}"; do
        retry=0
        while (( retry < 2 )); do
            retry=$((retry + 1))
            state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
            case "$state" in
                masked)
                    systemctl unmask "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked")
                    ;;
                masked-runtime)
                    systemctl unmask --runtime "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked-runtime")
                    ;;
                enabled|enabled-runtime|disabled|static|indirect|not-found|"") break ;;
                *) return 1 ;;
            esac
        done
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" != masked && "$state" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_masks() {
    local i item unit mask state failed=no
    for ((i=${#APT_UPDATES_MASKED_STATES[@]}-1; i>=0; i--)); do
        item="${APT_UPDATES_MASKED_STATES[i]}"
        unit="${item%%|*}"
        mask="${item#*|}"
        case "$mask" in
            masked) systemctl mask "$unit" || failed=yes ;;
            masked-runtime) systemctl mask --runtime "$unit" || failed=yes ;;
            *) failed=yes ;;
        esac
    done
    local -A original_mask_by_unit=()
    for item in "${APT_UPDATES_MASKED_STATES[@]}"; do
        unit="${item%%|*}"
        mask="${item#*|}"
        [[ -n "${original_mask_by_unit[$unit]+x}" ]] || original_mask_by_unit["$unit"]="$mask"
    done
    for unit in "${!original_mask_by_unit[@]}"; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" == "${original_mask_by_unit[$unit]}" ]] || failed=yes
    done
    [[ "$failed" == no ]]
}

apt_updates_enable_timers() {
    local timer unit enabled active load_state
    systemctl enable --now "${APT_UPDATES_TIMER_UNITS[@]}" || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null) || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null) || return 1
        [[ "$enabled" == enabled || "$enabled" == enabled-runtime ]] || return 1
        [[ "$active" == active ]] || return 1
    done
    for unit in "${APT_UPDATES_WORKER_UNITS[@]}"; do
        load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || return 1
        [[ "$load_state" == loaded ]] || return 1
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$enabled" != masked && "$enabled" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_disable_timers() {
    local timer enabled active
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        case "$enabled" in masked|masked-runtime) continue ;; enabled|enabled-runtime|disabled|static|indirect) ;; *) return 1 ;; esac
        systemctl disable --now "$timer" || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ "$active" == inactive ]] || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == masked || "$enabled" == masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_timer_states() {
    local i timer old_enabled old_active enabled active failed=no
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        case "$old_enabled" in
            masked|masked-runtime) continue ;;
            enabled) systemctl enable "$timer" || failed=yes ;;
            enabled-runtime)
                systemctl disable "$timer" >/dev/null 2>&1 || true
                systemctl enable --runtime "$timer" || failed=yes
                ;;
            disabled) systemctl disable "$timer" >/dev/null 2>&1 || true ;;
            static|indirect) ;;
            *) failed=yes ;;
        esac
        if [[ "$old_active" == active ]]; then systemctl start "$timer" || failed=yes
        else systemctl stop "$timer" >/dev/null 2>&1 || true
        fi
    done
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        if [[ "$old_enabled" != masked && "$old_enabled" != masked-runtime &&
              "$old_enabled" != static && "$old_enabled" != indirect && "$enabled" != "$old_enabled" ]]; then failed=yes; fi
        if [[ "$old_active" == active && "$active" != active ]]; then failed=yes; fi
        if [[ "$old_active" != active && "$active" == active ]]; then failed=yes; fi
    done
    [[ "$failed" == no ]]
}

apt_updates_prepare_backup_directory() {
    local backup_dir="$1" parent="" owner="" mode="" parent_owner="" parent_mode=""
    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(realpath -e -- "$parent" 2>/dev/null)" == "$parent" ]] || return 1
    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$parent_mode & 0022) == 0 )) || return 1
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then install -d -m 0700 -- "$backup_dir" || return 1; fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$mode" == 700 ]] || return 1
}

apt_updates_create_backup() {
    local source="$1" backup_dir="" backup_file="" backup_gid=""
    backup_dir=$(apt_updates_backup_directory) || return 1
    apt_updates_prepare_backup_directory "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "99zzz-server-security-script-auto-upgrades-" ".bak") || return 1
    if ! cp -a -- "$source" "$backup_file"; then rm -f -- "$backup_file"; return 1; fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    APT_UPDATES_LAST_BACKUP="$backup_file"
}

apt_updates_restore_policy() {
    local target="$1" previous_exists="$2" backup="$3" config_dir="" tmp=""
    config_dir=$(apt_updates_config_directory) || return 1
    if [[ "$previous_exists" == yes ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] || return 1
        tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.restore.XXXXXX") || return 1
        if ! cp -a -- "$backup" "$tmp"; then rm -f -- "$tmp"; return 1; fi
        mv -fT -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$target" || return 1
    fi
    apt_updates_policy_matches_previous
}

# update_mode: enable|disable|keep; reboot_mode: enable|disable|keep.
apt_updates_write_policy() {
    local update_mode="$1" reboot_mode="$2" config_dir="" target="" dir_owner="" dir_gid="" dir_mode=""
    local target_owner="" target_mode="" target_links="" tmp="" previous_exists=no value
    local expected_enable="" expected_lists="" expected_upgrades="" expected_reboot="" expected_with_users="" expected_reboot_time=""
    APT_UPDATES_LAST_BACKUP=""
    APT_UPDATES_LAST_TARGET=""
    APT_UPDATES_PREVIOUS_EXISTS=no
    apt_updates_capture_policy || return 1

    case "$update_mode" in
        enable) expected_enable=1; expected_lists=1; expected_upgrades=1 ;;
        disable) expected_enable=0; expected_lists=0; expected_upgrades=0 ;;
        keep)
            expected_enable="$APT_UPDATES_PREVIOUS_ENABLE"
            expected_lists="$APT_UPDATES_PREVIOUS_LISTS"
            expected_upgrades="$APT_UPDATES_PREVIOUS_UPGRADES"
            ;;
        *) return 1 ;;
    esac
    case "$reboot_mode" in
        enable)
            expected_reboot=true
            expected_with_users=true
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            if [[ "$expected_reboot_time" == unset || "$expected_reboot_time" == now ]]; then expected_reboot_time=04:38; fi
            ;;
        disable)
            expected_reboot=false
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        keep)
            expected_reboot="$APT_UPDATES_PREVIOUS_REBOOT"
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        *) return 1 ;;
    esac
    for value in "$expected_enable" "$expected_lists" "$expected_upgrades"; do
        [[ "$value" == unset || "$value" == 0 || "$value" == 1 ]] || return 1
    done
    for value in "$expected_reboot" "$expected_with_users"; do
        [[ "$value" == unset || "$value" == true || "$value" == false ]] || return 1
    done
    if [[ "$expected_reboot_time" != unset ]]; then
        [[ "$expected_reboot_time" == now || "$expected_reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ || "$expected_reboot_time" =~ ^\+[0-9]+$ ]] || return 1
    fi

    command -v apt-config >/dev/null 2>&1 || return 1
    config_dir=$(apt_updates_config_directory) || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    [[ "$(realpath -e -- "$config_dir" 2>/dev/null)" == "$config_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    dir_gid=$(stat -c '%g' -- "$config_dir" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    target="$config_dir/$APT_UPDATES_MANAGED_FILENAME"
    [[ ! -L "$target" ]] || return 1
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || return 1
        grep -Fqx -- "$APT_UPDATES_MANAGED_MARKER" "$target" || return 2
        target_owner=$(stat -c '%u' -- "$target" 2>/dev/null) || return 1
        [[ "$target_owner" == "$EUID" ]] || return 1
        target_mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
        [[ "$target_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$target_mode & 0022) == 0 )) || return 1
        target_links=$(stat -c '%h' -- "$target" 2>/dev/null) || return 1
        [[ "$target_links" == 1 ]] || return 1
        apt_updates_create_backup "$target" || return 3
        previous_exists=yes
    fi

    tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.tmp.XXXXXX") || return 1
    if ! {
        printf '%s\n' "$APT_UPDATES_MANAGED_MARKER"
        printf '%s\n' '// This drop-in intentionally sorts after xPROMSx 99zz-3x-ui-auto-nginx.'
        [[ "$expected_enable" == unset ]] || printf 'APT::Periodic::Enable "%s";\n' "$expected_enable"
        [[ "$expected_lists" == unset ]] || printf 'APT::Periodic::Update-Package-Lists "%s";\n' "$expected_lists"
        [[ "$expected_upgrades" == unset ]] || printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$expected_upgrades"
        [[ "$expected_reboot" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot "%s";\n' "$expected_reboot"
        [[ "$expected_with_users" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-WithUsers "%s";\n' "$expected_with_users"
        [[ "$expected_reboot_time" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$expected_reboot_time"
    } > "$tmp"; then rm -f -- "$tmp"; return 1; fi
    if ! chmod 0644 -- "$tmp" || ! chown "$EUID:$dir_gid" -- "$tmp" || ! mv -fT -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    APT_UPDATES_LAST_TARGET="$target"
    APT_UPDATES_PREVIOUS_EXISTS="$previous_exists"
    if ! apt_updates_policy_expectations_match "$expected_enable" "$expected_lists" "$expected_upgrades" \
        "$expected_reboot" "$expected_with_users" "$expected_reboot_time"; then
        apt_updates_restore_policy "$target" "$previous_exists" "$APT_UPDATES_LAST_BACKUP" || true
        return 4
    fi
    return 0
}

apt_updates_policy_expectations_match() {
    local expected_enable="$1" expected_lists="$2" expected_upgrades="$3"
    local expected_reboot="$4" expected_with_users="$5" expected_reboot_time="$6"
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$expected_enable" && "$lists" == "$expected_lists" &&
       "$upgrades" == "$expected_upgrades" && "$reboot" == "$expected_reboot" &&
       "$with_users" == "$expected_with_users" && "$reboot_time" == "$expected_reboot_time" ]]
}

apt_updates_install_package() {
    local rc=0
    apt_updates_package_installed && return 0
    command -v apt-get >/dev/null 2>&1 || return 3
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get update || return 4
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get install -y --no-install-recommends unattended-upgrades || return 5
    apt_updates_package_installed || return 6
    return 0
}

apt_updates_rollback_timer_change() {
    local target="$1" previous_exists="$2" backup="$3" failed=no
    if [[ -n "$target" ]]; then apt_updates_restore_policy "$target" "$previous_exists" "$backup" || failed=yes; fi
    apt_updates_restore_timer_states || failed=yes
    apt_updates_restore_masks || failed=yes
    [[ "$failed" == no ]]
}

apt_updates_enable() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_install_package; then :; else rc=$?; return "$((10 + rc))"; fi
    apt_updates_snapshot_timer_states || return 4
    apt_updates_unmask_apt_units || {
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return 5
    }
    if apt_updates_write_policy enable keep; then :; else
        rc=$?
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return "$((20 + rc))"
    fi
    if ! apt_updates_enable_timers; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 30
    fi
    if ! apt_updates_periodic_config_is 1; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 32
    fi
    return 0
}

apt_updates_disable() {
    local rc=0 rollback_failed=no
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    apt_updates_snapshot_timer_states || return 4
    if apt_updates_write_policy disable keep; then :; else
        rc=$?
        return "$((10 + rc))"
    fi
    if ! apt_updates_disable_timers || ! apt_updates_periodic_config_is 0; then
        apt_updates_restore_policy "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || rollback_failed=yes
        apt_updates_restore_timer_states || rollback_failed=yes
        [[ "$rollback_failed" == no ]] || return 31
        return 30
    fi
    return 0
}

apt_updates_set_reboot() {
    local mode="$1" rc=0 expected
    apt_updates_require_root || return 1
    case "$mode" in enable|disable) ;; *) return 1 ;; esac
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_write_policy keep "$mode"; then
        [[ "$mode" == enable ]] && expected=true || expected=false
        apt_updates_reboot_config_is "$expected"
    else
        rc=$?
        return "$((10 + rc))"
    fi
}

apt_updates_dry_run() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_package_installed || return 2
    command -v unattended-upgrade >/dev/null 2>&1 || return 2
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 3 ;; *) return 4 ;; esac
    unattended-upgrade --dry-run -v
}

apt_updates_timezone() {
    local timezone=""
    if command -v timedatectl >/dev/null 2>&1; then timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true); fi
    if [[ -z "$timezone" && -r /etc/timezone ]]; then read -r timezone < /etc/timezone || true; fi
    printf '%s\n' "${timezone:-unknown}"
}

apt_updates_add_audit_rows() {
    local enable="unset" lists="unset" upgrades="unset" reboot="false"
    local reboot_time="now" with_users="true" timezone="" timer_state="" timer_details=""
    local i timer label
    if apt_updates_package_installed; then audit_add OK "Automatic updates package" "unattended-upgrades installed"
    else audit_add WARN "Automatic updates package" "unattended-upgrades not installed"; fi
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset 2>/dev/null || printf 'unset')
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset 2>/dev/null || printf 'unset')
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset 2>/dev/null || printf 'unset')
    if [[ "$enable" == 0 || "$lists" == 0 || "$upgrades" == 0 ]]; then
        audit_add WARN "APT periodic policy" "$(ui updates_policy_disabled)"
    elif [[ "$lists" == 1 && "$upgrades" == 1 ]]; then
        audit_add OK "APT periodic policy" "$(ui updates_policy_enabled)"
    else
        audit_add INFO "APT periodic policy" "$(ui updates_policy_partial)"
    fi

    audit_add_section "$(ui updates_section_timers)"
    for i in "${!APT_UPDATES_TIMER_UNITS[@]}"; do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        if [[ "$timer" == apt-daily.timer ]]; then label="APT package-list timer"; else label="APT security-upgrade timer"; fi
        timer_state=$(apt_updates_timer_state "$timer" 2>/dev/null || printf 'unknown/unknown')
        if [[ "$timer_state" == enabled/active ]]; then audit_add OK "$label" "$timer_state"
        else audit_add WARN "$label" "$timer_state"; fi
        timer_details=$(apt_updates_timer_details "$timer" 2>/dev/null || printf 'Not configured')
        audit_add INFO "APT timer schedule" "$timer: $timer_details"
    done

    audit_add_section "$(ui updates_section_reboot)"
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'unknown')
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time now 2>/dev/null || printf 'unknown')
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers true 2>/dev/null || printf 'unknown')
    timezone=$(apt_updates_timezone)
    if [[ "$reboot" == true ]]; then audit_add WARN "Automatic reboot" "Enabled"
    elif [[ "$reboot" == false ]]; then audit_add OK "Automatic reboot" "Disabled"
    else audit_add WARN "Automatic reboot" "Unknown"; fi
    audit_add INFO "Reboot time" "$reboot_time (VPS local time)"
    if [[ "$with_users" == true ]]; then audit_add WARN "Reboot with logged-in users" "Yes; active sessions may be interrupted"
    elif [[ "$with_users" == false ]]; then audit_add INFO "Reboot with logged-in users" "No; active sessions are considered"
    else audit_add INFO "Reboot with logged-in users" "$with_users"; fi
    audit_add INFO "VPS time zone" "$timezone"
    audit_add INFO "Update origins" "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved"
}

apt_updates_show_status() {
    audit_reset
    audit_add_section "$(ui updates_section_apt)"
    apt_updates_add_audit_rows
    audit_print
}

apt_updates_enable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_enable_warning)"
    read -r -p "$(ui updates_confirm_enable) " confirm || return
    if [[ "$confirm" != ENABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_enable; then
        success "$(ui updates_enable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2|12) error "$(ui updates_lock_busy)" ;;
            3|13) error "$(ui updates_lock_check_failed)" ;;
            4|5) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31|32) error "$(ui updates_config_verify_failed)" ;;
            14|15|16) error "$(ui updates_package_install_failed)" ;;
            21) error "$(ui updates_config_unsafe)" ;;
            22) error "$(ui updates_config_unmanaged)" ;;
            23) error "$(ui updates_enable_failed)" ;;
            24) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_disable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_disable_warning)"
    read -r -p "$(ui updates_confirm_disable) " confirm || return
    if [[ "$confirm" != DISABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_disable; then
        success "$(ui updates_disable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            4) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_disable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_toggle_reboot_interactive() {
    local current="" mode="" confirm="" rc=0
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
    if [[ "$current" == true ]]; then
        mode=disable
        warning "$(ui updates_reboot_disable_warning)"
        read -r -p "$(ui updates_confirm_reboot_disable) " confirm || return
        [[ "$confirm" == DISABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    else
        mode=enable
        warning "$(ui updates_reboot_enable_warning)"
        read -r -p "$(ui updates_confirm_reboot_enable) " confirm || return
        [[ "$confirm" == ENABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    fi
    if apt_updates_set_reboot "$mode"; then
        if [[ "$mode" == enable ]]; then success "$(ui updates_reboot_enable_success)"
        else success "$(ui updates_reboot_disable_success)"; fi
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

apt_updates_dry_run_interactive() {
    local rc=0
    if ! apt_updates_package_installed; then error "$(ui updates_dryrun_missing)"
    else
        info "$(ui updates_dryrun_start)"
        if apt_updates_dry_run; then success "$(ui updates_dryrun_success)"
        else
            rc=$?
            case "$rc" in 3) error "$(ui updates_lock_busy)" ;; 4) error "$(ui updates_lock_check_failed)" ;; *) error "$(ui updates_dryrun_failed) (code $rc)" ;; esac
        fi
    fi
    pause_menu
}

apt_updates_menu() {
    local choice="" reboot_state="false" updates_action="enable"
    while true; do
        show_header
        screen_title updates_title
        apt_updates_show_status
        reboot_state=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
        printf '\n'
        if apt_updates_periodic_config_is 1; then
            updates_action=disable
            menu_item 1 updates_menu_updates_disable
        else
            updates_action=enable
            menu_item 1 updates_menu_updates_enable
        fi
        if [[ "$reboot_state" == true ]]; then menu_item 2 updates_menu_reboot_disable
        else menu_item 2 updates_menu_reboot_enable; fi
        menu_item 3 updates_menu_3
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1)
                if [[ "$updates_action" == enable ]]; then apt_updates_enable_interactive
                else apt_updates_disable_interactive; fi
                ;;
            2) apt_updates_toggle_reboot_interactive ;;
            3) apt_updates_dry_run_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_updates() {
    apt_updates_add_audit_rows
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b\n\n' "$CYAN$(ui system_audit_title)$NC"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        screen_title main_title
        menu_item 1 main_1
        menu_item 2 main_2
        menu_item 3 main_3
        menu_item 4 main_4
        menu_item 5 main_5
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || exit 0
        case "$choice" in
            1) audit_basic ;;
            2) ssh_configuration_menu ;;
            3) firewall_settings_menu ;;
            4) apt_updates_menu ;;
            5) fail2ban_menu ;;
            0) log_action 'Exited'; printf '\n'; success "$(ui exit_done)"; exit 0 ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    select_language
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    check_os
    initialize
    main_menu
fi
\n'* && "$password" != *

fail2ban_menu() {
    local choice=''
    while true; do
        show_header
        screen_title fail2ban_title
        audit_reset
        audit_fail2ban
        audit_print
        printf '\n'
        if fail2ban_package_installed; then menu_item 1 fail2ban_menu_remove
        else menu_item 1 fail2ban_menu_install; fi
        menu_item 2 fail2ban_menu_settings
        menu_item 3 fail2ban_menu_email
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_install_remove_interactive ;;
            2) fail2ban_settings_screen ;;
            3) fail2ban_email_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

# Automatic APT security updates, compatible with xPROMSx/3x-ui-auto-nginx.
# xPROMSx owns 99zz-3x-ui-auto-nginx and its timer drop-ins. This file sorts
# after that APT policy and overrides only explicit user choices.
APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"
APT_UPDATES_MANAGED_MARKER="// Managed by Server Security Configuration Script. Do not edit by hand."
APT_UPDATES_TEST_MODE=no
APT_UPDATES_TIMER_UNITS=(apt-daily.timer apt-daily-upgrade.timer)
APT_UPDATES_WORKER_UNITS=(apt-daily.service apt-daily-upgrade.service unattended-upgrades.service)
APT_UPDATES_LAST_BACKUP=""
APT_UPDATES_LAST_TARGET=""
APT_UPDATES_PREVIOUS_EXISTS=no
APT_UPDATES_PREVIOUS_ENABLE=""
APT_UPDATES_PREVIOUS_LISTS=""
APT_UPDATES_PREVIOUS_UPGRADES=""
APT_UPDATES_PREVIOUS_REBOOT=""
APT_UPDATES_PREVIOUS_WITH_USERS=""
APT_UPDATES_PREVIOUS_REBOOT_TIME=""
APT_UPDATES_TIMER_ENABLED=()
APT_UPDATES_TIMER_ACTIVE=()
APT_UPDATES_MASKED_STATES=()

apt_updates_config_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_CONFIG_DIR"
    else printf '%s\n' "/etc/apt/apt.conf.d"; fi
}

apt_updates_backup_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_BACKUP_DIR"
    else printf '%s\n' "/var/backups/apt"; fi
}

apt_updates_require_root() {
    [[ "$EUID" -eq 0 || "$APT_UPDATES_TEST_MODE" == yes ]]
}

apt_updates_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q '^install ok installed$'
}

# Return codes: 0=clear, 1=busy, 2=unable to inspect.
apt_updates_locks_clear() {
    local lock_path rc process
    if command -v fuser >/dev/null 2>&1; then
        if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then
            for lock_path in \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock-frontend" \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-lists.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-archives.lock"; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        else
            for lock_path in \
                /var/lib/dpkg/lock-frontend \
                /var/lib/dpkg/lock \
                /var/lib/apt/lists/lock \
                /var/cache/apt/archives/lock; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        fi
        return 0
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    for process in apt apt-get dpkg unattended-upgrade; do
        if pgrep -x "$process" >/dev/null 2>&1; then return 1; else rc=$?; fi
        (( rc == 1 )) || return 2
    done
    return 0
}

apt_updates_read_config_value() {
    local key="$1" fallback="$2" dump value
    command -v apt-config >/dev/null 2>&1 || return 1
    dump=$(apt-config dump 2>/dev/null) || return 1
    value=$(awk -v key="$key" '
        $1 == key { value=$2; gsub(/[";]/, "", value) }
        END { if (value != "") print value }
    ' <<< "$dump")
    if [[ -n "$value" ]]; then printf '%s\n' "$value"; else printf '%s\n' "$fallback"; fi
}

apt_updates_capture_policy() {
    APT_UPDATES_PREVIOUS_ENABLE=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    APT_UPDATES_PREVIOUS_LISTS=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    APT_UPDATES_PREVIOUS_UPGRADES=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    APT_UPDATES_PREVIOUS_WITH_USERS=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT_TIME=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
}

apt_updates_periodic_config_is() {
    local expected="$1" enable lists upgrades
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    [[ "$enable" == "$expected" && "$lists" == "$expected" && "$upgrades" == "$expected" ]]
}

apt_updates_reboot_config_is() {
    local expected="$1" current
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    [[ "$current" == "$expected" ]]
}

apt_updates_policy_matches_previous() {
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$APT_UPDATES_PREVIOUS_ENABLE" &&
       "$lists" == "$APT_UPDATES_PREVIOUS_LISTS" &&
       "$upgrades" == "$APT_UPDATES_PREVIOUS_UPGRADES" &&
       "$reboot" == "$APT_UPDATES_PREVIOUS_REBOOT" &&
       "$with_users" == "$APT_UPDATES_PREVIOUS_WITH_USERS" &&
       "$reboot_time" == "$APT_UPDATES_PREVIOUS_REBOOT_TIME" ]]
}

apt_updates_timer_state() {
    local timer="$1" enabled="" active=""
    command -v systemctl >/dev/null 2>&1 || { printf 'unavailable'; return 1; }
    enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
    active=$(systemctl is-active "$timer" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=unknown
    [[ -n "$active" ]] || active=unknown
    printf '%s/%s' "$enabled" "$active"
}

apt_updates_timer_details() {
    local timer="$1" raw calendars random_delay accuracy persistent calendar_text delay_text accuracy_text persistent_text
    command -v systemctl >/dev/null 2>&1 || { ui updates_timer_not_configured; return 0; }
    raw=$(LC_ALL=C systemctl show "$timer" -p TimersCalendar -p RandomizedDelayUSec -p AccuracyUSec -p Persistent 2>/dev/null) || {
        ui updates_timer_not_configured
        return 0
    }

    calendars=$(grep -oE 'OnCalendar=[^;}]*' <<< "$raw" | sed 's/^OnCalendar=//' | paste -sd ',' - | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$calendars" ]] || calendars=$(sed -n 's/^TimersCalendar=//p' <<< "$raw" | tr '{};' ' ' | xargs 2>/dev/null)
    [[ -n "$calendars" ]] || calendars=unknown
    random_delay=$(sed -n 's/^RandomizedDelayUSec=//p' <<< "$raw" | tail -n1)
    accuracy=$(sed -n 's/^AccuracyUSec=//p' <<< "$raw" | tail -n1)
    persistent=$(sed -n 's/^Persistent=//p' <<< "$raw" | tail -n1)

    calendar_text="$calendars"
    if [[ "$calendars" =~ ^\*-[*]-[*][[:space:]]([0-9]{2}:[0-9]{2}(:[0-9]{2})?)$ ]]; then
        calendar_text="$(ui updates_schedule_daily) ${BASH_REMATCH[1]}"
    fi
    case "$random_delay" in
        0|0us|0s|"") delay_text="$(ui updates_schedule_no_delay)" ;;
        *) delay_text="$random_delay" ;;
    esac
    case "$accuracy" in
        1min) accuracy_text="$(ui updates_schedule_one_minute)" ;;
        0|0us|0s|"") accuracy_text="$(ui updates_schedule_default)" ;;
        *) accuracy_text="$accuracy" ;;
    esac
    case "$persistent" in
        yes) persistent_text="$(ui updates_schedule_catch_up_yes)" ;;
        no) persistent_text="$(ui updates_schedule_catch_up_no)" ;;
        *) persistent_text="$(ui updates_schedule_unknown)" ;;
    esac
    printf '%s; %s: %s; %s: %s; %s: %s' \
        "$calendar_text" "$(ui updates_schedule_delay)" "$delay_text" \
        "$(ui updates_schedule_accuracy)" "$accuracy_text" \
        "$(ui updates_schedule_missed)" "$persistent_text"
}

apt_updates_snapshot_timer_states() {
    local timer enabled active
    APT_UPDATES_TIMER_ENABLED=()
    APT_UPDATES_TIMER_ACTIVE=()
    command -v systemctl >/dev/null 2>&1 || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        systemctl cat "$timer" >/dev/null 2>&1 || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ -n "$enabled" ]] || enabled=unknown
        [[ -n "$active" ]] || active=unknown
        case "$enabled" in enabled|enabled-runtime|disabled|masked|masked-runtime|static|indirect) ;; *) return 1 ;; esac
        case "$active" in active|inactive|failed) ;; *) return 1 ;; esac
        APT_UPDATES_TIMER_ENABLED+=("$enabled")
        APT_UPDATES_TIMER_ACTIVE+=("$active")
    done
    return 0
}

apt_updates_unmask_apt_units() {
    local unit state retry
    APT_UPDATES_MASKED_STATES=()
    for unit in "${APT_UPDATES_TIMER_UNITS[@]}" "${APT_UPDATES_WORKER_UNITS[@]}"; do
        retry=0
        while (( retry < 2 )); do
            retry=$((retry + 1))
            state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
            case "$state" in
                masked)
                    systemctl unmask "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked")
                    ;;
                masked-runtime)
                    systemctl unmask --runtime "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked-runtime")
                    ;;
                enabled|enabled-runtime|disabled|static|indirect|not-found|"") break ;;
                *) return 1 ;;
            esac
        done
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" != masked && "$state" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_masks() {
    local i item unit mask state failed=no
    for ((i=${#APT_UPDATES_MASKED_STATES[@]}-1; i>=0; i--)); do
        item="${APT_UPDATES_MASKED_STATES[i]}"
        unit="${item%%|*}"
        mask="${item#*|}"
        case "$mask" in
            masked) systemctl mask "$unit" || failed=yes ;;
            masked-runtime) systemctl mask --runtime "$unit" || failed=yes ;;
            *) failed=yes ;;
        esac
    done
    local -A original_mask_by_unit=()
    for item in "${APT_UPDATES_MASKED_STATES[@]}"; do
        unit="${item%%|*}"
        mask="${item#*|}"
        [[ -n "${original_mask_by_unit[$unit]+x}" ]] || original_mask_by_unit["$unit"]="$mask"
    done
    for unit in "${!original_mask_by_unit[@]}"; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" == "${original_mask_by_unit[$unit]}" ]] || failed=yes
    done
    [[ "$failed" == no ]]
}

apt_updates_enable_timers() {
    local timer unit enabled active load_state
    systemctl enable --now "${APT_UPDATES_TIMER_UNITS[@]}" || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null) || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null) || return 1
        [[ "$enabled" == enabled || "$enabled" == enabled-runtime ]] || return 1
        [[ "$active" == active ]] || return 1
    done
    for unit in "${APT_UPDATES_WORKER_UNITS[@]}"; do
        load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || return 1
        [[ "$load_state" == loaded ]] || return 1
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$enabled" != masked && "$enabled" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_disable_timers() {
    local timer enabled active
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        case "$enabled" in masked|masked-runtime) continue ;; enabled|enabled-runtime|disabled|static|indirect) ;; *) return 1 ;; esac
        systemctl disable --now "$timer" || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ "$active" == inactive ]] || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == masked || "$enabled" == masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_timer_states() {
    local i timer old_enabled old_active enabled active failed=no
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        case "$old_enabled" in
            masked|masked-runtime) continue ;;
            enabled) systemctl enable "$timer" || failed=yes ;;
            enabled-runtime)
                systemctl disable "$timer" >/dev/null 2>&1 || true
                systemctl enable --runtime "$timer" || failed=yes
                ;;
            disabled) systemctl disable "$timer" >/dev/null 2>&1 || true ;;
            static|indirect) ;;
            *) failed=yes ;;
        esac
        if [[ "$old_active" == active ]]; then systemctl start "$timer" || failed=yes
        else systemctl stop "$timer" >/dev/null 2>&1 || true
        fi
    done
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        if [[ "$old_enabled" != masked && "$old_enabled" != masked-runtime &&
              "$old_enabled" != static && "$old_enabled" != indirect && "$enabled" != "$old_enabled" ]]; then failed=yes; fi
        if [[ "$old_active" == active && "$active" != active ]]; then failed=yes; fi
        if [[ "$old_active" != active && "$active" == active ]]; then failed=yes; fi
    done
    [[ "$failed" == no ]]
}

apt_updates_prepare_backup_directory() {
    local backup_dir="$1" parent="" owner="" mode="" parent_owner="" parent_mode=""
    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(realpath -e -- "$parent" 2>/dev/null)" == "$parent" ]] || return 1
    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$parent_mode & 0022) == 0 )) || return 1
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then install -d -m 0700 -- "$backup_dir" || return 1; fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$mode" == 700 ]] || return 1
}

apt_updates_create_backup() {
    local source="$1" backup_dir="" backup_file="" backup_gid=""
    backup_dir=$(apt_updates_backup_directory) || return 1
    apt_updates_prepare_backup_directory "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "99zzz-server-security-script-auto-upgrades-" ".bak") || return 1
    if ! cp -a -- "$source" "$backup_file"; then rm -f -- "$backup_file"; return 1; fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    APT_UPDATES_LAST_BACKUP="$backup_file"
}

apt_updates_restore_policy() {
    local target="$1" previous_exists="$2" backup="$3" config_dir="" tmp=""
    config_dir=$(apt_updates_config_directory) || return 1
    if [[ "$previous_exists" == yes ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] || return 1
        tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.restore.XXXXXX") || return 1
        if ! cp -a -- "$backup" "$tmp"; then rm -f -- "$tmp"; return 1; fi
        mv -fT -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$target" || return 1
    fi
    apt_updates_policy_matches_previous
}

# update_mode: enable|disable|keep; reboot_mode: enable|disable|keep.
apt_updates_write_policy() {
    local update_mode="$1" reboot_mode="$2" config_dir="" target="" dir_owner="" dir_gid="" dir_mode=""
    local target_owner="" target_mode="" target_links="" tmp="" previous_exists=no value
    local expected_enable="" expected_lists="" expected_upgrades="" expected_reboot="" expected_with_users="" expected_reboot_time=""
    APT_UPDATES_LAST_BACKUP=""
    APT_UPDATES_LAST_TARGET=""
    APT_UPDATES_PREVIOUS_EXISTS=no
    apt_updates_capture_policy || return 1

    case "$update_mode" in
        enable) expected_enable=1; expected_lists=1; expected_upgrades=1 ;;
        disable) expected_enable=0; expected_lists=0; expected_upgrades=0 ;;
        keep)
            expected_enable="$APT_UPDATES_PREVIOUS_ENABLE"
            expected_lists="$APT_UPDATES_PREVIOUS_LISTS"
            expected_upgrades="$APT_UPDATES_PREVIOUS_UPGRADES"
            ;;
        *) return 1 ;;
    esac
    case "$reboot_mode" in
        enable)
            expected_reboot=true
            expected_with_users=true
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            if [[ "$expected_reboot_time" == unset || "$expected_reboot_time" == now ]]; then expected_reboot_time=04:38; fi
            ;;
        disable)
            expected_reboot=false
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        keep)
            expected_reboot="$APT_UPDATES_PREVIOUS_REBOOT"
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        *) return 1 ;;
    esac
    for value in "$expected_enable" "$expected_lists" "$expected_upgrades"; do
        [[ "$value" == unset || "$value" == 0 || "$value" == 1 ]] || return 1
    done
    for value in "$expected_reboot" "$expected_with_users"; do
        [[ "$value" == unset || "$value" == true || "$value" == false ]] || return 1
    done
    if [[ "$expected_reboot_time" != unset ]]; then
        [[ "$expected_reboot_time" == now || "$expected_reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ || "$expected_reboot_time" =~ ^\+[0-9]+$ ]] || return 1
    fi

    command -v apt-config >/dev/null 2>&1 || return 1
    config_dir=$(apt_updates_config_directory) || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    [[ "$(realpath -e -- "$config_dir" 2>/dev/null)" == "$config_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    dir_gid=$(stat -c '%g' -- "$config_dir" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    target="$config_dir/$APT_UPDATES_MANAGED_FILENAME"
    [[ ! -L "$target" ]] || return 1
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || return 1
        grep -Fqx -- "$APT_UPDATES_MANAGED_MARKER" "$target" || return 2
        target_owner=$(stat -c '%u' -- "$target" 2>/dev/null) || return 1
        [[ "$target_owner" == "$EUID" ]] || return 1
        target_mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
        [[ "$target_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$target_mode & 0022) == 0 )) || return 1
        target_links=$(stat -c '%h' -- "$target" 2>/dev/null) || return 1
        [[ "$target_links" == 1 ]] || return 1
        apt_updates_create_backup "$target" || return 3
        previous_exists=yes
    fi

    tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.tmp.XXXXXX") || return 1
    if ! {
        printf '%s\n' "$APT_UPDATES_MANAGED_MARKER"
        printf '%s\n' '// This drop-in intentionally sorts after xPROMSx 99zz-3x-ui-auto-nginx.'
        [[ "$expected_enable" == unset ]] || printf 'APT::Periodic::Enable "%s";\n' "$expected_enable"
        [[ "$expected_lists" == unset ]] || printf 'APT::Periodic::Update-Package-Lists "%s";\n' "$expected_lists"
        [[ "$expected_upgrades" == unset ]] || printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$expected_upgrades"
        [[ "$expected_reboot" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot "%s";\n' "$expected_reboot"
        [[ "$expected_with_users" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-WithUsers "%s";\n' "$expected_with_users"
        [[ "$expected_reboot_time" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$expected_reboot_time"
    } > "$tmp"; then rm -f -- "$tmp"; return 1; fi
    if ! chmod 0644 -- "$tmp" || ! chown "$EUID:$dir_gid" -- "$tmp" || ! mv -fT -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    APT_UPDATES_LAST_TARGET="$target"
    APT_UPDATES_PREVIOUS_EXISTS="$previous_exists"
    if ! apt_updates_policy_expectations_match "$expected_enable" "$expected_lists" "$expected_upgrades" \
        "$expected_reboot" "$expected_with_users" "$expected_reboot_time"; then
        apt_updates_restore_policy "$target" "$previous_exists" "$APT_UPDATES_LAST_BACKUP" || true
        return 4
    fi
    return 0
}

apt_updates_policy_expectations_match() {
    local expected_enable="$1" expected_lists="$2" expected_upgrades="$3"
    local expected_reboot="$4" expected_with_users="$5" expected_reboot_time="$6"
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$expected_enable" && "$lists" == "$expected_lists" &&
       "$upgrades" == "$expected_upgrades" && "$reboot" == "$expected_reboot" &&
       "$with_users" == "$expected_with_users" && "$reboot_time" == "$expected_reboot_time" ]]
}

apt_updates_install_package() {
    local rc=0
    apt_updates_package_installed && return 0
    command -v apt-get >/dev/null 2>&1 || return 3
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get update || return 4
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get install -y --no-install-recommends unattended-upgrades || return 5
    apt_updates_package_installed || return 6
    return 0
}

apt_updates_rollback_timer_change() {
    local target="$1" previous_exists="$2" backup="$3" failed=no
    if [[ -n "$target" ]]; then apt_updates_restore_policy "$target" "$previous_exists" "$backup" || failed=yes; fi
    apt_updates_restore_timer_states || failed=yes
    apt_updates_restore_masks || failed=yes
    [[ "$failed" == no ]]
}

apt_updates_enable() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_install_package; then :; else rc=$?; return "$((10 + rc))"; fi
    apt_updates_snapshot_timer_states || return 4
    apt_updates_unmask_apt_units || {
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return 5
    }
    if apt_updates_write_policy enable keep; then :; else
        rc=$?
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return "$((20 + rc))"
    fi
    if ! apt_updates_enable_timers; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 30
    fi
    if ! apt_updates_periodic_config_is 1; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 32
    fi
    return 0
}

apt_updates_disable() {
    local rc=0 rollback_failed=no
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    apt_updates_snapshot_timer_states || return 4
    if apt_updates_write_policy disable keep; then :; else
        rc=$?
        return "$((10 + rc))"
    fi
    if ! apt_updates_disable_timers || ! apt_updates_periodic_config_is 0; then
        apt_updates_restore_policy "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || rollback_failed=yes
        apt_updates_restore_timer_states || rollback_failed=yes
        [[ "$rollback_failed" == no ]] || return 31
        return 30
    fi
    return 0
}

apt_updates_set_reboot() {
    local mode="$1" rc=0 expected
    apt_updates_require_root || return 1
    case "$mode" in enable|disable) ;; *) return 1 ;; esac
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_write_policy keep "$mode"; then
        [[ "$mode" == enable ]] && expected=true || expected=false
        apt_updates_reboot_config_is "$expected"
    else
        rc=$?
        return "$((10 + rc))"
    fi
}

apt_updates_dry_run() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_package_installed || return 2
    command -v unattended-upgrade >/dev/null 2>&1 || return 2
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 3 ;; *) return 4 ;; esac
    unattended-upgrade --dry-run -v
}

apt_updates_timezone() {
    local timezone=""
    if command -v timedatectl >/dev/null 2>&1; then timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true); fi
    if [[ -z "$timezone" && -r /etc/timezone ]]; then read -r timezone < /etc/timezone || true; fi
    printf '%s\n' "${timezone:-unknown}"
}

apt_updates_add_audit_rows() {
    local enable="unset" lists="unset" upgrades="unset" reboot="false"
    local reboot_time="now" with_users="true" timezone="" timer_state="" timer_details=""
    local i timer label
    if apt_updates_package_installed; then audit_add OK "Automatic updates package" "unattended-upgrades installed"
    else audit_add WARN "Automatic updates package" "unattended-upgrades not installed"; fi
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset 2>/dev/null || printf 'unset')
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset 2>/dev/null || printf 'unset')
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset 2>/dev/null || printf 'unset')
    if [[ "$enable" == 0 || "$lists" == 0 || "$upgrades" == 0 ]]; then
        audit_add WARN "APT periodic policy" "$(ui updates_policy_disabled)"
    elif [[ "$lists" == 1 && "$upgrades" == 1 ]]; then
        audit_add OK "APT periodic policy" "$(ui updates_policy_enabled)"
    else
        audit_add INFO "APT periodic policy" "$(ui updates_policy_partial)"
    fi

    audit_add_section "$(ui updates_section_timers)"
    for i in "${!APT_UPDATES_TIMER_UNITS[@]}"; do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        if [[ "$timer" == apt-daily.timer ]]; then label="APT package-list timer"; else label="APT security-upgrade timer"; fi
        timer_state=$(apt_updates_timer_state "$timer" 2>/dev/null || printf 'unknown/unknown')
        if [[ "$timer_state" == enabled/active ]]; then audit_add OK "$label" "$timer_state"
        else audit_add WARN "$label" "$timer_state"; fi
        timer_details=$(apt_updates_timer_details "$timer" 2>/dev/null || printf 'Not configured')
        audit_add INFO "APT timer schedule" "$timer: $timer_details"
    done

    audit_add_section "$(ui updates_section_reboot)"
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'unknown')
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time now 2>/dev/null || printf 'unknown')
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers true 2>/dev/null || printf 'unknown')
    timezone=$(apt_updates_timezone)
    if [[ "$reboot" == true ]]; then audit_add WARN "Automatic reboot" "Enabled"
    elif [[ "$reboot" == false ]]; then audit_add OK "Automatic reboot" "Disabled"
    else audit_add WARN "Automatic reboot" "Unknown"; fi
    audit_add INFO "Reboot time" "$reboot_time (VPS local time)"
    if [[ "$with_users" == true ]]; then audit_add WARN "Reboot with logged-in users" "Yes; active sessions may be interrupted"
    elif [[ "$with_users" == false ]]; then audit_add INFO "Reboot with logged-in users" "No; active sessions are considered"
    else audit_add INFO "Reboot with logged-in users" "$with_users"; fi
    audit_add INFO "VPS time zone" "$timezone"
    audit_add INFO "Update origins" "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved"
}

apt_updates_show_status() {
    audit_reset
    audit_add_section "$(ui updates_section_apt)"
    apt_updates_add_audit_rows
    audit_print
}

apt_updates_enable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_enable_warning)"
    read -r -p "$(ui updates_confirm_enable) " confirm || return
    if [[ "$confirm" != ENABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_enable; then
        success "$(ui updates_enable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2|12) error "$(ui updates_lock_busy)" ;;
            3|13) error "$(ui updates_lock_check_failed)" ;;
            4|5) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31|32) error "$(ui updates_config_verify_failed)" ;;
            14|15|16) error "$(ui updates_package_install_failed)" ;;
            21) error "$(ui updates_config_unsafe)" ;;
            22) error "$(ui updates_config_unmanaged)" ;;
            23) error "$(ui updates_enable_failed)" ;;
            24) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_disable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_disable_warning)"
    read -r -p "$(ui updates_confirm_disable) " confirm || return
    if [[ "$confirm" != DISABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_disable; then
        success "$(ui updates_disable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            4) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_disable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_toggle_reboot_interactive() {
    local current="" mode="" confirm="" rc=0
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
    if [[ "$current" == true ]]; then
        mode=disable
        warning "$(ui updates_reboot_disable_warning)"
        read -r -p "$(ui updates_confirm_reboot_disable) " confirm || return
        [[ "$confirm" == DISABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    else
        mode=enable
        warning "$(ui updates_reboot_enable_warning)"
        read -r -p "$(ui updates_confirm_reboot_enable) " confirm || return
        [[ "$confirm" == ENABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    fi
    if apt_updates_set_reboot "$mode"; then
        if [[ "$mode" == enable ]]; then success "$(ui updates_reboot_enable_success)"
        else success "$(ui updates_reboot_disable_success)"; fi
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

apt_updates_dry_run_interactive() {
    local rc=0
    if ! apt_updates_package_installed; then error "$(ui updates_dryrun_missing)"
    else
        info "$(ui updates_dryrun_start)"
        if apt_updates_dry_run; then success "$(ui updates_dryrun_success)"
        else
            rc=$?
            case "$rc" in 3) error "$(ui updates_lock_busy)" ;; 4) error "$(ui updates_lock_check_failed)" ;; *) error "$(ui updates_dryrun_failed) (code $rc)" ;; esac
        fi
    fi
    pause_menu
}

apt_updates_menu() {
    local choice="" reboot_state="false" updates_action="enable"
    while true; do
        show_header
        screen_title updates_title
        apt_updates_show_status
        reboot_state=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
        printf '\n'
        if apt_updates_periodic_config_is 1; then
            updates_action=disable
            menu_item 1 updates_menu_updates_disable
        else
            updates_action=enable
            menu_item 1 updates_menu_updates_enable
        fi
        if [[ "$reboot_state" == true ]]; then menu_item 2 updates_menu_reboot_disable
        else menu_item 2 updates_menu_reboot_enable; fi
        menu_item 3 updates_menu_3
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1)
                if [[ "$updates_action" == enable ]]; then apt_updates_enable_interactive
                else apt_updates_disable_interactive; fi
                ;;
            2) apt_updates_toggle_reboot_interactive ;;
            3) apt_updates_dry_run_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_updates() {
    apt_updates_add_audit_rows
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b\n\n' "$CYAN$(ui system_audit_title)$NC"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        screen_title main_title
        menu_item 1 main_1
        menu_item 2 main_2
        menu_item 3 main_3
        menu_item 4 main_4
        menu_item 5 main_5
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || exit 0
        case "$choice" in
            1) audit_basic ;;
            2) ssh_configuration_menu ;;
            3) firewall_settings_menu ;;
            4) apt_updates_menu ;;
            5) fail2ban_menu ;;
            0) log_action 'Exited'; printf '\n'; success "$(ui exit_done)"; exit 0 ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    select_language
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    check_os
    initialize
    main_menu
fi
\r'* ]] || return 1
    fi
}

fail2ban_email_configured() {
    [[ -f "$FAIL2BAN_EMAIL_CONFIG" ]] || return 1
    grep -Fq '# Managed by Server Security Configuration Script.' "$FAIL2BAN_EMAIL_CONFIG" || return 1
    command -v msmtp >/dev/null 2>&1 || return 1
    [[ "$(stat -c '%a' "$FAIL2BAN_EMAIL_CONFIG" 2>/dev/null)" == 600 ]] || return 1
    if grep -Eq '^auth[[:space:]]+on

fail2ban_menu() {
    local choice=''
    while true; do
        show_header
        screen_title fail2ban_title
        audit_reset
        audit_fail2ban
        audit_print
        printf '\n'
        if fail2ban_package_installed; then menu_item 1 fail2ban_menu_remove
        else menu_item 1 fail2ban_menu_install; fi
        menu_item 2 fail2ban_menu_settings
        menu_item 3 fail2ban_menu_email
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_install_remove_interactive ;;
            2) fail2ban_settings_screen ;;
            3) fail2ban_email_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

# Automatic APT security updates, compatible with xPROMSx/3x-ui-auto-nginx.
# xPROMSx owns 99zz-3x-ui-auto-nginx and its timer drop-ins. This file sorts
# after that APT policy and overrides only explicit user choices.
APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"
APT_UPDATES_MANAGED_MARKER="// Managed by Server Security Configuration Script. Do not edit by hand."
APT_UPDATES_TEST_MODE=no
APT_UPDATES_TIMER_UNITS=(apt-daily.timer apt-daily-upgrade.timer)
APT_UPDATES_WORKER_UNITS=(apt-daily.service apt-daily-upgrade.service unattended-upgrades.service)
APT_UPDATES_LAST_BACKUP=""
APT_UPDATES_LAST_TARGET=""
APT_UPDATES_PREVIOUS_EXISTS=no
APT_UPDATES_PREVIOUS_ENABLE=""
APT_UPDATES_PREVIOUS_LISTS=""
APT_UPDATES_PREVIOUS_UPGRADES=""
APT_UPDATES_PREVIOUS_REBOOT=""
APT_UPDATES_PREVIOUS_WITH_USERS=""
APT_UPDATES_PREVIOUS_REBOOT_TIME=""
APT_UPDATES_TIMER_ENABLED=()
APT_UPDATES_TIMER_ACTIVE=()
APT_UPDATES_MASKED_STATES=()

apt_updates_config_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_CONFIG_DIR"
    else printf '%s\n' "/etc/apt/apt.conf.d"; fi
}

apt_updates_backup_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_BACKUP_DIR"
    else printf '%s\n' "/var/backups/apt"; fi
}

apt_updates_require_root() {
    [[ "$EUID" -eq 0 || "$APT_UPDATES_TEST_MODE" == yes ]]
}

apt_updates_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q '^install ok installed$'
}

# Return codes: 0=clear, 1=busy, 2=unable to inspect.
apt_updates_locks_clear() {
    local lock_path rc process
    if command -v fuser >/dev/null 2>&1; then
        if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then
            for lock_path in \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock-frontend" \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-lists.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-archives.lock"; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        else
            for lock_path in \
                /var/lib/dpkg/lock-frontend \
                /var/lib/dpkg/lock \
                /var/lib/apt/lists/lock \
                /var/cache/apt/archives/lock; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        fi
        return 0
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    for process in apt apt-get dpkg unattended-upgrade; do
        if pgrep -x "$process" >/dev/null 2>&1; then return 1; else rc=$?; fi
        (( rc == 1 )) || return 2
    done
    return 0
}

apt_updates_read_config_value() {
    local key="$1" fallback="$2" dump value
    command -v apt-config >/dev/null 2>&1 || return 1
    dump=$(apt-config dump 2>/dev/null) || return 1
    value=$(awk -v key="$key" '
        $1 == key { value=$2; gsub(/[";]/, "", value) }
        END { if (value != "") print value }
    ' <<< "$dump")
    if [[ -n "$value" ]]; then printf '%s\n' "$value"; else printf '%s\n' "$fallback"; fi
}

apt_updates_capture_policy() {
    APT_UPDATES_PREVIOUS_ENABLE=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    APT_UPDATES_PREVIOUS_LISTS=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    APT_UPDATES_PREVIOUS_UPGRADES=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    APT_UPDATES_PREVIOUS_WITH_USERS=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT_TIME=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
}

apt_updates_periodic_config_is() {
    local expected="$1" enable lists upgrades
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    [[ "$enable" == "$expected" && "$lists" == "$expected" && "$upgrades" == "$expected" ]]
}

apt_updates_reboot_config_is() {
    local expected="$1" current
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    [[ "$current" == "$expected" ]]
}

apt_updates_policy_matches_previous() {
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$APT_UPDATES_PREVIOUS_ENABLE" &&
       "$lists" == "$APT_UPDATES_PREVIOUS_LISTS" &&
       "$upgrades" == "$APT_UPDATES_PREVIOUS_UPGRADES" &&
       "$reboot" == "$APT_UPDATES_PREVIOUS_REBOOT" &&
       "$with_users" == "$APT_UPDATES_PREVIOUS_WITH_USERS" &&
       "$reboot_time" == "$APT_UPDATES_PREVIOUS_REBOOT_TIME" ]]
}

apt_updates_timer_state() {
    local timer="$1" enabled="" active=""
    command -v systemctl >/dev/null 2>&1 || { printf 'unavailable'; return 1; }
    enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
    active=$(systemctl is-active "$timer" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=unknown
    [[ -n "$active" ]] || active=unknown
    printf '%s/%s' "$enabled" "$active"
}

apt_updates_timer_details() {
    local timer="$1" raw calendars random_delay accuracy persistent calendar_text delay_text accuracy_text persistent_text
    command -v systemctl >/dev/null 2>&1 || { ui updates_timer_not_configured; return 0; }
    raw=$(LC_ALL=C systemctl show "$timer" -p TimersCalendar -p RandomizedDelayUSec -p AccuracyUSec -p Persistent 2>/dev/null) || {
        ui updates_timer_not_configured
        return 0
    }

    calendars=$(grep -oE 'OnCalendar=[^;}]*' <<< "$raw" | sed 's/^OnCalendar=//' | paste -sd ',' - | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$calendars" ]] || calendars=$(sed -n 's/^TimersCalendar=//p' <<< "$raw" | tr '{};' ' ' | xargs 2>/dev/null)
    [[ -n "$calendars" ]] || calendars=unknown
    random_delay=$(sed -n 's/^RandomizedDelayUSec=//p' <<< "$raw" | tail -n1)
    accuracy=$(sed -n 's/^AccuracyUSec=//p' <<< "$raw" | tail -n1)
    persistent=$(sed -n 's/^Persistent=//p' <<< "$raw" | tail -n1)

    calendar_text="$calendars"
    if [[ "$calendars" =~ ^\*-[*]-[*][[:space:]]([0-9]{2}:[0-9]{2}(:[0-9]{2})?)$ ]]; then
        calendar_text="$(ui updates_schedule_daily) ${BASH_REMATCH[1]}"
    fi
    case "$random_delay" in
        0|0us|0s|"") delay_text="$(ui updates_schedule_no_delay)" ;;
        *) delay_text="$random_delay" ;;
    esac
    case "$accuracy" in
        1min) accuracy_text="$(ui updates_schedule_one_minute)" ;;
        0|0us|0s|"") accuracy_text="$(ui updates_schedule_default)" ;;
        *) accuracy_text="$accuracy" ;;
    esac
    case "$persistent" in
        yes) persistent_text="$(ui updates_schedule_catch_up_yes)" ;;
        no) persistent_text="$(ui updates_schedule_catch_up_no)" ;;
        *) persistent_text="$(ui updates_schedule_unknown)" ;;
    esac
    printf '%s; %s: %s; %s: %s; %s: %s' \
        "$calendar_text" "$(ui updates_schedule_delay)" "$delay_text" \
        "$(ui updates_schedule_accuracy)" "$accuracy_text" \
        "$(ui updates_schedule_missed)" "$persistent_text"
}

apt_updates_snapshot_timer_states() {
    local timer enabled active
    APT_UPDATES_TIMER_ENABLED=()
    APT_UPDATES_TIMER_ACTIVE=()
    command -v systemctl >/dev/null 2>&1 || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        systemctl cat "$timer" >/dev/null 2>&1 || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ -n "$enabled" ]] || enabled=unknown
        [[ -n "$active" ]] || active=unknown
        case "$enabled" in enabled|enabled-runtime|disabled|masked|masked-runtime|static|indirect) ;; *) return 1 ;; esac
        case "$active" in active|inactive|failed) ;; *) return 1 ;; esac
        APT_UPDATES_TIMER_ENABLED+=("$enabled")
        APT_UPDATES_TIMER_ACTIVE+=("$active")
    done
    return 0
}

apt_updates_unmask_apt_units() {
    local unit state retry
    APT_UPDATES_MASKED_STATES=()
    for unit in "${APT_UPDATES_TIMER_UNITS[@]}" "${APT_UPDATES_WORKER_UNITS[@]}"; do
        retry=0
        while (( retry < 2 )); do
            retry=$((retry + 1))
            state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
            case "$state" in
                masked)
                    systemctl unmask "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked")
                    ;;
                masked-runtime)
                    systemctl unmask --runtime "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked-runtime")
                    ;;
                enabled|enabled-runtime|disabled|static|indirect|not-found|"") break ;;
                *) return 1 ;;
            esac
        done
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" != masked && "$state" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_masks() {
    local i item unit mask state failed=no
    for ((i=${#APT_UPDATES_MASKED_STATES[@]}-1; i>=0; i--)); do
        item="${APT_UPDATES_MASKED_STATES[i]}"
        unit="${item%%|*}"
        mask="${item#*|}"
        case "$mask" in
            masked) systemctl mask "$unit" || failed=yes ;;
            masked-runtime) systemctl mask --runtime "$unit" || failed=yes ;;
            *) failed=yes ;;
        esac
    done
    local -A original_mask_by_unit=()
    for item in "${APT_UPDATES_MASKED_STATES[@]}"; do
        unit="${item%%|*}"
        mask="${item#*|}"
        [[ -n "${original_mask_by_unit[$unit]+x}" ]] || original_mask_by_unit["$unit"]="$mask"
    done
    for unit in "${!original_mask_by_unit[@]}"; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" == "${original_mask_by_unit[$unit]}" ]] || failed=yes
    done
    [[ "$failed" == no ]]
}

apt_updates_enable_timers() {
    local timer unit enabled active load_state
    systemctl enable --now "${APT_UPDATES_TIMER_UNITS[@]}" || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null) || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null) || return 1
        [[ "$enabled" == enabled || "$enabled" == enabled-runtime ]] || return 1
        [[ "$active" == active ]] || return 1
    done
    for unit in "${APT_UPDATES_WORKER_UNITS[@]}"; do
        load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || return 1
        [[ "$load_state" == loaded ]] || return 1
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$enabled" != masked && "$enabled" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_disable_timers() {
    local timer enabled active
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        case "$enabled" in masked|masked-runtime) continue ;; enabled|enabled-runtime|disabled|static|indirect) ;; *) return 1 ;; esac
        systemctl disable --now "$timer" || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ "$active" == inactive ]] || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == masked || "$enabled" == masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_timer_states() {
    local i timer old_enabled old_active enabled active failed=no
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        case "$old_enabled" in
            masked|masked-runtime) continue ;;
            enabled) systemctl enable "$timer" || failed=yes ;;
            enabled-runtime)
                systemctl disable "$timer" >/dev/null 2>&1 || true
                systemctl enable --runtime "$timer" || failed=yes
                ;;
            disabled) systemctl disable "$timer" >/dev/null 2>&1 || true ;;
            static|indirect) ;;
            *) failed=yes ;;
        esac
        if [[ "$old_active" == active ]]; then systemctl start "$timer" || failed=yes
        else systemctl stop "$timer" >/dev/null 2>&1 || true
        fi
    done
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        if [[ "$old_enabled" != masked && "$old_enabled" != masked-runtime &&
              "$old_enabled" != static && "$old_enabled" != indirect && "$enabled" != "$old_enabled" ]]; then failed=yes; fi
        if [[ "$old_active" == active && "$active" != active ]]; then failed=yes; fi
        if [[ "$old_active" != active && "$active" == active ]]; then failed=yes; fi
    done
    [[ "$failed" == no ]]
}

apt_updates_prepare_backup_directory() {
    local backup_dir="$1" parent="" owner="" mode="" parent_owner="" parent_mode=""
    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(realpath -e -- "$parent" 2>/dev/null)" == "$parent" ]] || return 1
    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$parent_mode & 0022) == 0 )) || return 1
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then install -d -m 0700 -- "$backup_dir" || return 1; fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$mode" == 700 ]] || return 1
}

apt_updates_create_backup() {
    local source="$1" backup_dir="" backup_file="" backup_gid=""
    backup_dir=$(apt_updates_backup_directory) || return 1
    apt_updates_prepare_backup_directory "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "99zzz-server-security-script-auto-upgrades-" ".bak") || return 1
    if ! cp -a -- "$source" "$backup_file"; then rm -f -- "$backup_file"; return 1; fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    APT_UPDATES_LAST_BACKUP="$backup_file"
}

apt_updates_restore_policy() {
    local target="$1" previous_exists="$2" backup="$3" config_dir="" tmp=""
    config_dir=$(apt_updates_config_directory) || return 1
    if [[ "$previous_exists" == yes ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] || return 1
        tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.restore.XXXXXX") || return 1
        if ! cp -a -- "$backup" "$tmp"; then rm -f -- "$tmp"; return 1; fi
        mv -fT -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$target" || return 1
    fi
    apt_updates_policy_matches_previous
}

# update_mode: enable|disable|keep; reboot_mode: enable|disable|keep.
apt_updates_write_policy() {
    local update_mode="$1" reboot_mode="$2" config_dir="" target="" dir_owner="" dir_gid="" dir_mode=""
    local target_owner="" target_mode="" target_links="" tmp="" previous_exists=no value
    local expected_enable="" expected_lists="" expected_upgrades="" expected_reboot="" expected_with_users="" expected_reboot_time=""
    APT_UPDATES_LAST_BACKUP=""
    APT_UPDATES_LAST_TARGET=""
    APT_UPDATES_PREVIOUS_EXISTS=no
    apt_updates_capture_policy || return 1

    case "$update_mode" in
        enable) expected_enable=1; expected_lists=1; expected_upgrades=1 ;;
        disable) expected_enable=0; expected_lists=0; expected_upgrades=0 ;;
        keep)
            expected_enable="$APT_UPDATES_PREVIOUS_ENABLE"
            expected_lists="$APT_UPDATES_PREVIOUS_LISTS"
            expected_upgrades="$APT_UPDATES_PREVIOUS_UPGRADES"
            ;;
        *) return 1 ;;
    esac
    case "$reboot_mode" in
        enable)
            expected_reboot=true
            expected_with_users=true
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            if [[ "$expected_reboot_time" == unset || "$expected_reboot_time" == now ]]; then expected_reboot_time=04:38; fi
            ;;
        disable)
            expected_reboot=false
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        keep)
            expected_reboot="$APT_UPDATES_PREVIOUS_REBOOT"
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        *) return 1 ;;
    esac
    for value in "$expected_enable" "$expected_lists" "$expected_upgrades"; do
        [[ "$value" == unset || "$value" == 0 || "$value" == 1 ]] || return 1
    done
    for value in "$expected_reboot" "$expected_with_users"; do
        [[ "$value" == unset || "$value" == true || "$value" == false ]] || return 1
    done
    if [[ "$expected_reboot_time" != unset ]]; then
        [[ "$expected_reboot_time" == now || "$expected_reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ || "$expected_reboot_time" =~ ^\+[0-9]+$ ]] || return 1
    fi

    command -v apt-config >/dev/null 2>&1 || return 1
    config_dir=$(apt_updates_config_directory) || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    [[ "$(realpath -e -- "$config_dir" 2>/dev/null)" == "$config_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    dir_gid=$(stat -c '%g' -- "$config_dir" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    target="$config_dir/$APT_UPDATES_MANAGED_FILENAME"
    [[ ! -L "$target" ]] || return 1
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || return 1
        grep -Fqx -- "$APT_UPDATES_MANAGED_MARKER" "$target" || return 2
        target_owner=$(stat -c '%u' -- "$target" 2>/dev/null) || return 1
        [[ "$target_owner" == "$EUID" ]] || return 1
        target_mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
        [[ "$target_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$target_mode & 0022) == 0 )) || return 1
        target_links=$(stat -c '%h' -- "$target" 2>/dev/null) || return 1
        [[ "$target_links" == 1 ]] || return 1
        apt_updates_create_backup "$target" || return 3
        previous_exists=yes
    fi

    tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.tmp.XXXXXX") || return 1
    if ! {
        printf '%s\n' "$APT_UPDATES_MANAGED_MARKER"
        printf '%s\n' '// This drop-in intentionally sorts after xPROMSx 99zz-3x-ui-auto-nginx.'
        [[ "$expected_enable" == unset ]] || printf 'APT::Periodic::Enable "%s";\n' "$expected_enable"
        [[ "$expected_lists" == unset ]] || printf 'APT::Periodic::Update-Package-Lists "%s";\n' "$expected_lists"
        [[ "$expected_upgrades" == unset ]] || printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$expected_upgrades"
        [[ "$expected_reboot" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot "%s";\n' "$expected_reboot"
        [[ "$expected_with_users" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-WithUsers "%s";\n' "$expected_with_users"
        [[ "$expected_reboot_time" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$expected_reboot_time"
    } > "$tmp"; then rm -f -- "$tmp"; return 1; fi
    if ! chmod 0644 -- "$tmp" || ! chown "$EUID:$dir_gid" -- "$tmp" || ! mv -fT -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    APT_UPDATES_LAST_TARGET="$target"
    APT_UPDATES_PREVIOUS_EXISTS="$previous_exists"
    if ! apt_updates_policy_expectations_match "$expected_enable" "$expected_lists" "$expected_upgrades" \
        "$expected_reboot" "$expected_with_users" "$expected_reboot_time"; then
        apt_updates_restore_policy "$target" "$previous_exists" "$APT_UPDATES_LAST_BACKUP" || true
        return 4
    fi
    return 0
}

apt_updates_policy_expectations_match() {
    local expected_enable="$1" expected_lists="$2" expected_upgrades="$3"
    local expected_reboot="$4" expected_with_users="$5" expected_reboot_time="$6"
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$expected_enable" && "$lists" == "$expected_lists" &&
       "$upgrades" == "$expected_upgrades" && "$reboot" == "$expected_reboot" &&
       "$with_users" == "$expected_with_users" && "$reboot_time" == "$expected_reboot_time" ]]
}

apt_updates_install_package() {
    local rc=0
    apt_updates_package_installed && return 0
    command -v apt-get >/dev/null 2>&1 || return 3
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get update || return 4
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get install -y --no-install-recommends unattended-upgrades || return 5
    apt_updates_package_installed || return 6
    return 0
}

apt_updates_rollback_timer_change() {
    local target="$1" previous_exists="$2" backup="$3" failed=no
    if [[ -n "$target" ]]; then apt_updates_restore_policy "$target" "$previous_exists" "$backup" || failed=yes; fi
    apt_updates_restore_timer_states || failed=yes
    apt_updates_restore_masks || failed=yes
    [[ "$failed" == no ]]
}

apt_updates_enable() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_install_package; then :; else rc=$?; return "$((10 + rc))"; fi
    apt_updates_snapshot_timer_states || return 4
    apt_updates_unmask_apt_units || {
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return 5
    }
    if apt_updates_write_policy enable keep; then :; else
        rc=$?
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return "$((20 + rc))"
    fi
    if ! apt_updates_enable_timers; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 30
    fi
    if ! apt_updates_periodic_config_is 1; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 32
    fi
    return 0
}

apt_updates_disable() {
    local rc=0 rollback_failed=no
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    apt_updates_snapshot_timer_states || return 4
    if apt_updates_write_policy disable keep; then :; else
        rc=$?
        return "$((10 + rc))"
    fi
    if ! apt_updates_disable_timers || ! apt_updates_periodic_config_is 0; then
        apt_updates_restore_policy "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || rollback_failed=yes
        apt_updates_restore_timer_states || rollback_failed=yes
        [[ "$rollback_failed" == no ]] || return 31
        return 30
    fi
    return 0
}

apt_updates_set_reboot() {
    local mode="$1" rc=0 expected
    apt_updates_require_root || return 1
    case "$mode" in enable|disable) ;; *) return 1 ;; esac
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_write_policy keep "$mode"; then
        [[ "$mode" == enable ]] && expected=true || expected=false
        apt_updates_reboot_config_is "$expected"
    else
        rc=$?
        return "$((10 + rc))"
    fi
}

apt_updates_dry_run() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_package_installed || return 2
    command -v unattended-upgrade >/dev/null 2>&1 || return 2
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 3 ;; *) return 4 ;; esac
    unattended-upgrade --dry-run -v
}

apt_updates_timezone() {
    local timezone=""
    if command -v timedatectl >/dev/null 2>&1; then timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true); fi
    if [[ -z "$timezone" && -r /etc/timezone ]]; then read -r timezone < /etc/timezone || true; fi
    printf '%s\n' "${timezone:-unknown}"
}

apt_updates_add_audit_rows() {
    local enable="unset" lists="unset" upgrades="unset" reboot="false"
    local reboot_time="now" with_users="true" timezone="" timer_state="" timer_details=""
    local i timer label
    if apt_updates_package_installed; then audit_add OK "Automatic updates package" "unattended-upgrades installed"
    else audit_add WARN "Automatic updates package" "unattended-upgrades not installed"; fi
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset 2>/dev/null || printf 'unset')
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset 2>/dev/null || printf 'unset')
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset 2>/dev/null || printf 'unset')
    if [[ "$enable" == 0 || "$lists" == 0 || "$upgrades" == 0 ]]; then
        audit_add WARN "APT periodic policy" "$(ui updates_policy_disabled)"
    elif [[ "$lists" == 1 && "$upgrades" == 1 ]]; then
        audit_add OK "APT periodic policy" "$(ui updates_policy_enabled)"
    else
        audit_add INFO "APT periodic policy" "$(ui updates_policy_partial)"
    fi

    audit_add_section "$(ui updates_section_timers)"
    for i in "${!APT_UPDATES_TIMER_UNITS[@]}"; do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        if [[ "$timer" == apt-daily.timer ]]; then label="APT package-list timer"; else label="APT security-upgrade timer"; fi
        timer_state=$(apt_updates_timer_state "$timer" 2>/dev/null || printf 'unknown/unknown')
        if [[ "$timer_state" == enabled/active ]]; then audit_add OK "$label" "$timer_state"
        else audit_add WARN "$label" "$timer_state"; fi
        timer_details=$(apt_updates_timer_details "$timer" 2>/dev/null || printf 'Not configured')
        audit_add INFO "APT timer schedule" "$timer: $timer_details"
    done

    audit_add_section "$(ui updates_section_reboot)"
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'unknown')
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time now 2>/dev/null || printf 'unknown')
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers true 2>/dev/null || printf 'unknown')
    timezone=$(apt_updates_timezone)
    if [[ "$reboot" == true ]]; then audit_add WARN "Automatic reboot" "Enabled"
    elif [[ "$reboot" == false ]]; then audit_add OK "Automatic reboot" "Disabled"
    else audit_add WARN "Automatic reboot" "Unknown"; fi
    audit_add INFO "Reboot time" "$reboot_time (VPS local time)"
    if [[ "$with_users" == true ]]; then audit_add WARN "Reboot with logged-in users" "Yes; active sessions may be interrupted"
    elif [[ "$with_users" == false ]]; then audit_add INFO "Reboot with logged-in users" "No; active sessions are considered"
    else audit_add INFO "Reboot with logged-in users" "$with_users"; fi
    audit_add INFO "VPS time zone" "$timezone"
    audit_add INFO "Update origins" "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved"
}

apt_updates_show_status() {
    audit_reset
    audit_add_section "$(ui updates_section_apt)"
    apt_updates_add_audit_rows
    audit_print
}

apt_updates_enable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_enable_warning)"
    read -r -p "$(ui updates_confirm_enable) " confirm || return
    if [[ "$confirm" != ENABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_enable; then
        success "$(ui updates_enable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2|12) error "$(ui updates_lock_busy)" ;;
            3|13) error "$(ui updates_lock_check_failed)" ;;
            4|5) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31|32) error "$(ui updates_config_verify_failed)" ;;
            14|15|16) error "$(ui updates_package_install_failed)" ;;
            21) error "$(ui updates_config_unsafe)" ;;
            22) error "$(ui updates_config_unmanaged)" ;;
            23) error "$(ui updates_enable_failed)" ;;
            24) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_disable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_disable_warning)"
    read -r -p "$(ui updates_confirm_disable) " confirm || return
    if [[ "$confirm" != DISABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_disable; then
        success "$(ui updates_disable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            4) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_disable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_toggle_reboot_interactive() {
    local current="" mode="" confirm="" rc=0
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
    if [[ "$current" == true ]]; then
        mode=disable
        warning "$(ui updates_reboot_disable_warning)"
        read -r -p "$(ui updates_confirm_reboot_disable) " confirm || return
        [[ "$confirm" == DISABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    else
        mode=enable
        warning "$(ui updates_reboot_enable_warning)"
        read -r -p "$(ui updates_confirm_reboot_enable) " confirm || return
        [[ "$confirm" == ENABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    fi
    if apt_updates_set_reboot "$mode"; then
        if [[ "$mode" == enable ]]; then success "$(ui updates_reboot_enable_success)"
        else success "$(ui updates_reboot_disable_success)"; fi
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

apt_updates_dry_run_interactive() {
    local rc=0
    if ! apt_updates_package_installed; then error "$(ui updates_dryrun_missing)"
    else
        info "$(ui updates_dryrun_start)"
        if apt_updates_dry_run; then success "$(ui updates_dryrun_success)"
        else
            rc=$?
            case "$rc" in 3) error "$(ui updates_lock_busy)" ;; 4) error "$(ui updates_lock_check_failed)" ;; *) error "$(ui updates_dryrun_failed) (code $rc)" ;; esac
        fi
    fi
    pause_menu
}

apt_updates_menu() {
    local choice="" reboot_state="false" updates_action="enable"
    while true; do
        show_header
        screen_title updates_title
        apt_updates_show_status
        reboot_state=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
        printf '\n'
        if apt_updates_periodic_config_is 1; then
            updates_action=disable
            menu_item 1 updates_menu_updates_disable
        else
            updates_action=enable
            menu_item 1 updates_menu_updates_enable
        fi
        if [[ "$reboot_state" == true ]]; then menu_item 2 updates_menu_reboot_disable
        else menu_item 2 updates_menu_reboot_enable; fi
        menu_item 3 updates_menu_3
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1)
                if [[ "$updates_action" == enable ]]; then apt_updates_enable_interactive
                else apt_updates_disable_interactive; fi
                ;;
            2) apt_updates_toggle_reboot_interactive ;;
            3) apt_updates_dry_run_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_updates() {
    apt_updates_add_audit_rows
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b\n\n' "$CYAN$(ui system_audit_title)$NC"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        screen_title main_title
        menu_item 1 main_1
        menu_item 2 main_2
        menu_item 3 main_3
        menu_item 4 main_4
        menu_item 5 main_5
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || exit 0
        case "$choice" in
            1) audit_basic ;;
            2) ssh_configuration_menu ;;
            3) firewall_settings_menu ;;
            4) apt_updates_menu ;;
            5) fail2ban_menu ;;
            0) log_action 'Exited'; printf '\n'; success "$(ui exit_done)"; exit 0 ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    select_language
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    check_os
    initialize
    main_menu
fi
 "$FAIL2BAN_EMAIL_CONFIG"; then
        [[ -s "$FAIL2BAN_EMAIL_SECRET" && "$(stat -c '%a' "$FAIL2BAN_EMAIL_SECRET" 2>/dev/null)" == 600 ]] || return 1
    fi
}

fail2ban_email_write_config() {
    local host="$1" port="$2" tls_mode="$3" sender="$4" recipient="$5" auth="$6" username="$7" password="$8"
    local config_tmp='' secret_tmp='' stamp='' secret_backup=''
    fail2ban_email_validate_values "$host" "$port" "$tls_mode" "$sender" "$recipient" "$auth" "$username" "$password" || return 2
    command -v msmtp >/dev/null 2>&1 || return 3
    install -d -m 0755 "$(dirname -- "$FAIL2BAN_EMAIL_CONFIG")" "$(dirname -- "$FAIL2BAN_EMAIL_SECRET")" || return 1
    if [[ -e "$FAIL2BAN_EMAIL_CONFIG" ]] && ! grep -Fq '# Managed by Server Security Configuration Script.' "$FAIL2BAN_EMAIL_CONFIG"; then return 4; fi
    install -d -m 0700 "$FAIL2BAN_EMAIL_BACKUP_DIR" || return 1
    stamp="$(date +%Y%m%d_%H%M%S)_$"
    [[ ! -f "$FAIL2BAN_EMAIL_CONFIG" ]] || cp -a "$FAIL2BAN_EMAIL_CONFIG" "$FAIL2BAN_EMAIL_BACKUP_DIR/msmtp-fail2ban.conf.$stamp.bak" || return 1
    if [[ -f "$FAIL2BAN_EMAIL_SECRET" ]]; then
        secret_backup="$FAIL2BAN_EMAIL_BACKUP_DIR/msmtp-fail2ban.pass.$stamp.bak"
        cp -a "$FAIL2BAN_EMAIL_SECRET" "$secret_backup" || return 1
    fi
    config_tmp=$(mktemp "$FAIL2BAN_EMAIL_CONFIG.XXXXXX") || return 1
    if [[ "$auth" == yes ]]; then
        secret_tmp=$(mktemp "$FAIL2BAN_EMAIL_SECRET.XXXXXX") || { rm -f "$config_tmp"; return 1; }
        printf '%s' "$password" > "$secret_tmp" && chmod 0600 "$secret_tmp" || { rm -f "$config_tmp" "$secret_tmp"; return 1; }
    fi
    {
        printf '# Managed by Server Security Configuration Script.\n# notification-recipient: %s\n\n' "$recipient"
        printf 'defaults\nauth %s\n' "$auth"
        case "$tls_mode" in
            starttls) printf 'tls on\ntls_starttls on\n' ;;
            tls) printf 'tls on\ntls_starttls off\n' ;;
            none) printf 'tls off\n' ;;
        esac
        printf 'tls_certcheck on\ntls_trust_file /etc/ssl/certs/ca-certificates.crt\n\n'
        printf 'account fail2ban\nhost %s\nport %s\nfrom %s\n' "$host" "$port" "$sender"
        if [[ "$auth" == yes ]]; then printf 'user %s\npasswordeval "cat %s"\n' "$username" "$FAIL2BAN_EMAIL_SECRET"; fi
        printf '\naccount default : fail2ban\n'
    } > "$config_tmp" || { rm -f "$config_tmp" "$secret_tmp"; return 1; }
    chmod 0600 "$config_tmp" || { rm -f "$config_tmp" "$secret_tmp"; return 1; }
    if ! msmtp --file="$config_tmp" --account=fail2ban --pretend >/dev/null 2>&1; then
        rm -f "$config_tmp" "$secret_tmp"
        return 5
    fi
    if [[ "$auth" == yes ]]; then
        mv -f "$secret_tmp" "$FAIL2BAN_EMAIL_SECRET" || { rm -f "$config_tmp" "$secret_tmp"; return 1; }
    fi
    if ! mv -f "$config_tmp" "$FAIL2BAN_EMAIL_CONFIG"; then
        if [[ "$auth" == yes ]]; then
            if [[ -n "$secret_backup" ]]; then cp -a "$secret_backup" "$FAIL2BAN_EMAIL_SECRET"
            else rm -f "$FAIL2BAN_EMAIL_SECRET"; fi
        fi
        rm -f "$config_tmp"
        return 1
    fi
    [[ "$auth" == yes ]] || rm -f "$FAIL2BAN_EMAIL_SECRET"
}

fail2ban_email_ensure_msmtp() {
    if command -v msmtp >/dev/null 2>&1; then return 0; fi
    local answer=''
    read -r -p "$(ui fail2ban_email_msmtp_install) " answer || return 1
    [[ "$answer" == yes || "$answer" == YES || "$answer" == y || "$answer" == Y ]] || return 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y msmtp
}

fail2ban_email_configure_interactive() {
    local host='' port=587 tls_mode=starttls sender='' recipient='' auth=yes username='' password='' answer=''
    [[ "$EUID" -eq 0 ]] || { error "$(ui fail2ban_operation_failed)"; return 1; }
    fail2ban_email_ensure_msmtp || { error "$(ui fail2ban_email_msmtp_missing)"; return 1; }
    read -r -p "$(ui fail2ban_email_host): " host || return 1
    read -r -p "$(ui fail2ban_email_port) [$port]: " answer || return 1
    [[ -z "$answer" ]] || port="$answer"
    read -r -p "$(ui fail2ban_email_tls) [$tls_mode]: " answer || return 1
    [[ -z "$answer" ]] || tls_mode="$answer"
    read -r -p "$(ui fail2ban_email_sender): " sender || return 1
    read -r -p "$(ui fail2ban_email_recipient): " recipient || return 1
    read -r -p "$(ui fail2ban_email_auth) [$auth]: " answer || return 1
    [[ -z "$answer" ]] || auth="$answer"
    if [[ "$auth" == yes ]]; then
        read -r -p "$(ui fail2ban_email_username): " username || return 1
        read -r -s -p "$(ui fail2ban_email_password): " password || return 1
        printf '\n'
    fi
    if ! fail2ban_email_validate_values "$host" "$port" "$tls_mode" "$sender" "$recipient" "$auth" "$username" "$password"; then
        error "$(ui fail2ban_email_invalid)"; return 2
    fi
    if fail2ban_email_write_config "$host" "$port" "$tls_mode" "$sender" "$recipient" "$auth" "$username" "$password"; then
        success "$(ui fail2ban_email_config_saved)"
        log_action "Fail2Ban SMTP configuration updated (host=$host, port=$port, TLS=$tls_mode, auth=$auth)"
    else
        error "$(ui fail2ban_email_config_failed)"; return 1
    fi
}

fail2ban_email_send_test() {
    local recipient sender
    fail2ban_email_configured || { error "$(ui fail2ban_email_not_configured)"; return 1; }
    recipient=$(sed -n 's/^# notification-recipient: //p' "$FAIL2BAN_EMAIL_CONFIG" | head -n1)
    sender=$(sed -n 's/^from[[:space:]]\+//p' "$FAIL2BAN_EMAIL_CONFIG" | head -n1)
    [[ -n "$recipient" && -n "$sender" ]] || { error "$(ui fail2ban_email_config_failed)"; return 1; }
    if printf 'From: %s\nTo: %s\nSubject: Fail2Ban SMTP test\n\nThis is a test message from Server Security Configuration Script.\n' "$sender" "$recipient" |
        msmtp --file="$FAIL2BAN_EMAIL_CONFIG" --account=fail2ban "$recipient"; then
        success "$(ui fail2ban_email_test_success)"; return 0
    fi
    error "$(ui fail2ban_email_test_failed)"; return 1
}

fail2ban_email_remove_config() {
    local answer='' stamp
    if [[ -f "$FAIL2BAN_EMAIL_CONFIG" ]] && ! grep -Fq '# Managed by Server Security Configuration Script.' "$FAIL2BAN_EMAIL_CONFIG"; then
        error "$(ui fail2ban_email_config_failed)"; return 1
    fi
    read -r -p "$(ui fail2ban_email_remove_confirm) " answer || return 1
    [[ "$answer" == DELETE ]] || { info "$(ui no_changes)"; return 1; }
    install -d -m 0700 "$FAIL2BAN_EMAIL_BACKUP_DIR" || return 1
    stamp="$(date +%Y%m%d_%H%M%S)_$"
    [[ ! -f "$FAIL2BAN_EMAIL_CONFIG" ]] || cp -a "$FAIL2BAN_EMAIL_CONFIG" "$FAIL2BAN_EMAIL_BACKUP_DIR/msmtp-fail2ban.conf.$stamp.bak" || return 1
    [[ ! -f "$FAIL2BAN_EMAIL_SECRET" ]] || cp -a "$FAIL2BAN_EMAIL_SECRET" "$FAIL2BAN_EMAIL_BACKUP_DIR/msmtp-fail2ban.pass.$stamp.bak" || return 1
    rm -f "$FAIL2BAN_EMAIL_CONFIG" "$FAIL2BAN_EMAIL_SECRET" || return 1
    success "$(ui fail2ban_email_removed)"
    log_action "Fail2Ban SMTP configuration removed"
}

fail2ban_email_screen() {
    local choice=''
    show_header
    screen_title fail2ban_menu_email
    if ! fail2ban_package_installed; then warning "$(ui fail2ban_not_installed)"; pause_menu; return; fi
    if fail2ban_email_configured; then info "$(ui fail2ban_email_status_ready)"; else warning "$(ui fail2ban_email_status_missing)"; fi
    printf '\n'
    menu_item 1 fail2ban_email_configure
    menu_item 2 fail2ban_email_test
    menu_item 3 fail2ban_email_remove
    printf '\n'
    separator
    menu_item 0 back
    read -r -p "$(ui select_option): " choice || return
    case "$choice" in
        1) fail2ban_email_configure_interactive; pause_menu ;;
        2) fail2ban_email_send_test; pause_menu ;;
        3) fail2ban_email_remove_config; pause_menu ;;
        0) return ;;
        *) warning "$(ui invalid_choice)"; pause_menu ;;
    esac
}

fail2ban_menu() {
    local choice=''
    while true; do
        show_header
        screen_title fail2ban_title
        audit_reset
        audit_fail2ban
        audit_print
        printf '\n'
        if fail2ban_package_installed; then menu_item 1 fail2ban_menu_remove
        else menu_item 1 fail2ban_menu_install; fi
        menu_item 2 fail2ban_menu_settings
        menu_item 3 fail2ban_menu_email
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1) fail2ban_install_remove_interactive ;;
            2) fail2ban_settings_screen ;;
            3) fail2ban_email_screen ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_swap() {
    local total
    total=$(awk '/SwapTotal:/ {print $2}' /proc/meminfo)
    if (( ${total:-0} > 0 )) && swapon --show --noheadings 2>/dev/null | grep -q .; then
        audit_add OK "Swap" "Active; total configured: ${total} KiB"
    else
        audit_add WARN "Swap" "No active swap detected"
    fi
}

# Automatic APT security updates, compatible with xPROMSx/3x-ui-auto-nginx.
# xPROMSx owns 99zz-3x-ui-auto-nginx and its timer drop-ins. This file sorts
# after that APT policy and overrides only explicit user choices.
APT_UPDATES_MANAGED_FILENAME="99zzz-server-security-script-auto-upgrades.conf"
APT_UPDATES_MANAGED_MARKER="// Managed by Server Security Configuration Script. Do not edit by hand."
APT_UPDATES_TEST_MODE=no
APT_UPDATES_TIMER_UNITS=(apt-daily.timer apt-daily-upgrade.timer)
APT_UPDATES_WORKER_UNITS=(apt-daily.service apt-daily-upgrade.service unattended-upgrades.service)
APT_UPDATES_LAST_BACKUP=""
APT_UPDATES_LAST_TARGET=""
APT_UPDATES_PREVIOUS_EXISTS=no
APT_UPDATES_PREVIOUS_ENABLE=""
APT_UPDATES_PREVIOUS_LISTS=""
APT_UPDATES_PREVIOUS_UPGRADES=""
APT_UPDATES_PREVIOUS_REBOOT=""
APT_UPDATES_PREVIOUS_WITH_USERS=""
APT_UPDATES_PREVIOUS_REBOOT_TIME=""
APT_UPDATES_TIMER_ENABLED=()
APT_UPDATES_TIMER_ACTIVE=()
APT_UPDATES_MASKED_STATES=()

apt_updates_config_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_CONFIG_DIR"
    else printf '%s\n' "/etc/apt/apt.conf.d"; fi
}

apt_updates_backup_directory() {
    if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then printf '%s\n' "$APT_UPDATES_TEST_BACKUP_DIR"
    else printf '%s\n' "/var/backups/apt"; fi
}

apt_updates_require_root() {
    [[ "$EUID" -eq 0 || "$APT_UPDATES_TEST_MODE" == yes ]]
}

apt_updates_package_installed() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q '^install ok installed$'
}

# Return codes: 0=clear, 1=busy, 2=unable to inspect.
apt_updates_locks_clear() {
    local lock_path rc process
    if command -v fuser >/dev/null 2>&1; then
        if [[ "$APT_UPDATES_TEST_MODE" == yes ]]; then
            for lock_path in \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock-frontend" \
                "$APT_UPDATES_TEST_LOCK_DIR/dpkg.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-lists.lock" \
                "$APT_UPDATES_TEST_LOCK_DIR/apt-archives.lock"; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        else
            for lock_path in \
                /var/lib/dpkg/lock-frontend \
                /var/lib/dpkg/lock \
                /var/lib/apt/lists/lock \
                /var/cache/apt/archives/lock; do
                [[ -e "$lock_path" ]] || continue
                if fuser -s "$lock_path" >/dev/null 2>&1; then return 1; else rc=$?; fi
                (( rc == 1 )) || return 2
            done
        fi
        return 0
    fi
    command -v pgrep >/dev/null 2>&1 || return 2
    for process in apt apt-get dpkg unattended-upgrade; do
        if pgrep -x "$process" >/dev/null 2>&1; then return 1; else rc=$?; fi
        (( rc == 1 )) || return 2
    done
    return 0
}

apt_updates_read_config_value() {
    local key="$1" fallback="$2" dump value
    command -v apt-config >/dev/null 2>&1 || return 1
    dump=$(apt-config dump 2>/dev/null) || return 1
    value=$(awk -v key="$key" '
        $1 == key { value=$2; gsub(/[";]/, "", value) }
        END { if (value != "") print value }
    ' <<< "$dump")
    if [[ -n "$value" ]]; then printf '%s\n' "$value"; else printf '%s\n' "$fallback"; fi
}

apt_updates_capture_policy() {
    APT_UPDATES_PREVIOUS_ENABLE=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    APT_UPDATES_PREVIOUS_LISTS=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    APT_UPDATES_PREVIOUS_UPGRADES=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    APT_UPDATES_PREVIOUS_WITH_USERS=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    APT_UPDATES_PREVIOUS_REBOOT_TIME=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
}

apt_updates_periodic_config_is() {
    local expected="$1" enable lists upgrades
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    [[ "$enable" == "$expected" && "$lists" == "$expected" && "$upgrades" == "$expected" ]]
}

apt_updates_reboot_config_is() {
    local expected="$1" current
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    [[ "$current" == "$expected" ]]
}

apt_updates_policy_matches_previous() {
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$APT_UPDATES_PREVIOUS_ENABLE" &&
       "$lists" == "$APT_UPDATES_PREVIOUS_LISTS" &&
       "$upgrades" == "$APT_UPDATES_PREVIOUS_UPGRADES" &&
       "$reboot" == "$APT_UPDATES_PREVIOUS_REBOOT" &&
       "$with_users" == "$APT_UPDATES_PREVIOUS_WITH_USERS" &&
       "$reboot_time" == "$APT_UPDATES_PREVIOUS_REBOOT_TIME" ]]
}

apt_updates_timer_state() {
    local timer="$1" enabled="" active=""
    command -v systemctl >/dev/null 2>&1 || { printf 'unavailable'; return 1; }
    enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
    active=$(systemctl is-active "$timer" 2>/dev/null || true)
    [[ -n "$enabled" ]] || enabled=unknown
    [[ -n "$active" ]] || active=unknown
    printf '%s/%s' "$enabled" "$active"
}

apt_updates_timer_details() {
    local timer="$1" raw calendars random_delay accuracy persistent calendar_text delay_text accuracy_text persistent_text
    command -v systemctl >/dev/null 2>&1 || { ui updates_timer_not_configured; return 0; }
    raw=$(LC_ALL=C systemctl show "$timer" -p TimersCalendar -p RandomizedDelayUSec -p AccuracyUSec -p Persistent 2>/dev/null) || {
        ui updates_timer_not_configured
        return 0
    }

    calendars=$(grep -oE 'OnCalendar=[^;}]*' <<< "$raw" | sed 's/^OnCalendar=//' | paste -sd ',' - | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
    [[ -n "$calendars" ]] || calendars=$(sed -n 's/^TimersCalendar=//p' <<< "$raw" | tr '{};' ' ' | xargs 2>/dev/null)
    [[ -n "$calendars" ]] || calendars=unknown
    random_delay=$(sed -n 's/^RandomizedDelayUSec=//p' <<< "$raw" | tail -n1)
    accuracy=$(sed -n 's/^AccuracyUSec=//p' <<< "$raw" | tail -n1)
    persistent=$(sed -n 's/^Persistent=//p' <<< "$raw" | tail -n1)

    calendar_text="$calendars"
    if [[ "$calendars" =~ ^\*-[*]-[*][[:space:]]([0-9]{2}:[0-9]{2}(:[0-9]{2})?)$ ]]; then
        calendar_text="$(ui updates_schedule_daily) ${BASH_REMATCH[1]}"
    fi
    case "$random_delay" in
        0|0us|0s|"") delay_text="$(ui updates_schedule_no_delay)" ;;
        *) delay_text="$random_delay" ;;
    esac
    case "$accuracy" in
        1min) accuracy_text="$(ui updates_schedule_one_minute)" ;;
        0|0us|0s|"") accuracy_text="$(ui updates_schedule_default)" ;;
        *) accuracy_text="$accuracy" ;;
    esac
    case "$persistent" in
        yes) persistent_text="$(ui updates_schedule_catch_up_yes)" ;;
        no) persistent_text="$(ui updates_schedule_catch_up_no)" ;;
        *) persistent_text="$(ui updates_schedule_unknown)" ;;
    esac
    printf '%s; %s: %s; %s: %s; %s: %s' \
        "$calendar_text" "$(ui updates_schedule_delay)" "$delay_text" \
        "$(ui updates_schedule_accuracy)" "$accuracy_text" \
        "$(ui updates_schedule_missed)" "$persistent_text"
}

apt_updates_snapshot_timer_states() {
    local timer enabled active
    APT_UPDATES_TIMER_ENABLED=()
    APT_UPDATES_TIMER_ACTIVE=()
    command -v systemctl >/dev/null 2>&1 || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        systemctl cat "$timer" >/dev/null 2>&1 || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ -n "$enabled" ]] || enabled=unknown
        [[ -n "$active" ]] || active=unknown
        case "$enabled" in enabled|enabled-runtime|disabled|masked|masked-runtime|static|indirect) ;; *) return 1 ;; esac
        case "$active" in active|inactive|failed) ;; *) return 1 ;; esac
        APT_UPDATES_TIMER_ENABLED+=("$enabled")
        APT_UPDATES_TIMER_ACTIVE+=("$active")
    done
    return 0
}

apt_updates_unmask_apt_units() {
    local unit state retry
    APT_UPDATES_MASKED_STATES=()
    for unit in "${APT_UPDATES_TIMER_UNITS[@]}" "${APT_UPDATES_WORKER_UNITS[@]}"; do
        retry=0
        while (( retry < 2 )); do
            retry=$((retry + 1))
            state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
            case "$state" in
                masked)
                    systemctl unmask "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked")
                    ;;
                masked-runtime)
                    systemctl unmask --runtime "$unit" || return 1
                    APT_UPDATES_MASKED_STATES+=("$unit|masked-runtime")
                    ;;
                enabled|enabled-runtime|disabled|static|indirect|not-found|"") break ;;
                *) return 1 ;;
            esac
        done
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" != masked && "$state" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_masks() {
    local i item unit mask state failed=no
    for ((i=${#APT_UPDATES_MASKED_STATES[@]}-1; i>=0; i--)); do
        item="${APT_UPDATES_MASKED_STATES[i]}"
        unit="${item%%|*}"
        mask="${item#*|}"
        case "$mask" in
            masked) systemctl mask "$unit" || failed=yes ;;
            masked-runtime) systemctl mask --runtime "$unit" || failed=yes ;;
            *) failed=yes ;;
        esac
    done
    local -A original_mask_by_unit=()
    for item in "${APT_UPDATES_MASKED_STATES[@]}"; do
        unit="${item%%|*}"
        mask="${item#*|}"
        [[ -n "${original_mask_by_unit[$unit]+x}" ]] || original_mask_by_unit["$unit"]="$mask"
    done
    for unit in "${!original_mask_by_unit[@]}"; do
        state=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$state" == "${original_mask_by_unit[$unit]}" ]] || failed=yes
    done
    [[ "$failed" == no ]]
}

apt_updates_enable_timers() {
    local timer unit enabled active load_state
    systemctl enable --now "${APT_UPDATES_TIMER_UNITS[@]}" || return 1
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null) || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null) || return 1
        [[ "$enabled" == enabled || "$enabled" == enabled-runtime ]] || return 1
        [[ "$active" == active ]] || return 1
    done
    for unit in "${APT_UPDATES_WORKER_UNITS[@]}"; do
        load_state=$(systemctl show "$unit" -p LoadState --value 2>/dev/null) || return 1
        [[ "$load_state" == loaded ]] || return 1
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null || true)
        [[ "$enabled" != masked && "$enabled" != masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_disable_timers() {
    local timer enabled active
    for timer in "${APT_UPDATES_TIMER_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        case "$enabled" in masked|masked-runtime) continue ;; enabled|enabled-runtime|disabled|static|indirect) ;; *) return 1 ;; esac
        systemctl disable --now "$timer" || return 1
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        [[ "$active" == inactive ]] || return 1
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        [[ "$enabled" == disabled || "$enabled" == static || "$enabled" == masked || "$enabled" == masked-runtime ]] || return 1
    done
    return 0
}

apt_updates_restore_timer_states() {
    local i timer old_enabled old_active enabled active failed=no
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        case "$old_enabled" in
            masked|masked-runtime) continue ;;
            enabled) systemctl enable "$timer" || failed=yes ;;
            enabled-runtime)
                systemctl disable "$timer" >/dev/null 2>&1 || true
                systemctl enable --runtime "$timer" || failed=yes
                ;;
            disabled) systemctl disable "$timer" >/dev/null 2>&1 || true ;;
            static|indirect) ;;
            *) failed=yes ;;
        esac
        if [[ "$old_active" == active ]]; then systemctl start "$timer" || failed=yes
        else systemctl stop "$timer" >/dev/null 2>&1 || true
        fi
    done
    for ((i=0; i<${#APT_UPDATES_TIMER_UNITS[@]}; i++)); do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        old_enabled="${APT_UPDATES_TIMER_ENABLED[i]}"
        old_active="${APT_UPDATES_TIMER_ACTIVE[i]}"
        enabled=$(systemctl is-enabled "$timer" 2>/dev/null || true)
        active=$(systemctl is-active "$timer" 2>/dev/null || true)
        if [[ "$old_enabled" != masked && "$old_enabled" != masked-runtime &&
              "$old_enabled" != static && "$old_enabled" != indirect && "$enabled" != "$old_enabled" ]]; then failed=yes; fi
        if [[ "$old_active" == active && "$active" != active ]]; then failed=yes; fi
        if [[ "$old_active" != active && "$active" == active ]]; then failed=yes; fi
    done
    [[ "$failed" == no ]]
}

apt_updates_prepare_backup_directory() {
    local backup_dir="$1" parent="" owner="" mode="" parent_owner="" parent_mode=""
    [[ "$backup_dir" == /* && "$backup_dir" != "/" ]] || return 1
    parent=$(dirname -- "$backup_dir") || return 1
    [[ -d "$parent" && ! -L "$parent" ]] || return 1
    [[ "$(realpath -e -- "$parent" 2>/dev/null)" == "$parent" ]] || return 1
    parent_owner=$(stat -c '%u' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_owner" == "$EUID" || "$parent_owner" == 0 ]] || return 1
    parent_mode=$(stat -c '%a' -- "$parent" 2>/dev/null) || return 1
    [[ "$parent_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$parent_mode & 0022) == 0 )) || return 1
    [[ ! -L "$backup_dir" ]] || return 1
    if [[ ! -e "$backup_dir" ]]; then install -d -m 0700 -- "$backup_dir" || return 1; fi
    [[ -d "$backup_dir" && ! -L "$backup_dir" ]] || return 1
    owner=$(stat -c '%u' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$owner" == "$EUID" ]] || return 1
    chmod 0700 -- "$backup_dir" || return 1
    mode=$(stat -c '%a' -- "$backup_dir" 2>/dev/null) || return 1
    [[ "$mode" == 700 ]] || return 1
}

apt_updates_create_backup() {
    local source="$1" backup_dir="" backup_file="" backup_gid=""
    backup_dir=$(apt_updates_backup_directory) || return 1
    apt_updates_prepare_backup_directory "$backup_dir" || return 1
    backup_gid=$(stat -c '%g' -- "$backup_dir" 2>/dev/null) || return 1
    backup_file=$(ssh_config_reserve_timestamped_path "$backup_dir" "99zzz-server-security-script-auto-upgrades-" ".bak") || return 1
    if ! cp -a -- "$source" "$backup_file"; then rm -f -- "$backup_file"; return 1; fi
    chmod 0600 -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    chown "$EUID:$backup_gid" -- "$backup_file" 2>/dev/null || {
        chown "$EUID" -- "$backup_file" || { rm -f -- "$backup_file"; return 1; }
    }
    APT_UPDATES_LAST_BACKUP="$backup_file"
}

apt_updates_restore_policy() {
    local target="$1" previous_exists="$2" backup="$3" config_dir="" tmp=""
    config_dir=$(apt_updates_config_directory) || return 1
    if [[ "$previous_exists" == yes ]]; then
        [[ -f "$backup" && ! -L "$backup" ]] || return 1
        tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.restore.XXXXXX") || return 1
        if ! cp -a -- "$backup" "$tmp"; then rm -f -- "$tmp"; return 1; fi
        mv -fT -- "$tmp" "$target" || { rm -f -- "$tmp"; return 1; }
    else
        rm -f -- "$target" || return 1
    fi
    apt_updates_policy_matches_previous
}

# update_mode: enable|disable|keep; reboot_mode: enable|disable|keep.
apt_updates_write_policy() {
    local update_mode="$1" reboot_mode="$2" config_dir="" target="" dir_owner="" dir_gid="" dir_mode=""
    local target_owner="" target_mode="" target_links="" tmp="" previous_exists=no value
    local expected_enable="" expected_lists="" expected_upgrades="" expected_reboot="" expected_with_users="" expected_reboot_time=""
    APT_UPDATES_LAST_BACKUP=""
    APT_UPDATES_LAST_TARGET=""
    APT_UPDATES_PREVIOUS_EXISTS=no
    apt_updates_capture_policy || return 1

    case "$update_mode" in
        enable) expected_enable=1; expected_lists=1; expected_upgrades=1 ;;
        disable) expected_enable=0; expected_lists=0; expected_upgrades=0 ;;
        keep)
            expected_enable="$APT_UPDATES_PREVIOUS_ENABLE"
            expected_lists="$APT_UPDATES_PREVIOUS_LISTS"
            expected_upgrades="$APT_UPDATES_PREVIOUS_UPGRADES"
            ;;
        *) return 1 ;;
    esac
    case "$reboot_mode" in
        enable)
            expected_reboot=true
            expected_with_users=true
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            if [[ "$expected_reboot_time" == unset || "$expected_reboot_time" == now ]]; then expected_reboot_time=04:38; fi
            ;;
        disable)
            expected_reboot=false
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        keep)
            expected_reboot="$APT_UPDATES_PREVIOUS_REBOOT"
            expected_with_users="$APT_UPDATES_PREVIOUS_WITH_USERS"
            expected_reboot_time="$APT_UPDATES_PREVIOUS_REBOOT_TIME"
            ;;
        *) return 1 ;;
    esac
    for value in "$expected_enable" "$expected_lists" "$expected_upgrades"; do
        [[ "$value" == unset || "$value" == 0 || "$value" == 1 ]] || return 1
    done
    for value in "$expected_reboot" "$expected_with_users"; do
        [[ "$value" == unset || "$value" == true || "$value" == false ]] || return 1
    done
    if [[ "$expected_reboot_time" != unset ]]; then
        [[ "$expected_reboot_time" == now || "$expected_reboot_time" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ || "$expected_reboot_time" =~ ^\+[0-9]+$ ]] || return 1
    fi

    command -v apt-config >/dev/null 2>&1 || return 1
    config_dir=$(apt_updates_config_directory) || return 1
    [[ -d "$config_dir" && ! -L "$config_dir" ]] || return 1
    [[ "$(realpath -e -- "$config_dir" 2>/dev/null)" == "$config_dir" ]] || return 1
    dir_owner=$(stat -c '%u' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_owner" == "$EUID" ]] || return 1
    dir_gid=$(stat -c '%g' -- "$config_dir" 2>/dev/null) || return 1
    dir_mode=$(stat -c '%a' -- "$config_dir" 2>/dev/null) || return 1
    [[ "$dir_mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$dir_mode & 0022) == 0 )) || return 1

    target="$config_dir/$APT_UPDATES_MANAGED_FILENAME"
    [[ ! -L "$target" ]] || return 1
    if [[ -e "$target" ]]; then
        [[ -f "$target" ]] || return 1
        grep -Fqx -- "$APT_UPDATES_MANAGED_MARKER" "$target" || return 2
        target_owner=$(stat -c '%u' -- "$target" 2>/dev/null) || return 1
        [[ "$target_owner" == "$EUID" ]] || return 1
        target_mode=$(stat -c '%a' -- "$target" 2>/dev/null) || return 1
        [[ "$target_mode" =~ ^[0-7]{3,4}$ ]] || return 1
        (( (8#$target_mode & 0022) == 0 )) || return 1
        target_links=$(stat -c '%h' -- "$target" 2>/dev/null) || return 1
        [[ "$target_links" == 1 ]] || return 1
        apt_updates_create_backup "$target" || return 3
        previous_exists=yes
    fi

    tmp=$(mktemp "$config_dir/.$APT_UPDATES_MANAGED_FILENAME.tmp.XXXXXX") || return 1
    if ! {
        printf '%s\n' "$APT_UPDATES_MANAGED_MARKER"
        printf '%s\n' '// This drop-in intentionally sorts after xPROMSx 99zz-3x-ui-auto-nginx.'
        [[ "$expected_enable" == unset ]] || printf 'APT::Periodic::Enable "%s";\n' "$expected_enable"
        [[ "$expected_lists" == unset ]] || printf 'APT::Periodic::Update-Package-Lists "%s";\n' "$expected_lists"
        [[ "$expected_upgrades" == unset ]] || printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$expected_upgrades"
        [[ "$expected_reboot" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot "%s";\n' "$expected_reboot"
        [[ "$expected_with_users" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-WithUsers "%s";\n' "$expected_with_users"
        [[ "$expected_reboot_time" == unset ]] || printf 'Unattended-Upgrade::Automatic-Reboot-Time "%s";\n' "$expected_reboot_time"
    } > "$tmp"; then rm -f -- "$tmp"; return 1; fi
    if ! chmod 0644 -- "$tmp" || ! chown "$EUID:$dir_gid" -- "$tmp" || ! mv -fT -- "$tmp" "$target"; then
        rm -f -- "$tmp"
        return 1
    fi
    APT_UPDATES_LAST_TARGET="$target"
    APT_UPDATES_PREVIOUS_EXISTS="$previous_exists"
    if ! apt_updates_policy_expectations_match "$expected_enable" "$expected_lists" "$expected_upgrades" \
        "$expected_reboot" "$expected_with_users" "$expected_reboot_time"; then
        apt_updates_restore_policy "$target" "$previous_exists" "$APT_UPDATES_LAST_BACKUP" || true
        return 4
    fi
    return 0
}

apt_updates_policy_expectations_match() {
    local expected_enable="$1" expected_lists="$2" expected_upgrades="$3"
    local expected_reboot="$4" expected_with_users="$5" expected_reboot_time="$6"
    local enable lists upgrades reboot with_users reboot_time
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset) || return 1
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset) || return 1
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset) || return 1
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot unset) || return 1
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers unset) || return 1
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time unset) || return 1
    [[ "$enable" == "$expected_enable" && "$lists" == "$expected_lists" &&
       "$upgrades" == "$expected_upgrades" && "$reboot" == "$expected_reboot" &&
       "$with_users" == "$expected_with_users" && "$reboot_time" == "$expected_reboot_time" ]]
}

apt_updates_install_package() {
    local rc=0
    apt_updates_package_installed && return 0
    command -v apt-get >/dev/null 2>&1 || return 3
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get update || return 4
    apt_updates_locks_clear; rc=$?
    (( rc == 0 )) || return "$((rc == 1 ? 2 : 3))"
    apt-get install -y --no-install-recommends unattended-upgrades || return 5
    apt_updates_package_installed || return 6
    return 0
}

apt_updates_rollback_timer_change() {
    local target="$1" previous_exists="$2" backup="$3" failed=no
    if [[ -n "$target" ]]; then apt_updates_restore_policy "$target" "$previous_exists" "$backup" || failed=yes; fi
    apt_updates_restore_timer_states || failed=yes
    apt_updates_restore_masks || failed=yes
    [[ "$failed" == no ]]
}

apt_updates_enable() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_install_package; then :; else rc=$?; return "$((10 + rc))"; fi
    apt_updates_snapshot_timer_states || return 4
    apt_updates_unmask_apt_units || {
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return 5
    }
    if apt_updates_write_policy enable keep; then :; else
        rc=$?
        apt_updates_restore_timer_states || true
        apt_updates_restore_masks || true
        return "$((20 + rc))"
    fi
    if ! apt_updates_enable_timers; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 30
    fi
    if ! apt_updates_periodic_config_is 1; then
        apt_updates_rollback_timer_change "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || return 31
        return 32
    fi
    return 0
}

apt_updates_disable() {
    local rc=0 rollback_failed=no
    apt_updates_require_root || return 1
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    apt_updates_snapshot_timer_states || return 4
    if apt_updates_write_policy disable keep; then :; else
        rc=$?
        return "$((10 + rc))"
    fi
    if ! apt_updates_disable_timers || ! apt_updates_periodic_config_is 0; then
        apt_updates_restore_policy "$APT_UPDATES_LAST_TARGET" "$APT_UPDATES_PREVIOUS_EXISTS" "$APT_UPDATES_LAST_BACKUP" || rollback_failed=yes
        apt_updates_restore_timer_states || rollback_failed=yes
        [[ "$rollback_failed" == no ]] || return 31
        return 30
    fi
    return 0
}

apt_updates_set_reboot() {
    local mode="$1" rc=0 expected
    apt_updates_require_root || return 1
    case "$mode" in enable|disable) ;; *) return 1 ;; esac
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 2 ;; *) return 3 ;; esac
    if apt_updates_write_policy keep "$mode"; then
        [[ "$mode" == enable ]] && expected=true || expected=false
        apt_updates_reboot_config_is "$expected"
    else
        rc=$?
        return "$((10 + rc))"
    fi
}

apt_updates_dry_run() {
    local rc=0
    apt_updates_require_root || return 1
    apt_updates_package_installed || return 2
    command -v unattended-upgrade >/dev/null 2>&1 || return 2
    apt_updates_locks_clear; rc=$?
    case "$rc" in 0) ;; 1) return 3 ;; *) return 4 ;; esac
    unattended-upgrade --dry-run -v
}

apt_updates_timezone() {
    local timezone=""
    if command -v timedatectl >/dev/null 2>&1; then timezone=$(timedatectl show -p Timezone --value 2>/dev/null || true); fi
    if [[ -z "$timezone" && -r /etc/timezone ]]; then read -r timezone < /etc/timezone || true; fi
    printf '%s\n' "${timezone:-unknown}"
}

apt_updates_add_audit_rows() {
    local enable="unset" lists="unset" upgrades="unset" reboot="false"
    local reboot_time="now" with_users="true" timezone="" timer_state="" timer_details=""
    local i timer label
    if apt_updates_package_installed; then audit_add OK "Automatic updates package" "unattended-upgrades installed"
    else audit_add WARN "Automatic updates package" "unattended-upgrades not installed"; fi
    enable=$(apt_updates_read_config_value APT::Periodic::Enable unset 2>/dev/null || printf 'unset')
    lists=$(apt_updates_read_config_value APT::Periodic::Update-Package-Lists unset 2>/dev/null || printf 'unset')
    upgrades=$(apt_updates_read_config_value APT::Periodic::Unattended-Upgrade unset 2>/dev/null || printf 'unset')
    if [[ "$enable" == 0 || "$lists" == 0 || "$upgrades" == 0 ]]; then
        audit_add WARN "APT periodic policy" "$(ui updates_policy_disabled)"
    elif [[ "$lists" == 1 && "$upgrades" == 1 ]]; then
        audit_add OK "APT periodic policy" "$(ui updates_policy_enabled)"
    else
        audit_add INFO "APT periodic policy" "$(ui updates_policy_partial)"
    fi

    audit_add_section "$(ui updates_section_timers)"
    for i in "${!APT_UPDATES_TIMER_UNITS[@]}"; do
        timer="${APT_UPDATES_TIMER_UNITS[i]}"
        if [[ "$timer" == apt-daily.timer ]]; then label="APT package-list timer"; else label="APT security-upgrade timer"; fi
        timer_state=$(apt_updates_timer_state "$timer" 2>/dev/null || printf 'unknown/unknown')
        if [[ "$timer_state" == enabled/active ]]; then audit_add OK "$label" "$timer_state"
        else audit_add WARN "$label" "$timer_state"; fi
        timer_details=$(apt_updates_timer_details "$timer" 2>/dev/null || printf 'Not configured')
        audit_add INFO "APT timer schedule" "$timer: $timer_details"
    done

    audit_add_section "$(ui updates_section_reboot)"
    reboot=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'unknown')
    reboot_time=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-Time now 2>/dev/null || printf 'unknown')
    with_users=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot-WithUsers true 2>/dev/null || printf 'unknown')
    timezone=$(apt_updates_timezone)
    if [[ "$reboot" == true ]]; then audit_add WARN "Automatic reboot" "Enabled"
    elif [[ "$reboot" == false ]]; then audit_add OK "Automatic reboot" "Disabled"
    else audit_add WARN "Automatic reboot" "Unknown"; fi
    audit_add INFO "Reboot time" "$reboot_time (VPS local time)"
    if [[ "$with_users" == true ]]; then audit_add WARN "Reboot with logged-in users" "Yes; active sessions may be interrupted"
    elif [[ "$with_users" == false ]]; then audit_add INFO "Reboot with logged-in users" "No; active sessions are considered"
    else audit_add INFO "Reboot with logged-in users" "$with_users"; fi
    audit_add INFO "VPS time zone" "$timezone"
    audit_add INFO "Update origins" "Existing distro and xPROMSx Allowed-Origins/Origins-Pattern are preserved"
}

apt_updates_show_status() {
    audit_reset
    audit_add_section "$(ui updates_section_apt)"
    apt_updates_add_audit_rows
    audit_print
}

apt_updates_enable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_enable_warning)"
    read -r -p "$(ui updates_confirm_enable) " confirm || return
    if [[ "$confirm" != ENABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_enable; then
        success "$(ui updates_enable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2|12) error "$(ui updates_lock_busy)" ;;
            3|13) error "$(ui updates_lock_check_failed)" ;;
            4|5) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31|32) error "$(ui updates_config_verify_failed)" ;;
            14|15|16) error "$(ui updates_package_install_failed)" ;;
            21) error "$(ui updates_config_unsafe)" ;;
            22) error "$(ui updates_config_unmanaged)" ;;
            23) error "$(ui updates_enable_failed)" ;;
            24) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_disable_interactive() {
    local confirm="" rc=0
    warning "$(ui updates_disable_warning)"
    read -r -p "$(ui updates_confirm_disable) " confirm || return
    if [[ "$confirm" != DISABLE ]]; then info "$(ui no_changes)"; pause_menu; return; fi
    if apt_updates_disable; then
        success "$(ui updates_disable_success)"
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            4) error "$(ui updates_timer_masked)" ;;
            30) error "$(ui updates_timer_failed)" ;;
            31) error "$(ui updates_config_verify_failed)" ;;
            *) error "$(ui updates_disable_failed) (code $rc)" ;;
        esac
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    fi
    pause_menu
}

apt_updates_toggle_reboot_interactive() {
    local current="" mode="" confirm="" rc=0
    current=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
    if [[ "$current" == true ]]; then
        mode=disable
        warning "$(ui updates_reboot_disable_warning)"
        read -r -p "$(ui updates_confirm_reboot_disable) " confirm || return
        [[ "$confirm" == DISABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    else
        mode=enable
        warning "$(ui updates_reboot_enable_warning)"
        read -r -p "$(ui updates_confirm_reboot_enable) " confirm || return
        [[ "$confirm" == ENABLE-REBOOT ]] || { info "$(ui no_changes)"; pause_menu; return; }
    fi
    if apt_updates_set_reboot "$mode"; then
        if [[ "$mode" == enable ]]; then success "$(ui updates_reboot_enable_success)"
        else success "$(ui updates_reboot_disable_success)"; fi
        [[ -n "$APT_UPDATES_LAST_BACKUP" ]] && info "$(ui updates_backup_label): $APT_UPDATES_LAST_BACKUP"
    else
        rc=$?
        case "$rc" in
            2) error "$(ui updates_lock_busy)" ;;
            3) error "$(ui updates_lock_check_failed)" ;;
            *) error "$(ui updates_enable_failed) (code $rc)" ;;
        esac
    fi
    pause_menu
}

apt_updates_dry_run_interactive() {
    local rc=0
    if ! apt_updates_package_installed; then error "$(ui updates_dryrun_missing)"
    else
        info "$(ui updates_dryrun_start)"
        if apt_updates_dry_run; then success "$(ui updates_dryrun_success)"
        else
            rc=$?
            case "$rc" in 3) error "$(ui updates_lock_busy)" ;; 4) error "$(ui updates_lock_check_failed)" ;; *) error "$(ui updates_dryrun_failed) (code $rc)" ;; esac
        fi
    fi
    pause_menu
}

apt_updates_menu() {
    local choice="" reboot_state="false" updates_action="enable"
    while true; do
        show_header
        screen_title updates_title
        apt_updates_show_status
        reboot_state=$(apt_updates_read_config_value Unattended-Upgrade::Automatic-Reboot false 2>/dev/null || printf 'false')
        printf '\n'
        if apt_updates_periodic_config_is 1; then
            updates_action=disable
            menu_item 1 updates_menu_updates_disable
        else
            updates_action=enable
            menu_item 1 updates_menu_updates_enable
        fi
        if [[ "$reboot_state" == true ]]; then menu_item 2 updates_menu_reboot_disable
        else menu_item 2 updates_menu_reboot_enable; fi
        menu_item 3 updates_menu_3
        printf '\n'
        separator
        menu_item 0 back
        read -r -p "$(ui select_option): " choice || return
        case "$choice" in
            1)
                if [[ "$updates_action" == enable ]]; then apt_updates_enable_interactive
                else apt_updates_disable_interactive; fi
                ;;
            2) apt_updates_toggle_reboot_interactive ;;
            3) apt_updates_dry_run_interactive ;;
            0) return ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}

audit_updates() {
    apt_updates_add_audit_rows
}

audit_sysctl() {
    local key value
    for key in net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            audit_add INFO "Sysctl: $key" "$value (value reported; suitability depends on use)"
        else
            audit_add WARN "Sysctl: $key" "Unable to read"
        fi
    done
}

audit_basic() {
    show_header
    printf '%b\n\n' "$CYAN$(ui system_audit_title)$NC"
    audit_reset
    audit_add INFO "OS" "${OS_NAME} ${OS_VERSION} (${OS_ID})"
    audit_ssh
    audit_ssh_host_keys
    audit_firewall
    audit_fail2ban
    audit_swap
    audit_updates
    audit_sysctl
    audit_print
    log_action "Audit completed: ok=$AUDIT_OK warn=$AUDIT_WARN fail=$AUDIT_FAIL info=$AUDIT_INFO"
    pause_menu
}

# Feature modules are placeholders until individually designed and implemented.
# Selecting one currently makes no system changes.
module_placeholder() {
    local module_name=$1
    show_header
    info "Module '${module_name}' is not implemented yet. No changes were made."
    log_action "Placeholder selected: ${module_name}"
    pause_menu
}

main_menu() {
    local choice
    while true; do
        show_header
        screen_title main_title
        menu_item 1 main_1
        menu_item 2 main_2
        menu_item 3 main_3
        menu_item 4 main_4
        menu_item 5 main_5
        printf '\n'
        separator
        menu_item 0 main_0
        read -r -p "$(ui select_option): " choice || exit 0
        case "$choice" in
            1) audit_basic ;;
            2) ssh_configuration_menu ;;
            3) firewall_settings_menu ;;
            4) apt_updates_menu ;;
            5) fail2ban_menu ;;
            0) log_action 'Exited'; printf '\n'; success "$(ui exit_done)"; exit 0 ;;
            *) warning "$(ui invalid_choice)"; sleep 1 ;;
        esac
    done
}
# Source-safe guard: tests can load functions without starting the interactive program.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    select_language
    trap 'on_error $LINENO' ERR
    trap on_interrupt INT TERM
    check_root
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    check_os
    initialize
    main_menu
fi
