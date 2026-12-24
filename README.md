# Nfqttl eCubz

Nfqttl eCubz — модуль обработки TTL/Hop Limit и сетевых правил Android для сценариев раздачи мобильного интернета. Реальная совместимость зависит от прошивки, netfilter backend, tethering offload и доступных kernel targets.

## Основные возможности

* **Фиксация и подмена TTL:**
  При раздаче интернета через Wi-Fi или USB сетевые пакеты с подключенных устройств приходят на смартфон со значением TTL=64 или 128, а при прохождении через смартфон счетчик уменьшается на 1 (становится 63 или 127). Операторы отслеживают это изменение и блокируют раздачу.
  В текущем `service.sh` используется фиксированное значение **TTL/Hop Limit = 64**. Обработка выполняется нативными TTL/HL targets ядра, а при их отсутствии — через NFQUEUE, если очередь успешно поднята.

* **Входящая обработка и DNS Redirect:**
  При доступных kernel targets цепочка `nfqttlp` обрабатывает входящий IPv4/IPv6 трафик на распознанных upstream-интерфейсах. NFQUEUE-вариант входящей обработки включается отдельным флагом `ingressfix`. DNS Redirect **не включён по умолчанию** и активируется только файлом-флагом `dns_redirect`.

* **Широкая совместимость с интерфейсами:**
  Модуль полностью поддерживает специфические интерфейсы точек доступа (`wlan2`, `ap+`, `swlan+`, `softap+`, `rndis+`, `bt-pan+`) и каналы данных Qualcomm/MediaTek/Oplus (`rmnet_data+`, `r_rmnet_data+`, `rmnet_mhi+`, `rmnet_ipa+`, `ccmni+`).

* **Пользовательский список блокировки (blocklist.txt):**
  Файл `blocklist.txt` в каталоге модуля позволяет задавать пользовательские правила фильтрации.

* **Auto VPN Tethering (Раздача через VPN):**
  Автоматическое перенаправление трафика подключенных устройств в активный VPN-туннель (`tun0`, `wg*`, `awg*`, `vpn*`). При включении VPN на телефоне клиенты хотспота получают доступ в сеть через IPv4 VPN-канал с адаптивным TCPMSS Clamping и защитой от DNS-утечек (опциональным DNS override через файл `vpn_dns_server`). При отключении VPN раздача бесшовно возвращается на сотовую сеть.

* **Кнопка Action в Root-менеджере:**
  Позволяет в один клик переключать отладочный режим и генерировать файл диагностики `nfqttl_debug.log`.

## Совместимость

* **ОС Android:** Android 7.0 — Android 16 (архитектуры `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`).
* **Root-менеджеры:** KernelSU, KernelSU Next, APatch, Magisk (v20.4+).

## v15.3.0: Strict NFQUEUE Mode, IPv6 Auto VPN & Offload Verification

- **Строгий режим NFQUEUE (`strict_nfq`) и восстановление при потерях:** добавлен CLI-флаг `--strict` в `nfqttl` (без `NFQA_CFG_F_FAIL_OPEN`) и флаг модуля `strict_nfq` (правила NFQUEUE без `--queue-bypass`); `watchdog()` перезапускает демон при устойчивом росте `queue_dropped`/`user_dropped` или при остановке `queue_total`.
- **Полноценный IPv6 в Auto VPN Tethering:** автоматическое создание `ROUTE6`/`RULE6` и `ip6tables` NAT6 (`nfqttl_vpn6_fwd`, `nfqttl_vpn6_nat`, `nfqttl_vpn6_dns`) при поддержке со стороны ядра и туннеля, с автоматическим откатом в `DROP`-изоляцию на IPv4-only VPN.
- **Проверка фактического отключения offload и kernel probe:** `kill_offload()` контролирует реальные значения `tether_offload_disabled` / `bpf_offload` / `persist.sys.tether.offload.enable`; `test_native_ttl4`, `test_native_hl6`, `test_str4`, `test_str6` очищают тестовые цепочки до создания; в `action.sh` и `debug_log.sh` добавлены счётчики пакетов IPv4/IPv6 и список активных флагов.

## v15.2.2: Compatibility, Dynamic Upstreams & Native Fixes

- **Ядра без IPv6 netfilter:** добавлена проверка `HAS_IP6TABLES` в `service.sh` — отсутствие `ip6tables` больше не срывает Auto VPN Tethering и проверку целостности правил.
- **Динамический пересчёт upstreams и оптимизация watchdog:** `refresh_cell_ifs()` обновляет `UPSTREAMS` и `CELL_IFS` при смене сети (`Wi-Fi <-> сотовая сеть`), а `watchdog()` проверяет активные клиентские интерфейсы за один вызов без двойного сканирования маршрутов.
- **Ожидание `sys.boot_completed` и защита Auto VPN DNS:** первичное сохранение `.original.conf` ждёт готовности системы (до 60 сек), а автоподбор DNS из `net.dns1` отсеивает локальные адреса роутера, не идущие через VPN-туннель.
- **Исправления демона `nfqttl` (C) и сборки:** исправлена передача `-t` (`globalArgs.ttl`), сохранение логов до закрытия stdio, fallback по версии IP при `hw_protocol == 0`, флаг `NFQA_CFG_F_FAIL_OPEN`; пересобраны все 4 ABI через NDK 28.2 и исправлен workflow `.github/workflows/release.yml`.

## v15.2.1: SIM Switch & Netlink Handover Fix

- **Устранение зависания интернета при переключении SIM:** исключено отключение Qualcomm DPM (`persist.vendor.net.dpm.feature`) и QTI offload, восстанавливающее стабильную работу DSDS и RIL handover.
- **Устранение сотовых дропов из-за rp_filter:** удалена принудительная установка `rp_filter = 2`, отбрасывавшая асимметричные сотовые пакеты.
- **Корректный жизненный цикл Netlink:** в нативном демоне `nfqttl` вызов `daemonize()` перенесен до открытия Netlink-сокета `nfq_open()`.
- **Самовосстановление очереди `nfqttlq`:** добавлен механизм `populate_nfqttlq()` при сбросе правил netd и счетчик попыток в watchdog.
- **Безопасный Ingress:** NFQUEUE в PREROUTING на ядрах без `xt_TTL.ko` активируется через флаг `ingressfix`.
- **Сборка NDK 28.2:** обновлены бинарники для всех 4 архитектур.

## v15.2.0: Deep Routing & Masking Overhaul

- **Строгое разделение VPN и сотовых интерфейсов:** исключены все типы VPN (`tun*`, `wg*`, `awg*`, `vpn*`) из сотовых правил, устранён двойной NAT и затирание Ingress-правил туннеля.
- **Поддержка Wi-Fi Uplink:** корректная работа раздачи, когда телефон подключён к Wi-Fi (Wi-Fi Repeater / Wi-Fi -> USB Tethering).
- **100% Anti-TTL=1 Ingress Protection:** перехват входящих операторских зондов с TTL ≤ 2 в `PREROUTING` через NFQUEUE активен по умолчанию для всех типов ядер.
- **Smart Auto DNS в Auto VPN Tethering:** предотвращён DNS Deadlock (зависание сайтов) при активном VPN через автоматический fallback на DNS туннеля или `1.1.1.1`.
- **TCPMSS Clamping в Direct Mode:** добавлена нормализация MSS в прямом сотовом режиме для предотвращения фрагментации TCP в сетях LTE/5G.
- **Оптимизация нативного демона:** удален мертвый сокет rtnetlink, буфер сокета увеличен до 2 МБ, установлена длина очереди 4096, добавлены сигнальные обработчики.
