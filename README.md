# Защищённая оверлейная P2P-сеть

Проект реализует децентрализованную сеть передачи данных с поиском узлов через Kademlia DHT, подписанными адресными записями и защищёнными многопереходными туннелями.

**Основные возможности:**

- TCP-сообщения с кадрированием и обменом `PING/PONG`.
- Постоянные идентификаторы `NodeID` на основе Ed25519 и SHA-256.
- XOR-маршрутизация, `k-bucket`, `FIND_NODE`, присоединение к сети и обновление контактов.
- Подписанные `NodeRecord`, `STORE/FIND_VALUE`, TTL, защита от устаревших версий и репликация `R=3`.
- Взаимная аутентификация узлов по TLS 1.3, проверка сертификатов и `NodeID`, защита от повторов RPC.
- Туннели через два ретранслятора: `CREATE/CREATED`, `RELAY`, `DESTROY`.
- Сквозное шифрование сообщений с X25519, HKDF-SHA256 и AES-256-GCM; подтверждение доставки от получателя.
- Поиск резервного ретранслятора через DHT и восстановление туннеля после отказа узла.
- Эксперименты с 12–15 узлами, в том числе с **отдельным процессом ОС для каждого узла**, и сравнение bootstrap-схем `star`/`ring`.

В экспериментах используются `k=3`, `alpha=3`, `R=3`. Схемы `star` и `ring` определяют **порядок первоначального подключения узлов**, а не физическую топологию сети.

## Подготовка к запуску

Требуется Python 3.11 или новее. Для редактирования можно использовать PyCharm, а все команды ниже запускать из обычной **CMD** в корневой папке проекта.

```bat
py --version
py -m pip install -r requirements.txt
```

Если CMD открыта не в папке проекта, перейдите в каталог, где находятся `node.py`, `requirements.txt` и папка `scripts`:

```bat
cd /d "C:\Users\Пользователь\Desktop\p2p_stage1\p2p_stage1"
```

## Автоматические тесты

Запуск всех тестов:

```bat
py -m unittest discover -s tests -v
```

Результат при установленной текущей версии проекта:

```text
----------------------------------------------------------------------
Ran 263 tests in ...s

OK
```

Сохранение вывода в файл:

```bat
if not exist results mkdir results
py -m unittest discover -s tests -v > results\tests_current.txt 2>&1
type results\tests_current.txt
```

Для запуска тестов отдельной части можно использовать шаблон:

```bat
py -m unittest discover -s tests -p "test_stage6_series_lab.py" -v
```

## Этап 1 — TCP-обмен

Два узла обмениваются сообщениями `PING/PONG`. Размер заголовка кадра — 24 байта; TCP-поток обрабатывается с учётом частичного получения данных.

Откройте **два окна CMD** в корне проекта.

**Окно №1:**

```bat
py node.py --config configs\node_a.json
```

**Окно №2:**

```bat
py node.py --config configs\node_b.json
```

В консоли узла A введите `ping 5002`, в консоли узла B — `ping 5001`.

Пример ответа:

```text
[A] Получен PONG от B: Я на связи!
```

Для завершения работы узла введите `exit`.

## Этап 2 — идентичность и Kademlia DHT

### Таблицы маршрутизации

```bat
py -m scripts.routing_demo
```

Пример вывода:

```text
Contact  8: added
Contact  9: added
Contact 10: added
Contact 11: needs_ping
bucket[3]: [5008, 5009, 5010]
```

`needs_ping` означает, что при заполненном `k-bucket` необходимо проверить доступность старого контакта.

### Идентичность узлов

```bat
py -m scripts.identity_demo --name A
py -m scripts.identity_demo --name A
py -m scripts.identity_demo --name B
```

Основные строки вывода:

```text
Status: NEW identity created
NodeID matches public key: True
Ed25519 signature verifies: True
Status: Existing identity loaded
```

При повторном запуске A используется прежний идентификатор. У узла B создаётся отдельная идентичность.

### Сетевой поиск и обслуживание DHT

```bat
py -m scripts.dht_demo
py -m scripts.dht_maintenance_demo
```

Пример результатов:

```text
FIND_NODE: A searches for D (D was absent from A routing table)
"found": true
SUCCESS: live network FIND_NODE, seed failure recovery.
```

```text
Lookup E after join: found = True
Manual refresh: 2 bucket(s); RPC = 8
Periodic refresh completed: 1
live oldest: True -> kept_old
dead oldest: False -> replaced
```

Результаты сохраняются в `results\dht_pilot_*.json` и `results\dht_maintenance_*.json`.

### Bootstrap: Star и Ring

Один запуск каждой схемы:

```bat
py -m scripts.bootstrap_compare --scheme both --runs 1
```

Серия из трёх запусков:

```bat
py -m scripts.bootstrap_compare --scheme both --runs 3
```

Пример:

```text
Run 1/1, scheme=star: starting 5 nodes...
success 20/20
Run 1/1, scheme=ring: starting 5 nodes...
success 20/20
SUCCESS: bootstrap pilot completed.
```

Файлы: `results\bootstrap_compare_*\` (`lookups.csv`, `summary.csv`, исходные JSON).

## Этап 3 — подписанные записи и репликация

`NodeRecord` содержит данные об узле, цифровую подпись, номер версии и срок действия. Записи можно публиковать через сетевой `STORE`, находить через `FIND_VALUE`, реплицировать на трёх хранителях и переопубликовывать с увеличением версии.

| Демонстрация | Команда |
|---|---|
| Подпись, локальное хранение, TTL | `py -m scripts.records_demo` |
| Сетевые STORE и FIND_VALUE | `py -m scripts.network_records_demo` |
| Репликация R=3 | `py -m scripts.replication_demo` |
| Автоматическое переопубликование | `py -m scripts.republish_demo` |

Пример основных результатов:

```text
Signature valid: True
Local STORE: stored
Rollback rejected: True
Expired record removed: True
```

```text
STORE result: stored
Keeper C contains record: True
"found": true
```

```text
"replication_factor": 3
"required_acks": 2
"ack_count": 3
After one keeper stopped: found = True
```

```text
First signed publication: sequence = 1 | ACK = 3
Automatic republish completed: 1 | newest sequence = 2 | ACK = 3
Before TTL: exists = True
At TTL: expired = True
```

Результаты: `results\record_local_*.json`, `record_network_*.json`, `record_replication_*.json`, `record_republish_*.json`.

## Этап 4 — TLS 1.3 и проверка подлинности

Используется взаимный TLS 1.3 с проверкой сертификатов и ожидаемого `NodeID`. Сетевые DHT RPC могут выполняться внутри защищённого канала. Повторные запросы с использованными `message_id` отклоняются.

### Защищённый PING/PONG

```bat
py -m scripts.tls_nodes init
py -m scripts.tls_nodes demo
```

Пример вывода:

```text
A and B negotiated: TLSv1.3
Server verified B NodeID: True
Client verified A NodeID: True
PING/PONG request_id match: True
Plaintext marker visible in TCP relay bytes: False
SUCCESS: TLS 1.3 mutual auth, NodeID pin, encrypted payload
```

Для запуска как двух отдельных процессов: в первом окне выполните `py -m scripts.tls_nodes server`, во втором — `py -m scripts.tls_nodes client` (после `init`).

### Защищённые DHT-запросы

```bat
py -m scripts.secure_dht_demo
```

Пример:

```text
All DHT nodes require TLS: True
TLS PING A -> B: True
TLS STORE E -> C: stored
TLS FIND_VALUE A (through B -> C): found = True
Plain TCP request accepted as DHT RPC: False
```

### Защита от повторов запросов

```bat
py -m scripts.replay_demo
```

Пример:

```text
Replay in SAME TLS session rejected: True
Replay in NEW TLS session rejected: True
STORE executions: 1
Different message_id accepted: True
```

Дополнительные проверки:

```bat
py -m unittest discover -s tests -p "test_tls_channel.py" -v
py -m unittest discover -s tests -p "test_tls_dht_rpc.py" -v
py -m unittest discover -s tests -p "test_replay_tls.py" -v
```

Для просмотра TLS-трафика в Wireshark используйте захват loopback и фильтр `tcp.port == 5331`. В защищённом потоке данные приложения без ключей расшифрования не должны отображаться открытым текстом.

Файлы демонстраций: `results\tls_dht_*.json`, `results\tls_replay_*.json`. Закрытые ключи и сертификаты создаются вне репозитория.

## Этап 5 — защищённые многопереходные туннели

Туннель строится по маршруту `A → B → C → D`. Узлы B и C выполняют роль ретрансляторов. Между соседними узлами используется TLS 1.3; данные приложения дополнительно шифруются от A до D.

| Демонстрация | Команда |
|---|---|
| Модель и состояния туннеля | `py -m scripts.tunnel_model_demo` |
| Сетевые CREATE/CREATED/DESTROY | `py -m scripts.tunnel_network_demo` |
| Зашифрованный RELAY и ACK | `py -m scripts.tunnel_relay_demo` |
| Замена недоступного ретранслятора | `py -m scripts.tunnel_recovery_demo` |
| Поиск замены через DHT | `py -m scripts.tunnel_dht_recovery_demo` |

Пример проверки передачи:

```text
CREATE/CREATED verified: True
Destination X25519 key offer signed by D: True
Destination D received exact text: True
Relay B/C hold plaintext: False
Encrypted delivery ACK verified at A: True
Final state: DEAD
```

Пример восстановления:

```text
Initial mTLS tunnel: A -> B -> C -> D
Replacement path: A -> E -> C -> D
Fresh tunnel_id: True
New tunnel state: ACTIVE
Destination D got second message: True
Encrypted ACK verified: True
```

Результаты: `results\tunnel_model_*.json`, `tunnel_network_*.json`, `tunnel_relay_*.json`, `tunnel_recovery_*.json`, `tunnel_dht_recovery_*.json`.

### Проверка сети из 15 логических узлов

В этой демонстрации узлы имеют отдельные идентичности и TLS-соединения, но работают в одном процессе. Для независимых процессов используется стенд этапа 6.

```bat
py -m scripts.large_scale_demo --nodes 15 --scheme star --lookups 30
py -m scripts.large_scale_demo --nodes 15 --scheme ring --lookups 30
```

Пример вывода:

```text
Measured N=15, scheme=ring, k=3, alpha=3, TLS 1.3
Convergence: True rounds = 3
Unknown-target FIND_NODE: 30 / 30 | multihop: 30 | mean RPC: 6
Non-full routing tables: 1.0
STORE ACK: 3 | keeper down: N10 | remote read: True
Active TLS tunnel message observations: 30 | median ms: ...
E2E relay ACK after recovery: True | delivery: True
After seed failure FIND_NODE: True | FIND_VALUE: True
PASS: True
Failed checks: []
```

Для каждого запуска создаётся каталог `results\large_scale_<scheme>_15_*` с файлами `report.json`, `unknown_lookups.csv`, `routing_tables.csv`, `message_delivery.csv` и `summary.csv`.

## Этап 6 — независимые процессы и отказоустойчивость

Каждый узел запускается как самостоятельный процесс Python с собственными PID, NodeID, портом, TLS-соединениями и журналами. По окончании эксперимента процессы завершаются контроллером.

### 6.1. Запуск сети и DHT-поиск

```bat
py -m scripts.stage6_process_demo --config configs\stage6_star.json
py -m scripts.stage6_process_demo --config configs\stage6_ring.json
```

Пример:

```text
Stage 6.1: N=15, independent processes, scheme=ring, TLS 1.3
Distinct PIDs: 15
Converged: True
Fraction non-full routing tables: 1.0
Unknown multihop lookups: 30 / 30
Mean lookup RPC: 6.1
PASS: True
Errors: []
```

Файлы находятся в `results\stage6_process_<scheme>_15_*`.

### 6.2. Отказ seed и хранителя

Отказ seed и отказ хранителя проверяются раздельно, каждый на новой сети.

```bat
py -m scripts.stage6_failure_demo --config configs\stage6_star.json --failure seed
py -m scripts.stage6_failure_demo --config configs\stage6_ring.json --failure seed
py -m scripts.stage6_failure_demo --config configs\stage6_star.json --failure keeper
py -m scripts.stage6_failure_demo --config configs\stage6_ring.json --failure keeper
```

Пример:

```text
STORE selected keepers: 3 ACK: 3
Terminated process: N01 PID: ... | killed: True
Remote FIND_VALUE after failure: True | RPC: 3
Unknown FIND_NODE after seed failure: True | RPC: 6
PASS: True
Errors: []
```

Для `keeper` должны остаться две доступные реплики и выполниться сетевой `FIND_VALUE` с узла, не являющегося хранителем. Результаты: `results\stage6_failure_<failure>_<scheme>_15_*`.

### 6.3. Отказ ретранслятора и восстановление туннеля

```bat
py -m scripts.stage6_relay_demo --config configs\stage6_star.json
py -m scripts.stage6_relay_demo --config configs\stage6_ring.json
```

Пример:

```text
Initial route: N00 -> N01 -> N02 -> N03
Initial E2E ACK: True
Killed relay process: N01 PID: ... | terminated: True
Replacement route: N00 -> N05 -> N02 -> N03
DHT discovery RPC: 2
New tunnel ID: True
E2E ACK after recovery: True
Destination verified: True
PASS: True
Errors: []
```

Успех означает, что сообщение получено конечным узлом после перестройки, сквозной ACK проверен и новый туннель корректно закрыт. Результаты: `results\stage6_relay_<scheme>_15_*`.

### 6.4. Серии экспериментов Star и Ring

**Пробный запуск** — по одному холодному старту каждой схемы:

```bat
py -m scripts.stage6_series_demo --schemes star ring --scenarios cold --runs 1 --nodes 15
```

**Основные серии** — по пять запусков на схему в каждом сценарии:

Холодный старт и 30 неизвестных многопереходных `FIND_NODE`:

```bat
py -m scripts.stage6_series_demo --schemes star ring --scenarios cold --runs 5 --nodes 15 --timeout 1.5 --lookups 30
```

Отказ хранителя:

```bat
py -m scripts.stage6_series_demo --schemes star ring --scenarios keeper --runs 5 --nodes 15 --timeout 1.5
```

Отказ ретранслятора:

```bat
py -m scripts.stage6_series_demo --schemes star ring --scenarios relay --runs 5 --nodes 15 --timeout 1.5
```

Дополнительный сценарий отказа seed:

```bat
py -m scripts.stage6_series_demo --schemes star ring --scenarios seed --runs 5 --nodes 15 --timeout 1.5
```

Пример вывода одной серии:

```text
Stage 6.4: 10 planned independent process runs.
[1/10] cold / star / repetition 1
  PASS: True
[2/10] cold / ring / repetition 1
  PASS: True
...
COMPLETE: 10/10 PASS
Summary: ...\aggregate.csv
Results directory: ...\results\stage6_series_...
```

В каждой серии создаётся новая папка `results\stage6_series_*`:

| Файл | Содержание |
|---|---|
| `plan.json` | Параметры серии и число повторов |
| `runs.csv` | Результат каждого запуска |
| `lookups.csv` | Данные отдельных поисков `FIND_NODE` (для `cold`) |
| `aggregate.csv` | Агрегированные показатели по схеме и сценарию |
| `summary.json` | Итоговая успешность серии |
| `raw_runs\...\report.json` | Исходный отчёт каждого запуска |
| `raw_runs\...\Nxx_events.jsonl` | Журналы отдельных узлов |
| `raw_runs\...\Nxx_stderr.log` | Журналы ошибок процессов |

Команды запускайте последовательно. Неуспешные прогоны также сохраняются и учитываются в статистике.

### Результаты сравнительных серий

| Сценарий | Star | Ring |
|---|---:|---:|
| Холодный запуск и DHT-поиск | 5/5 PASS | 5/5 PASS |
| Отказ хранителя | 5/5 PASS | 5/5 PASS |
| Отказ ретранслятора | 5/5 PASS | 5/5 PASS |
| **Итого** | **15/15 PASS** | **15/15 PASS** |

В серии холодных запусков выполнено **300/300 успешных многопереходных поисков**: по 150 для каждой схемы.

| Показатель | Star | Ring |
|---|---:|---:|
| Средняя задержка `FIND_NODE`, мс | 94,738 | 76,248 |
| Медиана `FIND_NODE`, мс | 82,445 | 72,623 |
| p95 `FIND_NODE`, мс | 178,754 | 136,695 |
| Среднее число RPC | 6,12 | 6,06 |
| Среднее время сходимости сети, мс | 6284,831 | 6451,727 |
| Среднее время восстановления туннеля и доставки, мс | 2299,331 | 2382,522 |

Показатели поиска рассчитаны по 150 измерениям для каждой схемы. Время восстановления включает поиск нового маршрута и отправку сообщения, поэтому не равно задержке отправки по уже установленному туннелю.

**Графики** можно построить по сохранённой серии:

```bat
py -m pip install matplotlib
py -m scripts.stage6_plot_results "results\stage6_series_ИМЯ_ПАПКИ"
```

## Где находятся результаты

Все демонстрации создают файлы в папке `results` и не требуют ручного редактирования JSON/CSV.

```bat
explorer results
```

Для просмотра JSON-отчёта:

```bat
py -m json.tool "results\ИМЯ_ПАПКИ\report.json" | more
```

Для сравнения двух bootstrap-схем используйте параметры с одинаковыми `N`, `k`, `alpha`, `R`, `--timeout` и числом повторов.

## Возможные ошибки

| Ситуация | Что проверить |
|---|---|
| `ModuleNotFoundError` | CMD открыта в корневой папке проекта; структура `scripts` и `tests` сохранена |
| `No module named cryptography` | `py -m pip install -r requirements.txt` |
| `Ran 0 tests` | Имя файла и его расположение внутри `tests` |
| `Address already in use` | Не остались ли запущенные узлы, занят ли нужный порт |
| `TimeoutError` | `report.json`, журнал `Nxx_stderr.log`, состояние процесса и время ожидания |
| `PASS: False` | Поля `checks`, `errors` и `failure_stage` в отчёте |
| `DeliveryUncertain` | Нет подтверждённого ACK; доставка не считается успешной, автоматический повтор не выполняется |

Для проверки запущенных процессов в CMD:

```bat
tasklist /FI "IMAGENAME eq python.exe"
```

**Безопасность данных:** не добавляйте в репозиторий закрытые ключи (`identity.pem`, приватный ключ тестового CA), секреты TLS, локальные файлы состояния и виртуальное окружение. Рабочие узлы используют ограниченные таблицы маршрутизации; полный перечень участников, доступный контроллеру для экспериментов, не передаётся узлам как готовая DHT-таблица.
