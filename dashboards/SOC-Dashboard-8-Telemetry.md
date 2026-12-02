# SOC Dashboard-8 — Telemetri Sağlığı ve Kaynaklar (Production Template)

**Index pattern:** `wazuh-monitoring-*`, `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-8 purpose: Son sinyalleri kaynak envanteriyle karşılaştırın. Ajan izleme kayıtları durum örnekleridir. Güncel bağlantı durumu ve yönetici/indexer sağlık kontrolleri Wazuh yerleşik ekranlarından teyit edilir. Entegrasyon kurulu değilse sonuç “bilinmiyor” kabul edilir.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Telemetry | Ajan bağlantı durumu örnekleri

**Purpose:** Ajan bağlantı durumu örnekleri görünümünü sağlar.

**DQL**
```dql
*
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `id`, `name`, `status`, `version`, `group`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-monitoring-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | Telemetry | Windows kanalları · ilk ve son sinyal

**Purpose:** Windows kanalları · ilk ve son sinyal görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:*
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`
- `Min` on `timestamp` → `İlk sinyal`
- `Max` on `timestamp` → `Son sinyal`

**Buckets**
- Terms → `data.win.system.channel` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | Telemetry | Ajan bazında uyarı tazeliği

**Purpose:** Ajan bazında uyarı tazeliği görünümünü sağlar.

**DQL**
```dql
agent.id:* AND NOT agent.id:000
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`
- `Min` on `timestamp` → `İlk sinyal`
- `Max` on `timestamp` → `Son sinyal`

**Buckets**
- Terms → `agent.id` · ilk `15` · azalan sayım/ölçüm
- Terms → `agent.name` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Telemetry | IP zenginleştirmesi uygulanan kayıtlar

**Purpose:** IP zenginleştirmesi uygulanan kayıtlar görünümünü sağlar.

**DQL**
```dql
soc.source_ip:*
```

**Visualization:** Metric

**Metrics**
- `Count` → `Olay`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Telemetry | Komut uzunluğu hesaplanan kayıtlar

**Purpose:** Komut uzunluğu hesaplanan kayıtlar görünümünü sağlar.

**DQL**
```dql
soc.command_length:*
```

**Visualization:** Metric

**Metrics**
- `Count` → `Olay`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | Telemetry | Linux / Unix giriş ve sudo uyarıları

**Purpose:** Linux / Unix giriş ve sudo uyarıları görünümünü sağlar.

**DQL**
```dql
rule.groups:(sshd OR sudo OR pam)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.srcip`, `data.srcuser`, `data.dstuser`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | Telemetry | Bulut entegrasyonu uyarıları

**Purpose:** Bulut entegrasyonu uyarıları görünümünü sağlar.

**DQL**
```dql
rule.groups:(aws OR azure OR gcp OR office365)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.integration`, `rule.groups`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 8 — SOC | Telemetry | Firewall / DNS kaynakları · tazelik

**Purpose:** Firewall / DNS kaynakları · tazelik görünümünü sağlar.

**DQL**
```dql
rule.groups:(firewall OR dns) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(22))
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`
- `Min` on `timestamp` → `İlk sinyal`
- `Max` on `timestamp` → `Son sinyal`

**Buckets**
- Terms → `decoder.name` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 9 — SOC | Telemetry | Wazuh yönetim ve kaynak sağlık olayları

**Purpose:** Wazuh yönetim ve kaynak sağlık olayları görünümünü sağlar.

**DQL**
```dql
rule.groups:(ossec OR wazuh OR agent_disconnected)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `manager.name`, `rule.level`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-8 TEMPLATE
