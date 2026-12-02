# SOC Dashboard-0 — SOC Genel Bakış (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-0 purpose: Kritik kuyruğu inceleyin, ardından ilgili çalışma ekranına geçin. Varsayılan pencere son 24 saattir. Sayılar Wazuh uyarı belgeleridir. Olay vakaları ve müdahale SLA kayıtları kurumun vaka yönetiminde tutulur.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | KPI | Kritik uyarılar

**Purpose:** Kritik uyarılar görünümünü sağlar.

**DQL**
```dql
rule.level >= 12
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

## Panel 2 — SOC | KPI | Yüksek uyarılar

**Purpose:** Yüksek uyarılar görünümünü sağlar.

**DQL**
```dql
rule.level >= 10 AND rule.level < 12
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

## Panel 3 — SOC | KPI | Uyarı üreten varlıklar

**Purpose:** Uyarı üreten varlıklar görünümünü sağlar.

**DQL**
```dql
agent.id:* AND NOT agent.id:000
```

**Visualization:** Metric

**Metrics**
- `Unique Count` on `agent.id` → `Varlık`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | KPI | Toplam uyarı

**Purpose:** Toplam uyarı görünümünü sağlar.

**DQL**
```dql
*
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

## Panel 5 — SOC | KPI | Kritik uyarı kuyruğu

**Purpose:** Kritik uyarı kuyruğu görünümünü sağlar.

**DQL**
```dql
rule.level >= 12
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `rule.level`, `agent.name`, `rule.description`, `rule.id`, `rule.mitre.id`, `id`
- Sıralama `rule.level` azalan, `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | KPI | Uyarı hacmi ve seviye

**Purpose:** Uyarı hacmi ve seviye görünümünü sağlar.

**DQL**
```dql
*
```

**Visualization:** Line Chart

**Metrics**
- `Count` → `Olay`

**Buckets**
- Date Histogram → `timestamp` · hedef `1h`
- Terms → `rule.level` · ilk `10` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | KPI | En çok kritik uyarı alan varlıklar

**Purpose:** En çok kritik uyarı alan varlıklar görünümünü sağlar.

**DQL**
```dql
rule.level >= 12
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `agent.name` · ilk `15` · azalan sayım/ölçüm
- Terms → `rule.description` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 8 — SOC | KPI | Kaynak bazında ilk ve son uyarılar

**Purpose:** Kaynak bazında ilk ve son uyarılar görünümünü sağlar.

**DQL**
```dql
*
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
- Sessiz kaynak için Telemetri ekranında beklenen agent ve kanal envanterini karşılaştırın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-0 TEMPLATE
