# SOC Dashboard-7 — Zafiyet, Yapılandırma ve Uyumluluk (Production Template)

**Index pattern:** `wazuh-states-vulnerabilities-*`, `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-7 purpose: Zafiyet envanteri, CVE–ajan–paket bulgularını gösterir ve global olay zaman penceresini kullanmaz. SCA ve kontrol etkinliği ise uyarı penceresine bağlıdır. Wazuh Vulnerability Detection ve SCA veri akışlarını etkinleştirin.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Exposure | Kritik zafiyet bulguları

**Purpose:** Kritik zafiyet bulguları görünümünü sağlar.

**DQL**
```dql
vulnerability.severity:Critical
```

**Visualization:** Metric

**Metrics**
- `Count` → `Bulgu`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-states-vulnerabilities-*` · anlık envanter.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | Exposure | Kritik bulgulu varlıklar

**Purpose:** Kritik bulgulu varlıklar görünümünü sağlar.

**DQL**
```dql
vulnerability.severity:Critical
```

**Visualization:** Metric

**Metrics**
- `Unique Count` on `agent.id` → `Varlık`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-states-vulnerabilities-*` · anlık envanter.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | Exposure | Zafiyet bulguları · önem dağılımı

**Purpose:** Zafiyet bulguları · önem dağılımı görünümünü sağlar.

**DQL**
```dql
*
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Bulgu`

**Buckets**
- Terms → `vulnerability.severity` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-states-vulnerabilities-*` · anlık envanter.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Exposure | Kritik / yüksek CVE ve etkilenen varlık

**Purpose:** Kritik / yüksek CVE ve etkilenen varlık görünümünü sağlar.

**DQL**
```dql
vulnerability.severity:(Critical OR High)
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Bulgu`

**Buckets**
- Terms → `vulnerability.id` · ilk `15` · azalan sayım/ölçüm
- Terms → `agent.name` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-states-vulnerabilities-*` · anlık envanter.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Exposure | Zafiyet envanteri · paket ve CVE

**Purpose:** Zafiyet envanteri · paket ve CVE görünümünü sağlar.

**DQL**
```dql
vulnerability.severity:(Critical OR High)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `agent.name`, `vulnerability.id`, `vulnerability.severity`, `vulnerability.score.base`, `package.name`, `package.version`
- Sıralama `vulnerability.score.base` azalan

**SOC notes**
- Kaynak `wazuh-states-vulnerabilities-*` · anlık envanter.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | Exposure | SCA yapılandırma kontrolü uyarıları

**Purpose:** SCA yapılandırma kontrolü uyarıları görünümünü sağlar.

**DQL**
```dql
rule.groups:(sca)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.sca.policy`, `data.sca.check.title`, `data.sca.check.result`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | Exposure | PCI DSS etiketli uyarılar

**Purpose:** PCI DSS etiketli uyarılar görünümünü sağlar.

**DQL**
```dql
rule.pci_dss:*
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `rule.pci_dss` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Uyarı etiketleri denetim kanıtı setine bağlanır. Kontrol başarısı otomatik olarak hesaplanmaz.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-7 TEMPLATE
