# SOC Dashboard-1 — Kimlik Doğrulama ve Korelasyon (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-1 purpose: Önce eşik uyarılarına ve trende bakın. Uzun zaman aralığında grafik kovaları büyüyebilir. Sonuç ve zaman sırasını ham olay satırlarında, kullanıcı etki alanı ve hedef host ile teyit edin.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Auth | Başarısız giriş

**Purpose:** Başarısız giriş görünümünü sağlar.

**DQL**
```dql
(data.win.system.channel:Security AND data.win.system.eventID:(4625)) OR (NOT data.win.system.eventID:* AND rule.groups:(authentication_failed))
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

## Panel 2 — SOC | Auth | Aynı kaynaktan giriş hatası eşiği

**Purpose:** Aynı kaynaktan giriş hatası eşiği görünümünü sağlar.

**DQL**
```dql
rule.id:100300
```

**Visualization:** Metric

**Metrics**
- `Count` → `Olay`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Yerel Wazuh kuralı 50 olay / 300 s. Analist eşiği ve motor eşiği ayrı etiketlenir.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | Auth | Başarısız giriş trendi · 5 dk hedef

**Purpose:** Başarısız giriş trendi · 5 dk hedef görünümünü sağlar.

**DQL**
```dql
(data.win.system.channel:Security AND data.win.system.eventID:(4625)) OR (NOT data.win.system.eventID:* AND rule.groups:(authentication_failed))
```

**Visualization:** Line Chart

**Metrics**
- `Count` → `Olay`

**Buckets**
- Date Histogram → `timestamp` · hedef `5m`

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Auth | Windows başarısız giriş kaynakları

**Purpose:** Windows başarısız giriş kaynakları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND data.win.eventdata.ipAddress:* AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0") AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `data.win.eventdata.ipAddress` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Auth | Hedeflenen Windows hesapları

**Purpose:** Hedeflenen Windows hesapları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `data.win.eventdata.targetDomainName` · ilk `15` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.targetUserName` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | Auth | Kaynak IP zaman çizelgesi · ilk 10

**Purpose:** Kaynak IP zaman çizelgesi · ilk 10 görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND data.win.eventdata.ipAddress:* AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0") AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Line Chart

**Metrics**
- `Count` → `Olay`

**Buckets**
- Date Histogram → `timestamp` · hedef `5m`
- Terms → `data.win.eventdata.ipAddress` · ilk `10` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İlk 10 seçimi her zaman kovası içindir. Uzun zaman aralığında kova boyutunu grafik ekseninden doğrulayın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | Auth | Başarı ve hata olayları · zaman sıralı

**Purpose:** Başarı ve hata olayları · zaman sıralı görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`, `data.win.eventdata.logonType`, `data.win.system.eventID`, `rule.level`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Aynı hesap/etki alanı + kaynak IP + hedef host üzerinde hata sonrası başarıyı zaman sırasıyla doğrulayın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-1 TEMPLATE
