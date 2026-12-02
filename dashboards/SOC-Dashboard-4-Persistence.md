# SOC Dashboard-4 — Kalıcılık, Yanal Hareket ve Dosya Bütünlüğü (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-4 purpose: LogonType 3 genel ağ oturumudur. SMB/paylaşım erişimi için 5140/5145, NTLM için hedef ve ek bağlam kullanın. 4697 ve 7045 aynı servis kurulumuna ait iki ayrı kayıt olabilir.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Persistence | SMB paylaşım erişimleri

**Purpose:** SMB paylaşım erişimleri görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(5140 OR 5145)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.ipAddress`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.shareName`, `data.win.eventdata.relativeTargetName`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | Persistence | Ağ oturumu trendi · LogonType 3

**Purpose:** Ağ oturumu trendi · LogonType 3 görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:3 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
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

## Panel 3 — SOC | Persistence | NTLM ağ oturumları

**Purpose:** NTLM ağ oturumları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:3 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND data.win.eventdata.authenticationPackageName:NTLM
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `agent.name` · ilk `15` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.targetUserName` · ilk `8` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.ipAddress` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- NTLM sinyali relay veya Pass-the-Hash için tek başına yetersizdir.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Persistence | Zamanlanmış görev değişiklikleri

**Purpose:** Zamanlanmış görev değişiklikleri görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4698 OR 4699 OR 4702)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.taskName`, `data.win.eventdata.subjectUserName`, `data.win.system.eventID`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Persistence | Servis kurulumu · 4697 / 7045

**Purpose:** Servis kurulumu · 4697 / 7045 görünümünü sağlar.

**DQL**
```dql
(data.win.system.channel:Security AND data.win.system.eventID:(4697)) OR (data.win.system.channel:System AND data.win.system.eventID:(7045))
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.serviceName`, `data.win.eventdata.imagePath`, `data.win.eventdata.serviceFileName`, `data.win.eventdata.accountName`, `data.win.system.eventID`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | Persistence | Run / RunOnce kayıt defteri değişiklikleri

**Purpose:** Run / RunOnce kayıt defteri değişiklikleri görünümünü sağlar.

**DQL**
```dql
rule.id:100203
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.targetObject`, `data.win.eventdata.image`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | Persistence | Dosya bütünlüğü değişiklikleri

**Purpose:** Dosya bütünlüğü değişiklikleri görünümünü sağlar.

**DQL**
```dql
rule.groups:syscheck
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `syscheck.event`, `syscheck.path`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 8 — SOC | Persistence | Dosya bütünlüğü hacmi · 5 dk hedef

**Purpose:** Dosya bütünlüğü hacmi · 5 dk hedef görünümünü sağlar.

**DQL**
```dql
rule.groups:syscheck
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

## Panel 9 — SOC | Persistence | Kurtarma engelleme ve yoğun FIM uyarıları

**Purpose:** Kurtarma engelleme ve yoğun FIM uyarıları görünümünü sağlar.

**DQL**
```dql
rule.id:(100600 OR 100601)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `rule.level`, `rule.id`, `rule.description`, `syscheck.path`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Kurtarma engelleme ve yoğun dosya değişikliği ayrı sinyallerdir. Olay bağlamını SOC 06 ve FIM satırlarıyla teyit edin.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-4 TEMPLATE
