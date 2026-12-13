# SOC Dashboard-3 — Ayrıcalıklar ve Hesap Değişiklikleri (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-3 purpose: Ayrıcalıklı grup değişikliklerini, özel yetkili oturumları ve hesap olaylarını gösterir. Ayrıcalıklı gruplar site profilindeki SID listesiyle belirlenir. Varsayılan grup yerel Administrators grubudur.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Privilege | Ayrıcalıklı gruba üye ekleme

**Purpose:** Ayrıcalıklı gruba üye ekleme görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4728 OR 4732 OR 4756) AND data.win.eventdata.targetSid:("S-1-5-32-544")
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

## Panel 2 — SOC | Privilege | Grup değişiklikleri · aktör, grup ve üye

**Purpose:** Grup değişiklikleri · aktör, grup ve üye görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4728 OR 4729 OR 4732 OR 4733 OR 4756 OR 4757)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetSid`, `data.win.eventdata.memberSid`, `data.win.eventdata.memberName`, `data.win.system.eventID`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | Privilege | Özel yetkili oturumlar · 4672

**Purpose:** Özel yetkili oturumlar · 4672 görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4672) AND data.win.eventdata.subjectUserName:* AND NOT data.win.eventdata.subjectUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `agent.name` · ilk `15` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.subjectUserName` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Privilege | Hesap yaşam döngüsü

**Purpose:** Hesap yaşam döngüsü görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4720 OR 4722 OR 4725 OR 4726 OR 4738 OR 4740)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetDomainName`, `data.win.system.eventID`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Privilege | Ayrıcalıklı oturum ve kaynak IP · korelasyon kayıtları

**Purpose:** Ayrıcalıklı oturum ve kaynak IP · korelasyon kayıtları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4672)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetLogonId`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.subjectLogonId`, `data.win.eventdata.ipAddress`, `data.win.system.eventID`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Aynı host ve zaman penceresinde 4672 SubjectLogonId ↔ 4624 TargetLogonId. Eşleşme bulunamazsa IP bilinmiyor.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-3 TEMPLATE
