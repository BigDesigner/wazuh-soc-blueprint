# SOC Dashboard-6 — Süreç, PowerShell ve Uç Nokta Olayları (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-6 purpose: Security 4688 ile Sysmon olayları kaynak şemaları ayrılarak okunur. Komut satırı ve script içeriği hassastır. Ham olay erişimini SOC yetkileriyle sınırlandırın.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | Execution | PowerShell içerik izleme listesi

**Purpose:** PowerShell içerik izleme listesi görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:("Microsoft-Windows-PowerShell" OR "PowerShellCore") AND data.win.system.eventID:(4104) AND data.win.eventdata.scriptBlockText:(*invoke-* OR *iex* OR *base64* OR *bypass*)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.scriptBlockId`, `data.win.eventdata.scriptBlockText`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Anahtar sözcükler araştırma sinyali sağlar. İçerik alanı indekslenmeyen uzun kayıtlar için aşağıdaki ham olay panelini kullanın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | Execution | PowerShell script blokları · 4104

**Purpose:** PowerShell script blokları · 4104 görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:("Microsoft-Windows-PowerShell" OR "PowerShellCore") AND data.win.system.eventID:(4104) AND data.win.eventdata.scriptBlockText:*
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.scriptBlockId`, `data.win.eventdata.messageNumber`, `data.win.eventdata.scriptBlockText`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Uzun içerik terim kovasına konmaz. Parçalı script için ScriptBlockId ve MessageNumber kullanın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | Execution | Office veya kabuktan başlatılan seçili araçlar

**Purpose:** Office veya kabuktan başlatılan seçili araçlar görünümünü sağlar.

**DQL**
```dql
(data.win.system.channel:Security AND data.win.system.eventID:(4688) AND data.win.eventdata.parentProcessName:(*winword.exe OR *excel.exe OR *powershell.exe OR *cmd.exe) AND data.win.eventdata.newProcessName:(*whoami.exe OR *net.exe OR *nltest.exe OR *vssadmin.exe)) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(1) AND data.win.eventdata.parentImage:(*winword.exe OR *excel.exe OR *powershell.exe OR *cmd.exe) AND data.win.eventdata.image:(*whoami.exe OR *net.exe OR *nltest.exe OR *vssadmin.exe))
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.parentProcessName`, `data.win.eventdata.newProcessName`, `data.win.eventdata.parentImage`, `data.win.eventdata.image`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Meşru yönetim işlemlerini değişiklik kaydı ve süreç ağacıyla ayırın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | Execution | Süreç oluşturma · Security ve Sysmon

**Purpose:** Süreç oluşturma · Security ve Sysmon görünümünü sağlar.

**DQL**
```dql
((data.win.system.channel:Security AND data.win.system.eventID:(4688)) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(1)))
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `soc.parent_process`, `soc.process`, `data.win.eventdata.parentProcessName`, `data.win.eventdata.newProcessName`, `data.win.eventdata.parentImage`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | Execution | LSASS erişimi · Sysmon 10

**Purpose:** LSASS erişimi · Sysmon 10 görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(10) AND (rule.id:100404 OR soc.target_process:*lsass.exe)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`, `data.win.eventdata.grantedAccess`, `data.win.eventdata.callTrace`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | Execution | Uzak thread oluşturma · Sysmon 8

**Purpose:** Uzak thread oluşturma · Sysmon 8 görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(8)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`, `data.win.eventdata.startModule`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | Execution | Süreç kurcalama · Sysmon 25

**Purpose:** Süreç kurcalama · Sysmon 25 görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(25)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.image`, `data.win.eventdata.processGuid`, `data.win.eventdata.type`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 8 — SOC | Execution | Uzun komut satırı · en az 500 karakter

**Purpose:** Uzun komut satırı · en az 500 karakter görünümünü sağlar.

**DQL**
```dql
((data.win.system.channel:Security AND data.win.system.eventID:(4688)) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(1))) AND soc.command_length >= 500
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `soc.process`, `soc.command_length`, `data.win.eventdata.commandLine`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Sayısal ingest alanı gerekir. Eşik bir araştırma sinyalidir.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 9 — SOC | Execution | Windows olay günlüğü temizleme

**Purpose:** Windows olay günlüğü temizleme görünümünü sağlar.

**DQL**
```dql
rule.id:(100500 OR 100501) OR (data.win.system.channel:Security AND data.win.system.eventID:(1102)) OR (data.win.system.channel:System AND data.win.system.eventID:(104))
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.system.channel`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-6 TEMPLATE
