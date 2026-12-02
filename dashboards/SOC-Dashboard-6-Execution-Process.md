# SOC 06 | Süreç, PowerShell ve Uç Nokta Olayları

Security 4688 ile Sysmon olayları kaynak şemaları ayrılarak okunur. Komut satırı ve script içeriği hassastır. Ham olay erişimini SOC yetkileriyle sınırlandırın.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — PowerShell script blokları · 4104

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.scriptBlockId`, `data.win.eventdata.messageNumber`, `data.win.eventdata.scriptBlockText`
- Uzun içerik terim kovasına konmaz. Parçalı script için ScriptBlockId ve MessageNumber kullanın.

```lucene
data.win.system.providerName:("Microsoft-Windows-PowerShell" OR "PowerShellCore") AND data.win.system.eventID:(4104) AND _exists_:data.win.eventdata.scriptBlockText
```

## Panel 2 — Süreç oluşturma · Security ve Sysmon

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `soc.parent_process`, `soc.process`, `data.win.eventdata.parentProcessName`, `data.win.eventdata.newProcessName`, `data.win.eventdata.parentImage`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`

```lucene
((data.win.system.channel:Security AND data.win.system.eventID:(4688)) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(1)))
```

## Panel 3 — LSASS erişimi · Sysmon 10

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`, `data.win.eventdata.grantedAccess`, `data.win.eventdata.callTrace`

```lucene
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(10) AND (rule.id:100404 OR soc.target_process:*lsass.exe)
```

## Panel 4 — Uzak thread oluşturma · Sysmon 8

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`, `data.win.eventdata.startModule`

```lucene
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(8)
```

## Panel 5 — Süreç kurcalama · Sysmon 25

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.image`, `data.win.eventdata.processGuid`, `data.win.eventdata.type`

```lucene
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(25)
```

## Panel 6 — Uzun komut satırı · en az 500 karakter

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `soc.process`, `soc.command_length`, `data.win.eventdata.commandLine`
- Sayısal ingest alanı gerekir. Eşik bir araştırma sinyalidir.

```lucene
((data.win.system.channel:Security AND data.win.system.eventID:(4688)) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(1))) AND soc.command_length:[500 TO *]
```

## Panel 7 — Windows olay günlüğü temizleme

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.system.channel`, `rule.description`

```lucene
(data.win.system.channel:Security AND data.win.system.eventID:(1102)) OR (data.win.system.channel:System AND data.win.system.eventID:(104))
```
