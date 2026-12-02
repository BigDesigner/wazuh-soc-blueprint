# SOC 04 | Kalıcılık, Yanal Hareket ve Dosya Bütünlüğü

LogonType 3 genel ağ oturumudur. SMB/paylaşım erişimi için 5140/5145, NTLM için hedef ve ek bağlam kullanın. 4697 ve 7045 aynı servis kurulumuna ait iki ayrı kayıt olabilir.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — SMB paylaşım erişimleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.ipAddress`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.shareName`, `data.win.eventdata.relativeTargetName`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(5140 OR 5145)
```

## Panel 2 — Ağ oturumu trendi · LogonType 3

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Zaman aralığı `5m`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:3 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 3 — NTLM ağ oturumları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`
- NTLM sinyali relay veya Pass-the-Hash için tek başına yetersizdir.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:3 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND data.win.eventdata.authenticationPackageName:NTLM
```

## Panel 4 — Zamanlanmış görev değişiklikleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.taskName`, `data.win.eventdata.subjectUserName`, `data.win.system.eventID`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4698 OR 4699 OR 4702)
```

## Panel 5 — Servis kurulumu · 4697 / 7045

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.serviceName`, `data.win.eventdata.imagePath`, `data.win.eventdata.serviceFileName`, `data.win.eventdata.accountName`, `data.win.system.eventID`

```lucene
(data.win.system.channel:Security AND data.win.system.eventID:(4697)) OR (data.win.system.channel:System AND data.win.system.eventID:(7045))
```

## Panel 6 — Run / RunOnce kayıt defteri değişiklikleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetObject`, `data.win.eventdata.image`

```lucene
rule.id:100203
```

## Panel 7 — Dosya bütünlüğü değişiklikleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `syscheck.event`, `syscheck.path`, `rule.description`

```lucene
rule.groups:syscheck
```

## Panel 8 — Dosya bütünlüğü hacmi · 5 dk hedef

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Zaman aralığı `5m`

```lucene
rule.groups:syscheck
```
