# SOC 03 | Ayrıcalıklar ve Hesap Değişiklikleri

Ayrıcalıklı gruplar SID ile belirlenir. Yerel Administrators varsayılandır. Kurumun etki alanı ve özel rol SID’lerini site profiline ekleyin. Grup, hedef üye ve işlemi yapan hesap ayrı alanlardır.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Ayrıcalıklı gruba üye ekleme

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4728 OR 4732 OR 4756) AND data.win.eventdata.targetSid:("S-1-5-32-544")
```

## Panel 2 — Grup değişiklikleri · aktör, grup ve üye

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetSid`, `data.win.eventdata.memberSid`, `data.win.eventdata.memberName`, `data.win.system.eventID`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4728 OR 4729 OR 4732 OR 4733 OR 4756 OR 4757)
```

## Panel 3 — Özel yetkili oturumlar · 4672

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.subjectUserName`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4672) AND _exists_:data.win.eventdata.subjectUserName AND NOT data.win.eventdata.subjectUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 4 — Hesap yaşam döngüsü

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetDomainName`, `data.win.system.eventID`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4720 OR 4722 OR 4725 OR 4726 OR 4738 OR 4740)
```

## Panel 5 — Ayrıcalıklı oturum ve kaynak IP · korelasyon kayıtları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetLogonId`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.subjectLogonId`, `data.win.eventdata.ipAddress`, `data.win.system.eventID`
- Aynı host ve zaman penceresinde 4672 SubjectLogonId ↔ 4624 TargetLogonId. Eşleşme bulunamazsa IP bilinmiyor.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4672)
```
