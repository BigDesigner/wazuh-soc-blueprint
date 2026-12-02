# SOC 01 | Kimlik Doğrulama ve Korelasyon

Önce eşik uyarılarına ve trende bakın. Uzun zaman aralığında grafik kovaları büyüyebilir. Sonuç ve zaman sırasını ham olay satırlarında, kullanıcı etki alanı ve hedef host ile teyit edin.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Başarısız giriş

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
(data.win.system.channel:Security AND data.win.system.eventID:(4625)) OR (NOT _exists_:data.win.system.eventID AND rule.groups:(authentication_failed))
```

## Panel 2 — Aynı kaynaktan giriş hatası eşiği

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Yerel Wazuh kuralı 50 olay / 300 s. Analist eşiği ve motor eşiği ayrı etiketlenir.

```lucene
rule.id:100300
```

## Panel 3 — Başarısız giriş trendi · 5 dk hedef

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Zaman aralığı `5m`

```lucene
(data.win.system.channel:Security AND data.win.system.eventID:(4625)) OR (NOT _exists_:data.win.system.eventID AND rule.groups:(authentication_failed))
```

## Panel 4 — Windows başarısız giriş kaynakları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND _exists_:data.win.eventdata.ipAddress AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0") AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 5 — Hedeflenen Windows hesapları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 6 — Kaynak IP zaman çizelgesi · ilk 10

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`
- Zaman aralığı `5m`
- İlk 10 seçimi her zaman kovası içindir. Uzun zaman aralığında kova boyutunu grafik ekseninden doğrulayın.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND _exists_:data.win.eventdata.ipAddress AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0") AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 7 — Başarı ve hata olayları · zaman sıralı

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`, `data.win.eventdata.logonType`, `data.win.system.eventID`, `rule.level`
- Aynı hesap/etki alanı + kaynak IP + hedef host üzerinde hata sonrası başarıyı zaman sırasıyla doğrulayın.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```
