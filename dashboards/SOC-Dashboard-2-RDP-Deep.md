# SOC 02 | RDP ve Uzak Erişim

İnternet kaynağı → trend → VPN/iç ağ → ham olaylar. RDP başarısızlık panelleri LogonType 10 kullanır. Bazı ön oturum/NLA olayları için TerminalServices kayıtları ve VPN oturumları ek bağlam sağlar. VPN ağları site profilinde tanımlanır.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — İnternet kaynaklı başarılı RDP

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- IP zenginleştirme gerekir. Sıfır sonucunda Telemetri ekranındaki zenginleştirme sayacını doğrulayın.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND _exists_:soc.source_ip AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

## Panel 2 — RDP başarı ve hata trendi

- Görünüm `Zaman serisi`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.system.eventID`
- Zaman aralığı `1h`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 3 — Başarılı RDP kullanıcıları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

## Panel 4 — Başarısız RDP kaynakları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND _exists_:data.win.eventdata.ipAddress AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0")
```

## Panel 5 — İnternet RDP olayları · kanıt

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`, `data.win.eventdata.logonType`, `data.win.system.eventID`, `rule.level`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND _exists_:soc.source_ip AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

## Panel 6 — İç ağ RDP oturumları

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`, `data.win.eventdata.targetUserName`, `agent.name`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

## Panel 7 — VPN üzerinden başarılı RDP

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`, `data.win.eventdata.targetUserName`, `agent.name`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_zone:vpn
```

## Panel 8 — VPN IP başına RDP hedefi

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.eventdata.ipAddress`
- Benzersiz değer alanı `agent.id`
- VPN IP paylaşımı ve zaman içinde yeniden tahsis için oturum kaydıyla doğrulayın.

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_zone:vpn
```

## Panel 9 — RDP oturumları · ham olaylar

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.win.eventdata.targetDomainName`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`, `data.win.eventdata.logonType`, `data.win.system.eventID`, `rule.level`

```lucene
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.logonType:10 AND _exists_:data.win.eventdata.targetUserName AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```
