# SOC Dashboard-2 — RDP ve Uzak Erişim (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-2 purpose: İnternet kaynağı → trend → VPN/iç ağ → ham olaylar. RDP başarısızlık panelleri LogonType 10 kullanır. Bazı ön oturum/NLA olayları için TerminalServices kayıtları ve VPN oturumları ek bağlam sağlar. VPN ağları site profilinde tanımlanır.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | RDP | İnternet kaynaklı başarılı RDP

**Purpose:** İnternet kaynaklı başarılı RDP görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_ip:* AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

**Visualization:** Metric

**Metrics**
- `Count` → `Olay`

**Buckets**
- Yok.

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- IP zenginleştirme gerekir. Sıfır sonucunda Telemetri ekranındaki zenginleştirme sayacını doğrulayın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | RDP | RDP başarı ve hata trendi

**Purpose:** RDP başarı ve hata trendi görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
```

**Visualization:** Line Chart

**Metrics**
- `Count` → `Olay`

**Buckets**
- Date Histogram → `timestamp` · hedef `1h`
- Terms → `data.win.system.eventID` · ilk `10` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | RDP | Başarılı RDP kullanıcıları

**Purpose:** Başarılı RDP kullanıcıları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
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

## Panel 4 — SOC | RDP | Başarısız RDP kaynakları

**Purpose:** Başarısız RDP kaynakları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4625) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND data.win.eventdata.ipAddress:* AND NOT data.win.eventdata.ipAddress:("-" OR "::1" OR 127.* OR "0.0.0.0")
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

## Panel 5 — SOC | RDP | İnternet RDP olayları · kanıt

**Purpose:** İnternet RDP olayları · kanıt görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_ip:* AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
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
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 6 — SOC | RDP | İç ağ RDP başarı ve hata trendi

**Purpose:** İç ağ RDP başarı ve hata trendi görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

**Visualization:** Line Chart

**Metrics**
- `Count` → `Olay`

**Buckets**
- Date Histogram → `timestamp` · hedef `1h`
- Terms → `data.win.system.eventID` · ilk `10` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 7 — SOC | RDP | İç ağ RDP oturumları

**Purpose:** İç ağ RDP oturumları görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7") AND NOT soc.source_zone:vpn
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `data.win.eventdata.ipAddress` · ilk `15` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.targetUserName` · ilk `8` · azalan sayım/ölçüm
- Terms → `agent.name` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 8 — SOC | RDP | VPN üzerinden başarılı RDP

**Purpose:** VPN üzerinden başarılı RDP görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_zone:vpn
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `data.win.eventdata.ipAddress` · ilk `15` · azalan sayım/ölçüm
- Terms → `data.win.eventdata.targetUserName` · ilk `8` · azalan sayım/ölçüm
- Terms → `agent.name` · ilk `8` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 9 — SOC | RDP | VPN IP başına RDP hedefi

**Purpose:** VPN IP başına RDP hedefi görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON") AND soc.source_zone:vpn
```

**Visualization:** Data Table

**Metrics**
- `Unique Count` on `agent.id` → `Benzersiz hedef`

**Buckets**
- Terms → `data.win.eventdata.ipAddress` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- VPN IP paylaşımı ve zaman içinde yeniden tahsis için oturum kaydıyla doğrulayın.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 10 — SOC | RDP | RDP oturumları · ham olaylar

**Purpose:** RDP oturumları · ham olaylar görünümünü sağlar.

**DQL**
```dql
data.win.system.channel:Security AND data.win.system.eventID:(4624 OR 4625) AND data.win.eventdata.logonType:10 AND data.win.eventdata.targetUserName:* AND NOT data.win.eventdata.targetUserName:(*$ OR "-" OR "ANONYMOUS LOGON")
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
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-2 TEMPLATE
