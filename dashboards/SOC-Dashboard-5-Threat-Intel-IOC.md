# SOC Dashboard-5 — Tehdit İstihbaratı, Ağ ve DNS (Production Template)

**Index pattern:** `wazuh-alerts-*`
**Time range:** `Last 24 hours` (default; override per investigation)
**Query language:** **DQL**

> Dashboard-5 purpose: Pozitif IOC eşleşmelerini, zararlı yazılım uyarılarını, DNS izleme sonuçlarını ve dış bağlantı hedeflerini gösterir. Dış bağlantı yönü güvenlik duvarı entegrasyonundan gelir.

Bu dosya `scripts/catalog.py` üzerinden üretilir.

---

## Panel 1 — SOC | TI | Pozitif IOC eşleşmeleri

**Purpose:** Pozitif IOC eşleşmeleri görünümünü sağlar.

**DQL**
```dql
(rule.id:87105 OR rule.groups:threat_intel_positive)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `data.integration`, `data.ioc.value`, `data.virustotal.source.file`, `data.virustotal.permalink`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 2 — SOC | TI | Zararlı yazılım kanıtları

**Purpose:** Zararlı yazılım kanıtları görünümünü sağlar.

**DQL**
```dql
rule.id:87105 OR rule.groups:(malware OR virustotal_malicious OR windows_defender_malware)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `rule.id`, `data.virustotal.malicious`, `data.virustotal.source.sha1`, `data.virustotal.source.file`, `syscheck.sha256_after`, `rule.description`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 3 — SOC | TI | Dışa giden bağlantıların hedefleri

**Purpose:** Dışa giden bağlantıların hedefleri görünümünü sağlar.

**DQL**
```dql
rule.groups:(firewall) AND data.direction:(outbound OR egress) AND soc.destination_ip:* AND NOT soc.destination_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.destination_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7")
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `soc.destination_ip` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Yalnızca yönü decoder tarafından belirtilen uyarılar. Trafik hacmi ve beaconing ayrı ölçülür.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 4 — SOC | TI | DNS izleme listesi

**Purpose:** DNS izleme listesi görünümünü sağlar.

**DQL**
```dql
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(22) AND soc.dns_name:(*.xyz OR *.top OR *.click OR *.gq)
```

**Visualization:** Saved Search (Discover)

**Metrics**
- Ham olay satırları.

**Buckets**
- Yok.
- Sütunlar `timestamp`, `agent.name`, `soc.dns_name`, `data.win.eventdata.image`, `data.win.eventdata.queryStatus`
- Sıralama `timestamp` azalan

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

## Panel 5 — SOC | TI | ATT&CK etiketli uyarılar · ilk teknikler

**Purpose:** ATT&CK etiketli uyarılar · ilk teknikler görünümünü sağlar.

**DQL**
```dql
rule.mitre.id:*
```

**Visualization:** Data Table

**Metrics**
- `Count` → `Olay`

**Buckets**
- Terms → `rule.mitre.id` · ilk `15` · azalan sayım/ölçüm

**SOC notes**
- Kaynak `wazuh-alerts-*` · zaman alanı `timestamp`.
- Çok etiketli belge birden çok kovaya girebilir. Hacim, teknik kapsama oranını veya saldırı evresini ölçmez.
- İnceleme önceliği olay bağlamı ve varlık kritikliğine göre belirlenir.

---

END OF DASHBOARD-5 TEMPLATE
