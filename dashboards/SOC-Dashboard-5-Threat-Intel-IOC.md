# SOC 05 | Tehdit İstihbaratı, Ağ ve DNS

Pozitif IOC sonucunu kaynağı ve zamanı ile inceleyin. DNS TLD ve dış trafik panelleri araştırma sinyalidir. Dış trafik yönü bir firewall decoder/entegrasyonundan gelmelidir.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Pozitif IOC eşleşmeleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.integration`, `data.ioc.value`, `data.virustotal.source.file`, `data.virustotal.permalink`, `rule.description`

```lucene
(rule.id:87105 OR rule.groups:threat_intel_positive)
```

## Panel 2 — Zararlı yazılım kanıtları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `rule.id`, `data.virustotal.malicious`, `data.virustotal.source.sha1`, `data.virustotal.source.file`, `syscheck.sha256_after`, `rule.description`

```lucene
rule.id:87105 OR rule.groups:(malware OR virustotal_malicious OR windows_defender_malware)
```

## Panel 3 — Dışa giden bağlantıların hedefleri

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `soc.destination_ip`
- Yalnızca yönü decoder tarafından belirtilen uyarılar. Trafik hacmi ve beaconing ayrı ölçülür.

```lucene
rule.groups:(firewall) AND data.direction:(outbound OR egress) AND _exists_:soc.destination_ip AND NOT soc.destination_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "0.0.0.0/8" OR "100.64.0.0/10" OR "127.0.0.0/8" OR "169.254.0.0/16" OR "192.0.0.0/24" OR "192.0.2.0/24" OR "192.88.99.0/24" OR "198.18.0.0/15" OR "198.51.100.0/24" OR "203.0.113.0/24" OR "224.0.0.0/4" OR "240.0.0.0/4" OR "::/128" OR "::1/128" OR "64:ff9b:1::/48" OR "100::/64" OR "2001:db8::/32" OR "3fff::/20" OR "fc00::/7" OR "fe80::/10" OR "ff00::/8") AND NOT soc.destination_ip:("10.0.0.0/8" OR "172.16.0.0/12" OR "192.168.0.0/16" OR "fc00::/7")
```

## Panel 4 — DNS izleme listesi

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `soc.dns_name`, `data.win.eventdata.image`, `data.win.eventdata.queryStatus`

```lucene
data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(22) AND soc.dns_name:(*.xyz OR *.top OR *.click OR *.gq)
```

## Panel 5 — ATT&CK etiketli uyarılar · ilk teknikler

- Görünüm `Toplam tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `rule.mitre.id`
- Çok etiketli belge birden çok kovaya girebilir. Hacim, teknik kapsama oranını veya saldırı evresini ölçmez.

```lucene
_exists_:rule.mitre.id
```
