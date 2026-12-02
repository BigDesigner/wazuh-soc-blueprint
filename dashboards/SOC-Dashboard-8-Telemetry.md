# SOC 08 | Telemetri Sağlığı ve Kaynaklar

Son sinyalleri kaynak envanteriyle karşılaştırın. Ajan izleme kayıtları durum örnekleridir. Güncel bağlantı durumu ve yönetici/indexer sağlık kontrolleri Wazuh yerleşik ekranlarından teyit edilir. Entegrasyon kurulu değilse sonuç “bilinmiyor” kabul edilir.

Bu dosya `scripts/catalog.py` üzerinden üretilir. Varsayılan olay penceresi 24 saattir.

## Panel 1 — Ajan bağlantı durumu örnekleri

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-monitoring-*`
- Zaman alanı `timestamp`
- Alanlar `id`, `name`, `status`, `version`, `group`

## Panel 2 — Windows kanalları · ilk ve son sinyal

- Görünüm `İlk/son zaman tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `data.win.system.channel`

```lucene
_exists_:data.win.system.channel
```

## Panel 3 — Ajan bazında uyarı tazeliği

- Görünüm `İlk/son zaman tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.id`, `agent.name`

```lucene
_exists_:agent.id AND NOT agent.id:000
```

## Panel 4 — IP zenginleştirmesi uygulanan kayıtlar

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
_exists_:soc.source_ip
```

## Panel 5 — Komut uzunluğu hesaplanan kayıtlar

- Görünüm `Sayaç`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`

```lucene
_exists_:soc.command_length
```

## Panel 6 — Linux / Unix giriş ve sudo uyarıları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.srcip`, `data.srcuser`, `data.dstuser`, `rule.description`

```lucene
rule.groups:(sshd OR sudo OR pam)
```

## Panel 7 — Bulut entegrasyonu uyarıları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `data.integration`, `rule.groups`, `rule.description`

```lucene
rule.groups:(aws OR azure OR gcp OR office365)
```

## Panel 8 — Firewall / DNS kaynakları · tazelik

- Görünüm `İlk/son zaman tablosu`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `decoder.name`

```lucene
rule.groups:(firewall OR dns) OR (data.win.system.providerName:"Microsoft-Windows-Sysmon" AND data.win.system.eventID:(22))
```

## Panel 9 — Wazuh yönetim ve kaynak sağlık olayları

- Görünüm `Olay tablosu (Discover)`
- Kaynak `wazuh-alerts-*`
- Zaman alanı `timestamp`
- Alanlar `agent.name`, `manager.name`, `rule.level`, `rule.description`

```lucene
rule.groups:(ossec OR wazuh OR agent_disconnected)
```
